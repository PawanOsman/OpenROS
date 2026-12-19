#!/bin/bash
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
# Private MBIM-only profile agent. Use a disposable chroot for build tools.
set -euo pipefail
base="$(realpath -e -- "$1")"
[ "$base" != / ] && [ -f "$base/etc/debian_version" ] || exit 1
work="$(mktemp -d -- "$base/tmp/openros-lpac.XXXXXXXX")"
cleanup() {
    if mountpoint -q "$work/dev"; then umount "$work/dev" || return 1; fi
    if mountpoint -q "$work/proc"; then umount "$work/proc" || return 1; fi
    rm -rf --one-file-system -- "$work"
}
trap cleanup EXIT
mkdir -p "$work"/{tmp,dev,proc,run,sys,root,var/lib/apt/lists/partial}
chmod 1777 "$work/tmp"
for part in bin usr etc sbin var lib lib64 opt; do
    if [ -e "$base/$part" ]; then cp -a --reflink=auto "$base/$part" "$work/"; fi
done
mount -t proc proc "$work/proc"
mount --bind /dev "$work/dev"
chroot "$work" /bin/bash -es <<'BUILD_LPAC'
set -o pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
apt-get update -qq
apt-get install --no-install-recommends -y -qq build-essential cmake pkg-config \
    libcurl4-openssl-dev libmbim-glib-dev libglib2.0-dev python3
cd /tmp
# Source SHA-256 from Debian's signed lpac_2.3.0-1.dsc.
digest=c4074119edf3d7375d2abb0ef09ad68c0e6aa820abf65672dcf52e0d6ae6bc6c
curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 \
    https://deb.debian.org/debian/pool/main/l/lpac/lpac_2.3.0.orig.tar.gz -o source.tar.gz
printf '%s  source.tar.gz\n' "$digest" | sha256sum --check --status -
mkdir source
tar -xzf source.tar.gz --strip-components=1 --no-same-owner -C source
python3 -I - <<'LPAC_BOUNDARIES'
from pathlib import Path

def patch(s, old, new):
    if s.count(old) != 1:
        raise SystemExit("Unexpected lpac source")
    return s.replace(old, new)

# The stock backend selects a slot even during inventory. Only ever use the
# already-selected UICC. Opening a menu must never switch a carrier.
p = Path("source/driver/apdu/mbim.c")
s = p.read_text()
s = s[:s.index("static gboolean is_sim_available(")] + s[s.index("static int apdu_interface_connect("):]
p.write_text(patch(s, "return select_sim_slot(mbim_priv);", "return 0;"))

# Accept the one-use activation code over an inherited private pipe.
p = Path("source/src/main.c")
start = "int main(int argc, char **argv) {"
s = "#include <stdio.h>\n#include <string.h>\n" + p.read_text()
p.write_text(patch(s, start, start + r"""
    static char activation[1025];
    if (argc == 5 && !strcmp(argv[1], "profile") && !strcmp(argv[2], "download") &&
        !strcmp(argv[3], "-a") && !strcmp(argv[4], "-")) {
        size_t n = fread(activation, 1, sizeof activation, stdin);
        if (!n || n >= sizeof activation || ferror(stdin)) return 2;
        activation[n] = 0;
        argv[4] = activation;
    }
"""))

# Only accept the selected public carrier endpoint. Do not follow redirects.
p = Path("source/driver/http/curl.c")
s = p.read_text()
s = patch(s, "CURLOPT_SSL_VERIFYPEER, 0L", "CURLOPT_SSL_VERIFYPEER, 1L")
s = patch(s, "CURLOPT_SSL_VERIFYHOST, 0L", "CURLOPT_SSL_VERIFYHOST, 2L")
s = patch(s, "mem->data = realloc", "if (realsize > (8U << 20) - mem->size) return 0;\n    mem->data = realloc")
s = patch(s, "long response_code;", "long response_code;\n    struct curl_slist *pins = NULL;")
s = patch(s, "libcurl._curl_easy_setopt(curl, CURLOPT_URL, url);", r"""
    const char *base = getenv("OPENROS_SMDP_BASE");
    const char *pin = getenv("OPENROS_SMDP_PIN");
    if (!base || !*base || !pin || !*pin || strncmp(url, base, strlen(base))) goto err;
    pins = curl_slist_append(NULL, pin);
    if (!pins || curl_easy_setopt(curl, CURLOPT_RESOLVE, pins) ||
        curl_easy_setopt(curl, CURLOPT_PROXY, "") ||
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 45L) ||
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L) ||
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L) ||
        curl_easy_setopt(curl, CURLOPT_URL, url)) goto err;
""")
p.write_text(patch(s, "libcurl._curl_slist_free_all(headers);",
                   "curl_slist_free_all(pins);\n    libcurl._curl_slist_free_all(headers);"))
LPAC_BOUNDARIES
cmake -S source -B out -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/usr/local \
    -DLPAC_DYNAMIC_LIBEUICC=OFF -DLPAC_WITH_APDU_MBIM=ON -DLPAC_WITH_APDU_AT=OFF \
    -DLPAC_WITH_APDU_PCSC=OFF -DLPAC_WITH_HTTP_CURL=ON
cmake --build out --parallel 2
DESTDIR=/tmp/staged cmake --install out
install -Dm700 /tmp/staged/usr/local/bin/lpac /tmp/result/lpac
if [ -d source/LICENSES ]; then cp -a source/LICENSES /tmp/result/; fi
install -Dm644 source.tar.gz /tmp/result/lpac_2.3.0.orig.tar.gz
printf '%s\n' "$digest" > /tmp/result/source.sha256
BUILD_LPAC
dest="$base/usr/local/libexec/openros-lpac"
mkdir -p "$dest"
cp -a "$work/tmp/result/." "$dest/"
install -m644 "$0" "$dest/install-lpac.sh"
