#!/usr/bin/env bash
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
# Build a dedicated OpenROS data disk without mounting anything or using root.
set -euo pipefail
umask 077

usage() {
    echo "Usage: $0 [--no-overwrite] [--format raw|qcow2] OUTPUT"
    echo "Create a new 128 MiB OPENROS-DATA filesystem. Existing paths are always refused."
    echo "The default format is qcow2, or raw for an OUTPUT ending in .raw."
}

format=
while (($#)); do
    case "$1" in
        --no-overwrite) shift ;;
        --format) [[ $# -ge 2 ]] || { usage >&2; exit 2; }; format=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        --) shift; break ;;
        -*) usage >&2; exit 2 ;;
        *) break ;;
    esac
done
[[ $# == 1 && -n "$1" && "$1" != */ ]] || { usage >&2; exit 2; }
output=$1
if [[ -z "$format" ]]; then
    format=qcow2
    if [[ "$output" == *.raw ]]; then format=raw; fi
fi
[[ "$format" == raw || "$format" == qcow2 ]] || { usage >&2; exit 2; }
if [[ -e "$output" || -L "$output" ]]; then
    printf 'Refusing to overwrite %s\n' "$output" >&2
    exit 1
fi

# Stay on the destination filesystem. A final hard link publishes the complete
# image atomically and fails if another writer has created OUTPUT in the meantime.
parent=$(cd -- "$(dirname -- "$output")" && pwd -P)
work=$(mktemp -d -- "$parent/.openros-disk.XXXXXXXX")
trap 'rm -f -- "$work/data.raw" "$work/data.qcow2"; rmdir -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
truncate -s 128M "$work/data.raw"
mkfs.ext4 -q -F -L OPENROS-DATA "$work/data.raw"
if [[ "$format" == qcow2 ]]; then
    qemu-img convert -f raw -O qcow2 "$work/data.raw" "$work/data.qcow2"
fi
ln -T -- "$work/data.$format" "$output"
printf 'Created %s (%s, 128 MiB, label OPENROS-DATA)\n' "$output" "$format"
