# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Publish only unicast resolvers supplied by an opted-in authenticated OpenVPN peer."""
import ipaddress
import os
from pathlib import Path
import re
import socket
import sys
import tempfile

PUBLICATION = Path("/run/openros-ovpn-dns.conf")


def retire(dev):
    try:
        if PUBLICATION.read_text(encoding="ascii").partition(" ")[0] == dev:
            PUBLICATION.unlink()
    except FileNotFoundError:
        pass


def _addresses():
    result = []
    for key, option in os.environ.items():
        if not re.fullmatch(r"foreign_option_[0-9]{1,4}", key):
            continue
        fields = option.split()
        if len(fields) != 3 or fields[0] != "dhcp-option" or fields[1] not in ("DNS", "DNS6") or "%" in fields[2]:
            continue
        try:
            addr = ipaddress.ip_address(fields[2])
        except ValueError:
            continue
        if (addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local
                or addr.is_reserved or getattr(addr, "ipv4_mapped", None)):
            continue
        if str(addr) not in result:
            result.append(str(addr))
        if len(result) >= 4:
            break
    return result


def update(dev):
    if (os.geteuid() or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", dev) or os.getenv("dev") != dev
            or os.getenv("script_type") not in ("up", "down")):
        return 1
    if os.getenv("script_type") == "down":
        retire(dev)
        return 0
    addresses = _addresses()
    if not addresses:
        retire(dev)
        return 0
    values = [dev, str(socket.if_nametoindex(dev)), *addresses]
    fd, tmp = tempfile.mkstemp(dir=PUBLICATION.parent)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(" ".join(values) + "\n")
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
        os.replace(tmp, PUBLICATION)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    try:
        result = update(sys.argv[1])
    except (OSError, ValueError, IndexError):
        result = 1
    sys.exit(result)
