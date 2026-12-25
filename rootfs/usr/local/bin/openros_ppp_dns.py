# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""DNS servers a provider assigns to the router's own PPP links. Each link has a file of its own, for as long as it is up.
Those of DHCPv6 clients and IPsec tunnels are listed with them."""
import ipaddress
import os
from pathlib import Path
import re
import socket
import sys
import tempfile

FOLDER = Path("/run/openros-ppp-dns")
# The same kind of file from the DHCPv6 client of an interface.
DHCP6 = Path("/run/openros-dhcp6-dns")
HOOK = "/usr/local/bin/openros-ppp-dns-"
NAME = re.compile(r"(?!\.)[a-zA-Z0-9_.-]{1,15}")


def options():
    """pppd lines for a link that uses its peer's servers. These hooks replace the distribution's, which would write
    the servers over the router's resolv.conf and past its DNS cache."""
    return ["usepeerdns", f"ip-up-script {HOOK}up", f"ip-down-script {HOOK}down"]


def _address(value):
    addr = ipaddress.ip_address(value)
    if (addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local or addr.is_reserved
            or "%" in value or getattr(addr, "ipv4_mapped", None)):
        raise ValueError("Expected a unicast DNS server")
    return str(addr)


def publish(dev):
    found = []
    for key in ("DNS1", "DNS2"):
        try:
            found.append(_address(os.environ[key]))
        except (KeyError, ValueError):
            continue
    if not found:
        return withdraw(dev)
    FOLDER.mkdir(exist_ok=True)
    # pppd has a private umask, and the DNS cache does not run as root.
    FOLDER.chmod(0o755)
    fd, tmp = tempfile.mkstemp(dir=FOLDER, prefix=".")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(" ".join([str(socket.if_nametoindex(dev)), *dict.fromkeys(found)]) + "\n")
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
        os.replace(tmp, FOLDER / dev)
    finally:
        Path(tmp).unlink(missing_ok=True)


def withdraw(dev):
    (FOLDER / dev).unlink(missing_ok=True)


def servers():
    """The servers of all links that are up. The kernel index is checked, since pppd runs no hook when it is killed."""
    result, files = [], []
    for folder in (FOLDER, DHCP6):
        try:
            files += sorted(folder.iterdir())
        except OSError:
            continue
    for path in files:
        try:
            if not NAME.fullmatch(path.name):
                continue
            with path.open(encoding="ascii") as stream:
                index, *found = stream.read(128).split()
            if found and socket.if_nametoindex(path.name) == int(index):
                result.extend(_address(value) for value in found[:2])
        except (OSError, ValueError):
            continue
    from openros_ipsec_dns import learned
    only, more = learned()
    return list(dict.fromkeys(only + result + more))


if __name__ == "__main__":
    try:
        action, device = sys.argv[1:]
        if os.geteuid() or not NAME.fullmatch(device):
            raise ValueError
        {"up": publish, "down": withdraw}[action](device)
    except (OSError, ValueError, KeyError):
        sys.exit(1)
