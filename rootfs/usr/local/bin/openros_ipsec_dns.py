# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""DNS servers that the responder of an IPsec tunnel assigns to this router.

strongSwan runs this for every tunnel that comes up or goes down, with what it knows in PLUTO_ variables. Each tunnel has a
file of its own. It counts for as long as the strongSwan process that wrote it is there."""
import os
from pathlib import Path
import re
import sys
import tempfile

FOLDER = Path("/run/openros-ipsec-dns")
WAYS = ("yes", "exclusively")
NAME = re.compile(r"policy-[0-9A-F]{8}\.[0-9]{1,10}")


def command(way, policy):
    """What strongSwan runs. It passes this line to a shell, so nothing in it comes from outside."""
    if way not in WAYS or not NAME.fullmatch(policy + ".0"):
        raise ValueError("Unexpected IPsec tunnel")
    return f"python3 -B /usr/local/bin/openros_ipsec_dns.py {way} {policy}"


def _process(pid):
    """A process, and when it started."""
    try:
        return f"{int(pid)}.{(Path('/proc') / str(int(pid)) / 'stat').read_text().rsplit(')', 1)[1].split()[19]}"
    except (OSError, ValueError, IndexError):
        return ""


def learned():
    """The servers that are the only ones for now, and those that come on top of the others."""
    from openros_ppp_dns import _address
    result = {way: [] for way in WAYS}
    try:
        files = sorted(FOLDER.iterdir())
    except OSError:
        files = []
    for path in files:
        try:
            if NAME.fullmatch(path.name):
                way, owner, *found = path.read_text(encoding="ascii")[:512].split()
                if owner == _process(owner.partition(".")[0]):
                    result[way] += [_address(value) for value in found[:4]]
        except (OSError, ValueError, KeyError):
            continue
    return tuple(list(dict.fromkeys(result[way])) for way in reversed(WAYS))


def event(way, policy, env):
    from openros_ike import _owned
    from openros_ppp_dns import _address
    name = f"{policy}.{int(env['PLUTO_UNIQUEID'])}"
    if way not in WAYS or not NAME.fullmatch(name):
        raise ValueError("Unexpected IPsec tunnel")
    found = []
    for key in sorted(env):
        if re.fullmatch(r"PLUTO_DNS[46]_[0-9]{1,2}", key):
            try:
                found.append(_address(env[key]))
            except ValueError:
                continue
    if not env["PLUTO_VERB"].startswith("up") or not found:
        (FOLDER / name).unlink(missing_ok=True)
        return
    FOLDER.mkdir(exist_ok=True)
    FOLDER.chmod(0o755)  # The DNS cache does not run as root.
    fd, tmp = tempfile.mkstemp(dir=FOLDER, prefix=".")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write(" ".join([way, _process(_owned() or 0) or "-", *dict.fromkeys(found)]) + "\n")
            os.fchmod(stream.fileno(), 0o644)
        os.replace(tmp, FOLDER / name)
    finally:
        Path(tmp).unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        if os.geteuid() or len(sys.argv) != 3:
            raise ValueError
        event(*sys.argv[1:], os.environ)
    except (OSError, ValueError, KeyError):
        sys.exit(1)
