# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""How often each router asked the RADIUS server of the User Manager for a sign-in, and how often it was refused.

The server tells it on a port of its own, which only the router itself reaches and which has a new secret at every start. It
forgets the numbers when it ends, so they are added to the ledger before that."""
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import secrets
import socket
import struct

import openros_storage as storage

FILE = Path("/run/openros-userman-counts")
VENDOR = 11344
# The numbers of the server, by what the list of the routers calls them.
FIELDS = {"access-requests": (128,), "access-failures": (130,), "broken-requests": (134, 135), "unknown-requests": (137,)}


def config():
    """The part of the server's settings for the port, which is a new one."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    secret = secrets.token_hex(16)
    storage._write(FILE, json.dumps({"port": port, "secret": secret}).encode())
    return f"""server counters {{
    listen {{
        type = status
        ipaddr = 127.0.0.1
        port = {port}
    }}
    client self {{
        ipaddr = 127.0.0.1
        secret = {secret}
        require_message_authenticator = yes
    }}
    authorize {{
        ok
        Autz-Type Status-Server {{
            ok
        }}
    }}
}}
"""


def question(address, secret):
    """A packet that asks for the numbers of one router."""
    body = b"".join(struct.pack("!BBIBB", 26, 12, VENDOR, kind, 6) + value for kind, value in (
        (127, struct.pack("!I", 0x21)), (167, ipaddress.IPv4Address(address).packed)))
    head = struct.pack("!BBH", 12, secrets.randbelow(256), 20 + len(body) + 18) + secrets.token_bytes(16)
    return head + body + b"\x50\x12" + hmac.digest(secret, head + body + b"\x50\x12" + bytes(16), "md5")


def answer(raw, asked, secret):
    """The numbers in an answer, by their attribute."""
    if len(raw) < 20 or raw[0] != 2 or raw[1] != asked[1] or int.from_bytes(raw[2:4], "big") != len(raw) or not hmac.compare_digest(
            raw[4:20], hashlib.md5(raw[:4] + asked[4:20] + raw[20:] + secret).digest()):
        raise ValueError("Invalid answer of the RADIUS server")
    found, at = {}, 20
    while at + 2 <= len(raw) and raw[at + 1] >= 2:
        if raw[at] == 26 and raw[at + 1] == 12 and raw[at + 2:at + 6] == VENDOR.to_bytes(4, "big"):
            found[raw[at + 6]] = int.from_bytes(raw[at + 8:at + 12], "big")
        at += raw[at + 1]
    return found


def live(address):
    """What the running server counted for a router since it started."""
    try:
        place = json.loads(storage._read(FILE))
        secret = place["secret"].encode()
        asked = question(address, secret)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as line:
            line.settimeout(.5)
            line.connect(("127.0.0.1", place["port"]))
            line.send(asked)
            found = answer(line.recv(4096), asked, secret)
    except (OSError, ValueError, KeyError, TypeError):
        # The server is off, or the router has no address of its own.
        return dict.fromkeys(FIELDS, 0)
    return {name: sum(found.get(kind, 0) for kind in kinds) for name, kinds in FIELDS.items()}


def keep(data):
    """Add the numbers to the ledger before the server ends."""
    import openros_accounting as accounting
    if "ledger-key" not in data or not FILE.exists():
        return
    rows, changed = accounting._rows(data), False
    for peer in data["tables"]["user-manager/router"]:
        counted = {name: number for name, number in live(peer.get("address", "")).items() if number}
        held = rows.totals.setdefault(peer[".id"] + "/" + peer["name"], {}) if counted else {}
        for name, number in counted.items():
            held[name], changed = held.get(name, 0) + number, True
    FILE.unlink(missing_ok=True)
    if changed:
        accounting._save(data, rows)
