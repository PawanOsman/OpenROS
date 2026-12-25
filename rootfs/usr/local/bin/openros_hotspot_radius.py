# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Ask the RADIUS servers of the router about hotspot guests, and report their sessions to them."""
import hashlib
import hmac
import ipaddress as ip
import re
import secrets
import socket
import struct
import time

import openros_radius_counters as counters

MIKROTIK, WISPR = 14988, 14122
# How often a request is sent to a server before the next one is asked.
TRIES = 3
PORT_TYPES = {"wireless-802.11": 19, "ethernet": 15, "cable": 17}
MAC_FORMATS = ("XX:XX:XX:XX:XX:XX", "XX-XX-XX-XX-XX-XX", "XX XX XX XX XX XX", "XXXX:XXXX:XXXX", "XXXXXX-XXXXXX", "XXXXXX:XXXXXX",
               "XXXXXXXXXXXX")


class Denied(ValueError):
    """A server refused the guest."""


class Silent(ValueError):
    """No server answered."""


def attribute(kind, value, vendor=None):
    if isinstance(value, str):
        value = value.encode()
    elif isinstance(value, int):
        value = struct.pack("!I", value & 0xFFFFFFFF)
    if vendor:
        value, kind = struct.pack("!IBB", vendor, kind, len(value) + 2) + value, 26
    if len(value) > 253:
        raise ValueError("Too long for a RADIUS attribute")
    return bytes((kind, len(value) + 2)) + value


def hidden(password, secret, authenticator):
    """A password as RADIUS sends it."""
    raw, result, last = password + bytes(-len(password) % 16 or (16 if not password else 0)), b"", authenticator
    for at in range(0, len(raw), 16):
        last = bytes(a ^ b for a, b in zip(raw[at:at + 16], hashlib.md5(secret + last).digest()))
        result += last
    return attribute(2, result)


def packet(code, attributes, secret, password=None):
    """A signed request: its bytes and what an answer has to match."""
    ident, blank = secrets.randbelow(256), code == 4
    authenticator = bytes(16) if blank else secrets.token_bytes(16)
    rest = attributes + (hidden(password, secret, authenticator) if password is not None else b"")
    head = struct.pack("!BBH", code, ident, 38 + len(rest))
    signature = hmac.digest(secret, head + authenticator + b"\x50\x12" + bytes(16) + rest, "md5")
    body = b"\x50\x12" + signature + rest
    if blank:
        authenticator = hashlib.md5(head + authenticator + body + secret).digest()
    return head + authenticator + body, ident, authenticator


def answer(data, ident, authenticator, secret, wanted):
    """The code and the attributes of an answer, or None when it is not one to this request."""
    if len(data) < 20 or data[1] != ident or data[0] not in wanted or struct.unpack("!H", data[2:4])[0] != len(data):
        return None
    body = data[20:]
    if not hmac.compare_digest(data[4:20], hashlib.md5(data[:4] + authenticator + body + secret).digest()):
        return None
    found, at, signed = [], 0, False
    while at < len(body):
        size = body[at + 1] if at + 1 < len(body) else 0
        if size < 2 or at + size > len(body):
            return None
        kind, value = body[at], body[at + 2:at + size]
        if kind == 80:
            blanked = body[:at + 2] + bytes(16) + body[at + size:]
            if size != 18 or not hmac.compare_digest(value, hmac.digest(secret, data[:4] + authenticator + blanked, "md5")):
                return None
            signed = True
        elif kind == 26 and len(value) > 6:
            vendor, sub, length = struct.unpack("!IBB", value[:6])
            if length == len(value) - 4:
                found.append(((vendor, sub), value[6:]))
        else:
            found.append((kind, value))
        at += size
    # An answer to an accounting request carries no word on the guest, so there the digest above is enough.
    return (data[0], found) if signed or data[0] == 5 else None


def servers(realm=""):
    """The servers for guests in their order. One with a realm is asked for the guests of this realm only."""
    import openros_access as access
    with access._locked():
        rows = access._load()["tables"][access.RADIUS]
    rows = [row for row in rows if not row["disabled"] and row.get("secret") and "hotspot" in row["service"].split(",")
            and row.get("realm", "") in ("", realm)]
    return sorted(rows, key=lambda row: bool(row.get("accounting-backup")))


def _wait(row):
    text = str(row["timeout"])
    return min(max(int(text[:-2]) / 1000 if text.endswith("ms") else int(text), .05), 10)


def _talk(row, port, code, attributes, password, wanted):
    secret = row["secret"].encode()
    with (counters.Asked(row.get(".id", row["address"]), TRIES * _wait(row) + 1) as asked,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock):
        if row.get("src-address"):
            sock.bind((row["src-address"], 0))
        sock.connect((row["address"], port))
        # The server sees this router under the address the request comes from.
        data, ident, authenticator = packet(code, attribute(4, socket.inet_aton(sock.getsockname()[0])) + attributes, secret, password)
        for at in range(TRIES):
            until = time.monotonic() + _wait(row)
            try:
                sock.send(data)
                asked.found["resends"] = at
                while (left := until - time.monotonic()) > 0:
                    sock.settimeout(left)
                    found = answer(sock.recv(4097), ident, authenticator, secret, wanted)
                    if found:
                        asked.answered(found[0])
                        return found
                    asked.found["bad-replies"] += 1
            except TimeoutError:
                continue
            except OSError:
                # The other side has no such port open now.
                time.sleep(max(0, min(.2, until - time.monotonic())))
    return None


def permit(attributes, password, realm=""):
    """Ask the first server that answers. Returns what it grants. password: None when the attributes hold another proof."""
    rows = [row for row in servers(realm) if not row.get("accounting-backup")]
    if not rows:
        raise Silent("No RADIUS server is set up for the hotspot")
    for row in rows:
        found = _talk(row, row["authentication-port"], 1, attributes, None if password is None else password.encode(), (2, 3))
        if found:
            if found[0] == 3:
                said = b" ".join(value for kind, value in found[1] if kind == 18).decode("utf-8", "replace")
                raise Denied("".join(char for char in said if char.isprintable())[:200] or "Invalid sign-in")
            return grant(found[1])
    raise Silent("No RADIUS server answers")


def report(attributes, realm=""):
    """Send one accounting message. True when a server has it."""
    return any(_talk(row, row["accounting-port"], 4, attributes, None, (5,)) for row in servers(realm))


def _number(value):
    return int.from_bytes(value, "big") if len(value) == 4 else 0


def grant(found):
    """What an answer allows a guest, in the words of the hotspot. Class comes back with each report."""
    first, result = {}, {}
    for kind, value in found:
        first.setdefault(kind, value)

    def text(kind):
        said = first.get(kind, b"").decode("utf-8", "replace")
        return said if said.isprintable() else ""
    for name, kind in (("session-timeout", 27), ("idle-timeout", 28), ("interim", 85)):
        if _number(first.get(kind, b"")):
            result[name] = _number(first[kind])
    for name, low, high in (("limit-bytes-in", 1, 14), ("limit-bytes-out", 2, 15), ("limit-bytes-total", 17, 18)):
        total = _number(first.get((MIKROTIK, low), b"")) + (_number(first.get((MIKROTIK, high), b"")) << 32)
        if total:
            result[name] = str(total)
    for name, kind in (("profile", (MIKROTIK, 3)), ("rate-limit", (MIKROTIK, 8)), ("address-list", (MIKROTIK, 19)), ("filter", 11)):
        if text(kind):
            result[name] = text(kind)
    up, down = (_number(first.get((WISPR, kind), b"")) for kind in (7, 8))
    if "rate-limit" not in result and (up or down):
        result["rate-limit"] = f"{up}/{down}"
    if len(first.get(8, b"")) == 4 and first[8] not in (b"\xff" * 4, b"\xff\xff\xff\xfe"):
        address = ip.IPv4Address(first[8])
        if address.is_multicast or address.is_loopback or address.is_unspecified:
            raise Denied("The RADIUS server names an address nobody can have")
        result["address"] = str(address)
    if 25 in first:
        result["class"] = b"".join(attribute(25, value) for kind, value in found if kind == 25).hex()
    return result


def mac_text(hardware, form):
    """An Ethernet address in the form a server expects."""
    digits = iter(re.sub(r"[^0-9A-F]", "", hardware.upper()))
    return "".join(next(digits) if char == "X" else char for char in form)
