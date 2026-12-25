# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The frames in which neighbors tell of themselves: LLDP (IEEE 802.1AB) and CDP, with a socket for both.

What a frame says is not signed. Everything read here is a claim of somebody on the same wire, so each field is checked
for its length, cut to a sensible size and cleared of characters that no terminal should get."""
import ctypes
import ipaddress
import socket
import struct

ALL, LLDP_TYPE = 0x0003, 0x88CC
LLDP_GROUP, CDP_GROUP = bytes.fromhex("0180c200000e"), bytes.fromhex("01000ccccccc")
SNAP = bytes.fromhex("aaaa0300000c2000")
IEEE1, IEEE3, MED = bytes.fromhex("0080c2"), bytes.fromhex("00120f"), bytes.fromhex("0012bb")
SOL_PACKET, ADD_MEMBERSHIP, MULTICAST, OUTGOING, ATTACH_FILTER = 263, 1, 0, 4, 26
LARGEST = 1600

CHASSIS = {1: "chassis-component", 2: "interface-alias", 3: "port-component", 4: "mac-address", 5: "network-address",
           6: "interface-name", 7: "local"}
PORTS = {1: "interface-alias", 2: "port-component", 3: "mac-address", 4: "network-address", 5: "interface-name",
         6: "agent-circuit-id", 7: "local"}
CAPABILITIES = ("other", "repeater", "bridge", "wlan-ap", "router", "telephone", "docsis-cable-device", "station-only")
# The kind of a copper link by its speed, half and full duplex, as RFC 4836 numbers them.
KINDS = {10: (10, 11), 100: (15, 16), 1000: (29, 30), 10000: (54, 54)}


# ---- the socket ----
def _sieve():
    """Only the frames of both protocols, and none with a VLAN tag: that one came to a VLAN interface and not here."""
    word, half, byte, equal, answer = 0x20, 0x28, 0x30, 0x15, 0x06
    steps = ((byte, 0, 0, 0xFFFFF030), (equal, 0, 7, 0), (half, 0, 0, 12), (equal, 4, 0, LLDP_TYPE), (word, 0, 0, 0),
             (equal, 0, 3, int.from_bytes(CDP_GROUP[:4], "big")), (half, 0, 0, 4), (equal, 0, 1, int.from_bytes(CDP_GROUP[4:], "big")),
             (answer, 0, 0, LARGEST), (answer, 0, 0, 0))
    return b"".join(struct.pack("=HBBI", *step) for step in steps), len(steps)


def door(link):
    """A socket for the frames of one interface. It also hears what comes to the port of a bridge."""
    # Without a protocol nothing arrives before the filter is there.
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW | socket.SOCK_CLOEXEC, 0)
    try:
        code, count = _sieve()
        held = ctypes.create_string_buffer(code, len(code))
        sock.setsockopt(socket.SOL_SOCKET, ATTACH_FILTER, struct.pack("HP", count, ctypes.addressof(held)))
        sock.setblocking(False)
        sock.bind((link, ALL))
        index = socket.if_nametoindex(link)
        for group in (LLDP_GROUP, CDP_GROUP):
            sock.setsockopt(SOL_PACKET, ADD_MEMBERSHIP, struct.pack("iHH8s", index, MULTICAST, 6, group))
        return sock
    except BaseException:
        sock.close()
        raise


# ---- fields ----
def text(raw, size=255):
    return "".join(c for c in raw[:size].decode("utf-8", "replace") if c.isprintable()).strip()


def _bits(number):
    return ",".join(name for at, name in enumerate(CAPABILITIES) if number >> at & 1)


def _address(family, raw):
    if (family, len(raw)) in ((1, 4), (2, 16)):
        address = ipaddress.ip_address(raw)
        if not address.is_unspecified and not address.is_multicast and not address.is_loopback:
            return str(address)
    return ""


def _identity(kinds, raw):
    kind, raw = raw[0], raw[1:]
    if kind not in kinds or not raw:
        raise ValueError("Unknown kind of identifier")
    if kinds[kind] == "mac-address" and len(raw) == 6:
        return kinds[kind], raw.hex(":").upper()
    if kinds[kind] == "network-address":
        return kinds[kind], _address(raw[0], raw[1:]) or raw.hex(":")
    return kinds[kind], text(raw) or raw.hex(":")


def _place(row, address):
    """Keep the first address of each family, a global one before one of the link."""
    if not address:
        return
    key = "ipv6-address" if ":" in address else "ip-address"
    if not row.get(key) or ipaddress.ip_address(row[key]).is_link_local:
        row[key] = address


# ---- LLDP ----
def _tlv(kind, *parts):
    data = b"".join(parts)[:511]
    return struct.pack("!H", kind << 9 | len(data)) + data


def lldp(link, me, options):
    """The announcement of an interface. link: what is known of it, me: what is known of the router."""
    interval = me["interval"]
    parts = [_tlv(1, b"\x04", me["chassis"]), _tlv(2, b"\x05", link.name.encode()), _tlv(3, struct.pack("!H", min(65535, 4 * interval + 1))),
             _tlv(4, link.name.encode()), _tlv(5, me["identity"].encode()[:255]), _tlv(6, me["description"].encode()[:255]),
             _tlv(7, struct.pack("!HH", 1 << 2 | 1 << 4, me["enabled"]))]
    for kind, address in ((1, link.v4 and link.v4.ip), (2, link.v6)):
        if address:
            parts.append(_tlv(8, bytes((1 + len(address.packed), kind)), address.packed, b"\x02", struct.pack("!I", link.index), b"\0"))
    if options["lldp-vlan-info"]:
        parts.append(_tlv(127, IEEE1, b"\x01", struct.pack("!H", link.pvid)))
        for number, name in link.vlans[:16]:
            parts.append(_tlv(127, IEEE1, b"\x03", struct.pack("!HB", number, len(name.encode()[:32])), name.encode()[:32]))
    if options["lldp-mac-phy-config"] and link.speed:
        speed, full, negotiates = link.speed
        parts.append(_tlv(127, IEEE3, b"\x01", struct.pack("!BHH", 3 if negotiates else 0, 0, KINDS.get(speed, (0, 0))[full])))
    if options["lldp-max-frame-size"]:
        parts.append(_tlv(127, IEEE3, b"\x04", struct.pack("!H", min(65535, link.mtu + 18))))
    if options["lldp-med"]:
        policy = options["lldp-med-net-policy-vlan"]
        # Device type 4 is a part of the network, as opposed to a telephone.
        parts.append(_tlv(127, MED, b"\x01", struct.pack("!HB", 1 | (policy != "disabled") << 1, 4)))
        if policy != "disabled":
            parts.append(_tlv(127, MED, b"\x02\x01", (1 << 22 | int(policy) << 9).to_bytes(3, "big")))
    return LLDP_GROUP + link.mac + struct.pack("!H", LLDP_TYPE) + b"".join(parts) + b"\0\0"


def _read_lldp(data):
    pos, order, row = 0, [], {"discovered-by": "lldp"}
    while pos + 2 <= len(data):
        head = int.from_bytes(data[pos:pos + 2], "big")
        kind, size = head >> 9, head & 511
        value, pos = data[pos + 2:pos + 2 + size], pos + 2 + size
        if len(value) != size:
            raise ValueError("Cut off")
        if kind == 0:
            break
        order.append(kind)
        if len(order) < 4 and kind != len(order) or len(order) > 3 and kind in (1, 2, 3):
            raise ValueError("The first three fields have an order")
        if kind in (1, 2):
            word = ("lldp-chassis-id", "lldp-port-id")[kind - 1]
            row[word + "-subtype"], row[word] = _identity(CHASSIS if kind == 1 else PORTS, value)
        elif kind == 3:
            row["lldp-ttl"] = int.from_bytes(value[:2], "big")
        elif kind in (4, 5, 6):
            row[{4: "lldp-port-description", 5: "lldp-system-name", 6: "lldp-system-description"}[kind]] = text(value)
        elif kind == 7 and size == 4:
            row["lldp-system-caps"], row["lldp-system-caps-enabled"] = (_bits(int.from_bytes(value[at:at + 2], "big")) for at in (0, 2))
        elif kind == 8 and size > 2 and value[0] < size:
            _place(row, _address(value[1], value[2:1 + value[0]]))
    if len(order) < 3:
        raise ValueError("The first three fields are missing")
    row.update({"identity": row.get("lldp-system-name", ""), "system-description": row.get("lldp-system-description", ""),
                "system-caps": row.get("lldp-system-caps", ""), "system-caps-enabled": row.get("lldp-system-caps-enabled", ""),
                "interface-name": row["lldp-port-id"] if row["lldp-port-id-subtype"] == "interface-name" else
                row.get("lldp-port-description") or row["lldp-port-id"]})
    return row, row["lldp-ttl"]


# ---- CDP ----
def _sum(data, usual=False):
    """The checksum of the Internet protocols. In a packet of odd length CDP takes the last byte as the low half of a word,
    while some routers do what is usual elsewhere."""
    if len(data) % 2 and usual:
        data += b"\0"
    if len(data) % 2:
        last = data[-1]
        data = data[:-1] + (struct.pack("!H", last) if last < 128 else struct.pack("!h", last - 256 - 1))
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def cdp(link, me):
    addresses = [b"\x01\x01\xcc" + struct.pack("!H", 4) + link.v4.ip.packed] if link.v4 else []
    if link.v6:
        addresses.append(b"\x02\x08" + bytes.fromhex("aaaa0300000086dd") + struct.pack("!H", 16) + link.v6.packed)
    # Bit 0 is a router, bit 3 a switch.
    enabled = (me["enabled"] >> 4 & 1) | (me["enabled"] >> 2 & 1) << 3
    fields = ((1, me["identity"].encode()[:128]), *(((2, struct.pack("!I", len(addresses)) + b"".join(addresses)),) if addresses else ()),
              (3, link.name.encode()), (4, struct.pack("!I", enabled)), (5, me["version"].encode()[:128]), (6, me["platform"].encode()[:64]))
    body = b"".join(struct.pack("!HH", kind, len(value) + 4) + value for kind, value in fields)
    body = bytes((1, min(255, 4 * me["interval"]))) + b"\0\0" + body
    body = body[:2] + struct.pack("!H", _sum(body)) + body[4:]
    return CDP_GROUP + link.mac + struct.pack("!H", len(SNAP) + len(body)) + SNAP + body


def _read_cdp(data):
    plain = data[:2] + b"\0\0" + data[4:]
    if len(data) < 8 or data[0] not in (1, 2) or int.from_bytes(data[2:4], "big") not in (_sum(plain), _sum(plain, True)):
        raise ValueError("Not CDP")
    pos, row = 4, {"discovered-by": "cdp"}
    while pos + 4 <= len(data):
        kind, size = struct.unpack_from("!HH", data, pos)
        value = data[pos + 4:pos + size]
        if size < 4 or len(value) != size - 4:
            raise ValueError("Cut off")
        pos += size
        if kind in (1, 3, 5, 6):
            row[{1: "identity", 3: "interface-name", 5: "version", 6: "platform"}[kind]] = text(value)
        elif kind == 2:
            spot = 4
            while spot + 2 <= len(value):
                protocol = value[spot + 2:spot + 2 + value[spot + 1]]
                spot += 2 + value[spot + 1]
                length = int.from_bytes(value[spot:spot + 2], "big")
                raw, spot = value[spot + 2:spot + 2 + length], spot + 2 + length
                _place(row, _address(1 if protocol == b"\xcc" else 2 if protocol[-2:] == b"\x86\xdd" else 0, raw))
    if not row.get("identity"):
        raise ValueError("A device without a name")
    return row, data[1]


def read(frame):
    """What a neighbor told: its row and for how many seconds that holds, or None. 0 seconds: it says farewell."""
    source = frame[6:12]
    if len(source) != 6 or source[0] & 1 or not any(source):
        return None
    kind, body = int.from_bytes(frame[12:14], "big"), frame[14:]
    try:
        if frame[:6] == CDP_GROUP and kind < 1536 and body[:8] == SNAP and kind <= len(body):
            row, holds = _read_cdp(body[8:kind])
        elif kind == LLDP_TYPE:
            row, holds = _read_lldp(body)
        else:
            return None
    except (ValueError, IndexError, struct.error):
        return None
    return {**row, "mac-address": source.hex(":").upper()}, holds
