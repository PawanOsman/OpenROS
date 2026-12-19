# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bounded BGP-4 codecs for the RFC 4761 L2VPN/VPLS family only.

https://www.rfc-editor.org/rfc/rfc4761#section-3.2
https://www.rfc-editor.org/rfc/rfc4760
https://www.rfc-editor.org/rfc/rfc4271
https://www.rfc-editor.org/rfc/rfc6793
https://datatracker.ietf.org/doc/html/draft-ietf-bess-vpls-multihoming-07
"""
from ipaddress import IPv4Address
from struct import pack, unpack

MARKER = b"\xff" * 16
FAMILY = pack("!HB", 25, 65)
CAPABILITY = pack("!HBB", 25, 0, 65)
OPEN, UPDATE, NOTIFICATION, KEEPALIVE, REFRESH = range(1, 6)
AS_TRANS = 23456
DOWN, FLUSH = 0x80, 0x20


class ProtocolError(ValueError):
    def __init__(self, code, subcode=0):
        self.code, self.subcode = code, subcode
        super().__init__(f"BGP error {code}/{subcode}")


def number(data):
    return int.from_bytes(data, "big")


def address(text):
    ip = IPv4Address(text)
    if int(ip) < 1 << 24 or ip.is_multicast or ip.is_loopback or ip.is_reserved or ip.is_link_local:
        raise ValueError("Expected a unicast IPv4 address")
    return ip


def target(text, community=False):
    """RD types 0, 1, 2 or corresponding transitive route targets."""
    admin, _, local = text.partition(":")
    if not local.isascii() or not local.isdecimal() or len(local) > 10 or str(int(local)) != local:
        raise ValueError("Use canonical AS:number or IPv4:number")
    slot = int(local)
    if "." in admin:
        kind, owner = 1, address(admin).packed
    elif admin.isascii() and admin.isdecimal() and len(admin) <= 10 and str(int(admin)) == admin and 1 <= int(admin) < 0xffffffff:
        kind = 2 if int(admin) > 65535 else 0
        owner = int(admin).to_bytes(4 if kind else 2, "big")
    else:
        raise ValueError("Invalid route distinguisher or target")
    if slot >= 1 << (8 * (6 - len(owner))):
        raise ValueError("Route target local number is too large")
    prefix = bytes((kind, 2)) if community else bytes((0, kind))
    return prefix + owner + slot.to_bytes(6 - len(owner), "big")


def targets(text):
    parts = text.split(",")
    if len(parts) > 8 or len(set(parts)) != len(parts):
        raise ValueError("Use one to eight distinct comma-separated route targets")
    return tuple(target(s, True) for s in parts)


def display(value, community=False):
    kind = value[0 if community else 1]
    if kind not in (0, 1, 2) or not community and value[0]:
        return value.hex()
    split = 6 if kind else 4
    admin = IPv4Address(value[2:6]) if kind == 1 else number(value[2:split])
    return f"{admin}:{number(value[split:])}"


def message(kind, payload=b""):
    return MARKER + pack("!HB", 19 + len(payload), kind) + payload


def header(data):
    if data[:16] != MARKER:
        raise ProtocolError(1, 1)
    size, kind = unpack("!HB", data[16:])
    if kind not in (OPEN, UPDATE, NOTIFICATION, KEEPALIVE, REFRESH):
        raise ProtocolError(1, 3)
    if (not (0, 29, 23, 21, 19, 23)[kind] <= size <= 4096
            or kind == KEEPALIVE and size != 19 or kind == REFRESH and size != 23):
        raise ProtocolError(1, 2)
    return kind, size - 19


def hello(peer):
    asn = peer["as"]
    caps = b"\x01\x04" + CAPABILITY + b"\x41\x04" + pack("!I", asn) + b"\x02\x00"
    param = bytes((2, len(caps))) + caps
    return message(OPEN, pack("!BHH4sB", 4, asn if asn <= 65535 else AS_TRANS, peer["hold-time"],
                              address(peer["router-id"]).packed, len(param)) + param)


def external(peer):
    return peer.get("remote-as", peer["as"]) != peer["as"]


def permitted(peer, service):
    names = peer.get("services", "")
    return service["name"] in names.split(",") if names else not external(peer)


def _tlvs(data):
    while data:
        if len(data) < 2 or data[1] + 2 > len(data):
            raise ProtocolError(2, 4)
        yield data[0], data[2:2 + data[1]]
        data = data[2 + data[1]:]


def accept(peer, data, negotiated=None):
    version, small, hold, router, length = unpack("!BHH4sB", data[:10])
    if version != 4:
        raise ProtocolError(2, 1)
    if length != len(data) - 10:
        raise ProtocolError(2, 4)
    families, asn = [], None
    for kind, payload in _tlvs(data[10:]):
        if kind != 2:
            raise ProtocolError(2, 4)
        for code, value in _tlvs(payload):
            if code == 1:
                families.append(value)
            elif code == 2:
                if value:
                    raise ProtocolError(2, 4)
                if negotiated is not None:
                    negotiated.add(REFRESH)
            elif code == 65:
                if len(value) != 4 or asn is not None:
                    raise ProtocolError(2, 2)
                asn = number(value)
    if CAPABILITY not in families:
        raise ProtocolError(2, 7)
    expected = peer.get("remote-as", peer["as"])
    if (small != (expected if expected < 65536 else AS_TRANS)
            or (asn if asn is not None else small) != expected
            or asn is None and peer["as"] > 65535):
        raise ProtocolError(2, 2)
    if not number(router) or str(IPv4Address(router)) == peer["router-id"]:
        raise ProtocolError(2, 3)
    if hold < 15:
        raise ProtocolError(2, 6)
    return min(hold, peer["hold-time"]), str(IPv4Address(router)), asn is not None


def nlri(service, ce=False):
    if ce:
        # CE membership only. These seven zero octets are deliberately
        # not a bottom-of-stack label and may never instantiate a PW.
        return pack("!H8sH7x", 17, target(service["route-distinguisher"]), service["ce-id"])
    label = (service["label-base"] << 4 | 1).to_bytes(3, "big")
    return pack("!H8sHHH3s", 17, target(service["route-distinguisher"]), service["site-id"],
                service["block-offset"], service["block-size"], label)


def _attribute(flags, code, payload):
    return bytes((flags, code, len(payload))) + payload


def _single_as(asn, four_octet):
    # AS_SEQUENCE, one originating AS. Never synthesize an AS_TRANS path.
    return b"\x02\x01" + asn.to_bytes(4 if four_octet else 2, "big")


def advertise(service, peer, four_octet, ce=False):
    # Attribute order follows the MP-BGP convention. No IPv4 unicast NLRI.
    reach = FAMILY + b"\x04" + address(peer["local-address"]).packed + b"\x00" + nlri(service, ce)
    ext = b"".join(targets(service["export-route-targets"]))
    flags = vp = 0
    if service.get("ce-id"):
        vp = service["local-pref"]
        if service.get("_down"):
            flags = DOWN
        elif ce and service.get("_df"):
            flags = FLUSH
        ext += pack("!BB4sH", 1, 3, address(peer["router-id"]).packed, 0)
    ext += pack("!HBBHH", 0x800a, 19, flags, service["pw-l2mtu"], vp)
    path = _single_as(peer["as"], four_octet) if external(peer) else b""
    pref = b"" if external(peer) else _attribute(0x40, 5, pack("!I", service["local-pref"]))
    attrs = (_attribute(0x80, 14, reach) + _attribute(0x40, 1, b"\x00")
             + _attribute(0x40, 2, path) + pref + _attribute(0xc0, 16, ext))
    return message(UPDATE, pack("!HH", 0, len(attrs)) + attrs)


def withdraw(prefix):
    attrs = _attribute(0x80, 15, FAMILY + prefix)
    return message(UPDATE, pack("!HH", 0, len(attrs)) + attrs)


def end_of_rib(data):
    """RFC 4724 MP end marker, accepting standard and extended attribute lengths."""
    return (len(data) in (10, 11) and not number(data[:2]) and number(data[2:4]) == len(data) - 4
            and _attributes(data[4:]) == {15: FAMILY})


def _attributes(data):
    attrs = {}
    while data:
        if len(data) < 3:
            raise ProtocolError(3, 1)
        flags, code = data[:2]
        pos = 4 if flags & 16 else 3
        end = pos + number(data[2:pos])
        if end > len(data) or code in attrs:
            raise ProtocolError(3, 1)
        if code in (1, 2, 3, 5, 6):
            if flags & 0xe0 != 0x40:
                raise ProtocolError(3, 4)
        elif not flags & 0x80:
            raise ProtocolError(3, 2)
        elif code in (14, 15) and flags & 0xe0 != 0x80 or code == 16 and not flags & 0x40:
            raise ProtocolError(3, 4)
        attrs[code] = data[pos:end]
        data = data[end:]
    return attrs


def _blocks(data, removing=False):
    while data:
        length = number(data[:2])
        if length not in (12, 17) or len(data) < length + 2:
            raise ProtocolError(3, 10)
        raw, data = data[2:2 + length], data[2 + length:]
        if length == 12:  # RFC 6074 BGP-AD uses a different signaling plane.
            continue
        rd, site, offset, size, label = unpack("!8sHHH3s", raw)
        base = number(label) >> 4
        ce = not offset and not size and not number(label)
        if not removing and (not site or not ce and (
                not size or offset + size > 65536 or base < 16 or base + size > 1048576)):
            raise ProtocolError(3, 10)
        yield (rd, site, offset), (size, base)


def update(data, peer, four_octet, *, refused=None):
    """Decode a whole UPDATE before modifying a session's private Adj-RIB-In."""
    if number(data[:2]) or len(data) != number(data[2:4]) + 4:
        raise ProtocolError(3, 1)
    attrs = _attributes(data[4:])
    removed, added = set(), {}
    if 15 in attrs:
        if attrs[15][:3] != FAMILY:
            raise ProtocolError(3, 9)
        removed.update(key for key, _ in _blocks(attrs[15][3:], True))
    if 14 not in attrs:
        if refused is not None:
            refused.difference_update(removed)
        return removed, added
    reach = attrs[14]
    if len(reach) < 9 or reach[:4] != FAMILY + b"\x04":
        raise ProtocolError(3, 8)
    if not {1, 2} <= attrs.keys() or attrs[1] not in (b"\0", b"\1", b"\2"):
        raise ProtocolError(3, 3)
    if external(peer):
        # Exact equality also excludes local-AS loops, AS_SETs, transit,
        # prepend, confederation and alternate-width encodings. Ignore
        # external LOCAL_PREF and reject aggregate/reflected routes.
        eligible = (attrs[2] == _single_as(peer["remote-as"], four_octet)
                    and attrs[1] == b"\0" and reach[4:8] == address(peer["remote-address"]).packed
                    and not {6, 7, 9, 10, 17, 18}.intersection(attrs))
        preference = None
    else:
        if len(attrs.get(5, b"")) != 4:
            raise ProtocolError(3, 3)
        eligible = not attrs[2] and 17 not in attrs
        preference = number(attrs[5])
    ext = attrs.get(16, b"")
    if len(ext) % 8:
        raise ProtocolError(3, 9)
    values = [ext[i:i+8] for i in range(0, len(ext), 8)]
    rt = frozenset(v for v in values if v[0] in (0, 1, 2) and v[1] == 2)
    info = [v for v in values if v[:2] == b"\x80\x0a"]
    origins = {v[2:6] for v in values if v[:2] == b"\x01\x03"}
    rejected = set()
    for key, (size, base) in _blocks(reach[9:]):
        # A replacement with an ineligible path must remove the prior one.
        removed.add(key)
        if key in added or key in rejected:
            raise ProtocolError(3, 10)
        if (not eligible or not 1 <= len(rt) <= 16 or len(info) != 1 or len(origins) > 1
                or info[0][2] != 19 or info[0][3] & 3):
            rejected.add(key)
            continue
        added[key] = {"next-hop": str(IPv4Address(reach[4:8])), "targets": rt,
                      "mtu": number(info[0][4:6]), "local-pref": preference,
                      "origin": attrs[1][0], "route-origin": next(iter(origins), b""),
                      "down": bool(info[0][3] & DOWN), "flush": bool(info[0][3] & FLUSH),
                      "vp": number(info[0][6:8]),
                      "size": size, "base": base, "originator": attrs.get(9, b"")}
    if refused is not None:
        # Separate an unsupported replacement from an explicit withdrawal.
        # A protection partner must not win by misreading rejected NLRI as absence.
        refused.difference_update(removed)
        refused.update(rejected)
    return removed, added
