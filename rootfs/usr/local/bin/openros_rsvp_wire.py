# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""IPv4 RSVP-TE object codec for explicit unicast LSPs (RFC 2205, 2210 and 3209).

No raw payloads are relayed between peers. Supports strict /32 EROs,
controlled-load FF and up to two SE filters sharing a reservation.
"""
import ipaddress as ip
import math
import struct

PATH, RESV, PATH_ERR, RESV_ERR, PATH_TEAR, RESV_TEAR = 1, 2, 3, 4, 5, 6
ERROR_SPEC = 6
HELLO = 20
HELLO_CLASS, HELLO_REQUEST, HELLO_ACK = 22, 1, 2
PATH_ERRORS = {(1, 2): "Insufficient bandwidth", (24, 2): "Invalid strict hop",
               (2, 0): "Policy control failure",
               (24, 5): "Downstream path unavailable", (24, 7): "Recorded route loop"}
SESSION, HOP, TIME, STYLE, FLOW, FILTER, SENDER, TSPEC = 1, 3, 5, 8, 9, 10, 11, 12
LABEL, REQUEST, ERO, RRO, ATTR = 16, 19, 20, 21, 207
FAST_REROUTE = 205
PROTECTION = struct.Struct("!BBBBfIII")
TYPES = {SESSION:7, HOP:1, TIME:1, ERROR_SPEC:1, STYLE:1, FLOW:2, FILTER:7, SENDER:7, TSPEC:2,
         LABEL:1, REQUEST:1, ERO:1, RRO:1, ATTR:7, FAST_REROUTE:1}
U32 = struct.Struct("!I")
BUCKET = struct.Struct("!HHBBHBBHfffII")
TTL = 64


def address(value):
    addr = ip.IPv4Address(value)
    if addr.is_multicast or addr.is_loopback or addr.is_reserved or addr.is_unspecified or int(addr) >> 24 == 0:
        raise ValueError("Use a unicast RSVP address")
    return str(addr)


def _ip(value):
    return ip.IPv4Address(address(value)).packed


def checksum(data):
    total = sum(t[0] for t in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def _obj(tag, body, subtype=None):
    return struct.pack("!HBB", len(body)+4, tag, subtype or TYPES[tag]) + body


def style(state):
    return 18 if state.get("flags",0) & 4 else 10


def hello(source, destination, ack=False):
    if not source:
        raise ValueError("Missing local HELLO instance")
    data = struct.pack("!BBHBBHHBBII", 16,HELLO,0,1,0,20,12,HELLO_CLASS,
                       HELLO_ACK if ack else HELLO_REQUEST,source,destination)
    return data[:2] + struct.pack("!H",checksum(data) or 65535) + data[4:]


def _route(tag, hops, details=None):
    if not hops:
        return b""
    if len(hops) > 32 or len(hops) != len(set(hops)):
        raise ValueError("Excessive or repeated RSVP hops")
    data = bytearray()
    for hop in hops:
        flags, label = (details or {}).get(hop,(0,None))
        data.extend(struct.pack("!BB4sBB",1,8,_ip(hop),32,flags))
        if label is not None:
            # Label objects use the platform-wide LFIB and C-Type 1.
            data.extend(struct.pack("!BBBBI",3,8,1,1,label))
    return _obj(tag,bytes(data))


def wire_rate(bits):
    """Use a representable token rate at or below the configured budget."""
    packed = struct.pack("!f", bits / 8)
    actual = struct.unpack("!f", packed)[0] * 8
    if actual > bits:
        packed = U32.pack(U32.unpack(packed)[0] - 1)
        actual = struct.unpack("!f", packed)[0] * 8
    return round(actual)


def _bucket(kind, rate):
    bps = rate / 8
    return _obj(kind, BUCKET.pack(0, 7, 1 if kind == TSPEC else 5, 0, 6, 127, 0, 5,
                                  bps, max(1500, bps / 10), float("inf"), 1, 1500))


def packet(kind, state, local, lih, interval, *, hops=(), label=None, record=(), details=None, error=None,
           second_lsp=None):
    destination, tid, ext, source, lsp = state["key"]
    session = struct.pack("!4sHHI", _ip(destination), 0, tid, ext)
    sender = struct.pack("!4sHH", _ip(source), 0, lsp)
    body = _obj(SESSION, session)
    if kind != PATH_ERR:
        body += _obj(HOP, _ip(local) + U32.pack(lih))
    if kind in (PATH_ERR, RESV_ERR):
        node, code, value = error
        if (code, value) not in PATH_ERRORS:
            raise ValueError("Unsupported RSVP error")
        body += _obj(ERROR_SPEC, struct.pack("!4sBBH", _ip(node), 0, code, value))
    if kind in (PATH, RESV):
        body += _obj(TIME, U32.pack(interval * 1000))
    if kind == PATH:
        name = state["name"].encode("ascii")
        name += bytes(-len(name) % 4)
        attr = bytes([state["setup"], state["holding"], state.get("flags",0), len(name)]) + name
        body += _route(ERO, hops) + _obj(REQUEST, U32.pack(0x0800))
        masks = state.get("affinity",(0,0,0))
        if any(masks):
            body += _obj(ATTR,struct.pack("!III",*masks)+attr,1)
        else:
            body += _obj(ATTR,attr)
        if state.get("fast"):
            body += _obj(FAST_REROUTE,state["fast"])
        body += _obj(SENDER, sender) + _bucket(TSPEC, state["rate"]) + _route(RRO, record,details)
    elif kind in (PATH_TEAR, PATH_ERR):
        body += _obj(SENDER, sender) + _bucket(TSPEC, state["rate"])
    elif kind in (RESV, RESV_ERR, RESV_TEAR):
        body += _obj(STYLE,U32.pack(style(state)))
        if kind != RESV_TEAR:
            body += _bucket(FLOW, state["rate"])
        body += _obj(FILTER, sender)
        if kind == RESV:
            body += _obj(LABEL, U32.pack(label)) + _route(RRO, record,details)
            if second_lsp is not None:
                # Only identical downstream EROs can use a common label.
                # Transit checks the second reservation before advertising it.
                if style(state)!=18 or second_lsp==lsp or (label!=0 and not 16<=label<=1048575):
                    raise ValueError("Invalid common-label shared reservation")
                body += _obj(FILTER,struct.pack("!4sHH",_ip(source),0,second_lsp))
                body += _obj(LABEL,U32.pack(label)) + _route(RRO,record,details)
    else:
        raise ValueError("Unsupported message")
    data = struct.pack("!BBHBBH", 16, kind, 0, TTL, 0, len(body)+8) + body
    return data[:2] + struct.pack("!H", checksum(data) or 65535) + data[4:]


def _unroute(data, details=None):
    if len(data) % 8 or len(data) > (512 if details is not None else 256):
        raise ValueError("Invalid route length")
    hops = []
    label_seen = False
    for i in range(0,len(data),8):
        kind, length, addr, bits, flags = struct.unpack_from("!BB4sBB",data,i)
        if details is not None and kind == 3:
            _,_,scope,ctype,label = struct.unpack_from("!BBBBI",data,i)
            if not hops or label_seen or length != 8 or scope > 1 or ctype != 1 or label > 1048575:
                raise ValueError("Invalid recorded label")
            label_seen = True
            # A per-interface label is not a platform-wide repair label.
            details[hops[-1]] = (details[hops[-1]][0],label if scope else None)
            continue
        if (kind,length,bits) != (1,8,32) or flags & (0xf0 if details is not None else 0xff):
            raise ValueError("Only strict IPv4 /32 hop records are supported")
        hops.append(address(addr))
        label_seen = False
        if details is not None:
            details[hops[-1]] = (flags,None)
    if len(hops)>32 or len(set(hops)) != len(hops):
        raise ValueError("Route loop")
    return tuple(hops)


def decode(data):
    if len(data) < 8 or len(data) > 4096 or len(data) % 4:
        raise ValueError("Invalid RSVP length")
    version, kind, check, ttl, _, total = struct.unpack_from("!BBHBBH", data)
    if (version != 16 or kind not in (PATH, RESV, PATH_ERR, RESV_ERR, PATH_TEAR, RESV_TEAR, HELLO) or not ttl
            or total != len(data) or not check or checksum(data)):
        raise ValueError("Invalid RSVP header")
    if kind == HELLO:
        if total != 20:
            raise ValueError("Unexpected HELLO length")
        length, tag, subtype, src, dst = struct.unpack_from("!HBBII",data,8)
        if length != 12 or tag != HELLO_CLASS or subtype not in (HELLO_REQUEST,HELLO_ACK):
            raise ValueError("Invalid HELLO object")
        return {"kind":kind,"ack":subtype == HELLO_ACK,"source":src,"destination":dst}
    tags, offset, masks = {}, 8, (0,0,0)
    extra = {}
    while offset < total:
        length, tag, sub = struct.unpack_from("!HBB", data, offset)
        if extra or kind==RESV and tag==FILTER and FILTER in tags:
            expected = FILTER if not extra else LABEL if LABEL not in extra else RRO
            if (tag!=expected or tag in extra or sub!=TYPES[tag] or length<4 or length%4 or offset+length>total
                    or LABEL not in tags or tags.get(STYLE)!=U32.pack(18) or FLOW not in tags):
                raise ValueError("Invalid second SE descriptor")
            extra[tag] = data[offset+4:offset+length]
            offset += length
            continue
        if length < 4 or length % 4 or offset + length > total or tag in tags:
            raise ValueError("Invalid RSVP object")
        if tag == ATTR and sub == 1:
            if length < 20:
                raise ValueError("Missing resource affinities")
            masks = struct.unpack_from("!III",data,offset+4)
            tags[tag] = data[offset+16:offset+length]
            offset += length
            continue
        if TYPES.get(tag) != sub:
            raise ValueError("Unsupported RSVP object")
        tags[tag] = data[offset+4:offset+length]
        offset += length
    allowed = {PATH: {TIME, REQUEST, ATTR, SENDER, TSPEC, ERO, RRO, FAST_REROUTE},
               RESV: {TIME, STYLE, FLOW, FILTER, LABEL, RRO},
               PATH_ERR: {ERROR_SPEC, SENDER, TSPEC},
               RESV_ERR: {ERROR_SPEC, STYLE, FLOW, FILTER},
               PATH_TEAR: {SENDER, TSPEC}, RESV_TEAR: {STYLE, FILTER, FLOW}}[kind]
    if tags.keys() - allowed - ({SESSION} if kind == PATH_ERR else {SESSION,HOP}):
        raise ValueError("Unexpected object")
    try:
        dst, _, tid, ext = struct.unpack("!4sHHI", tags[SESSION])
        sender = kind in (PATH, PATH_TEAR, PATH_ERR)
        src, _, lsp = struct.unpack("!4sHH", tags[SENDER if sender else FILTER])
        details = {}
        result = {"key": (address(dst), tid, ext, address(src), lsp), "kind": kind,
                  "record": _unroute(tags.get(RRO, b""),details), "details":details}
        if kind in (PATH_ERR, RESV_ERR):
            node, flags, code, value = struct.unpack("!4sBBH", tags[ERROR_SPEC])
            if flags or (code,value) not in PATH_ERRORS:
                raise ValueError("Unsupported RSVP error")
            result["error"] = (address(node),code,value)
        if kind != PATH_ERR:
            hop, lih = struct.unpack("!4sI", tags[HOP])
            result.update(hop=address(hop), lih=lih)
        if kind in (RESV, RESV_TEAR, RESV_ERR):
            result["style"] = U32.unpack(tags[STYLE])[0]
            if result["style"] not in (10,18):
                raise ValueError("Expected FF or SE reservation style")
        if kind in (RESV_TEAR, PATH_TEAR):
            return result
        if kind in (PATH,RESV):
            refresh = U32.unpack(tags[TIME])[0]
            if not 1000 <= refresh <= 360000:
                raise ValueError("Unexpected refresh timer")
            result["interval"] = refresh / 1000
        bucket = BUCKET.unpack(tags[TSPEC if sender else FLOW])
        if bucket[:8] != (0,7,1 if sender else 5,0,6,127,0,5):
            raise ValueError("Expected an IntServ token bucket")
        rate, burst, peak, minimum, maximum = bucket[8:]
        if (not 0 <= rate <= 125000000000 or not math.isfinite(burst) or burst < 0 or
                math.isnan(peak) or peak < 0 or minimum > maximum or maximum > 65535):
            raise ValueError("Invalid traffic specification")
        result["rate"] = round(rate * 8)
        if kind in (PATH_ERR,RESV_ERR):
            return result
        if kind == PATH:
            if U32.unpack(tags[REQUEST])[0] & 65535 != 0x0800:
                raise ValueError("Only IPv4 label requests are supported")
            attr = tags.get(ATTR, bytes([7,7,0,0]))
            setup, holding, flags, size = struct.unpack_from("!BBBB", attr)
            if flags & ~0x1f or max(setup,holding) > 7 or size != len(attr)-4 or size > 128:
                raise ValueError("Unsupported tunnel attributes")
            name = attr[4:].rstrip(b"\0").decode("ascii")
            if name and not name.isprintable():
                raise ValueError("Invalid session name")
            fast = tags.get(FAST_REROUTE)
            if fast is not None:
                pri,hold,_,method,bw,*_masks = PROTECTION.unpack(fast)
                if (pri>7 or hold>pri or method & ~3 or not 0<=bw<=125000000000):
                    raise ValueError("Invalid fast reroute request")
            result["fast"] = fast
            result["affinity"] = masks
            result.update(name=name, setup=setup, holding=holding, flags=flags, hops=_unroute(tags.get(ERO,b"")),
                          recording=RRO in tags)
        else:
            label = U32.unpack(tags[LABEL])[0]
            if label not in (0,3) and not 16 <= label <= 1048575:
                raise ValueError("Unsupported downstream label")
            result["label"] = label
            if extra:
                other,_,second = struct.unpack("!4sHH",extra[FILTER])
                label = U32.unpack(extra[LABEL])[0]
                if other!=src or second==lsp or (label not in (0,3) and not 16<=label<=1048575):
                    raise ValueError("Invalid second SE filter or label")
                details = {}
                record = _unroute(extra.get(RRO,b""),details)
                result["additional"] = {**result,"key":(*result["key"][:4],second),
                                        "record":record,"details":details,"label":label}
        return result
    except (KeyError, struct.error) as exc:
        raise ValueError("Missing or malformed RSVP object") from exc
