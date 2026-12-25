# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""DHCPv6 relay for clients and explicitly enrolled downstream relay agents."""
import hashlib
import ipaddress as ip
import json
import select
import socket
import struct
import sys
import time

from openros_dhcp6_client import option, parse, single, success, MAX_PACKET
from openros_dhcp import interval
from openros_dhcp_edge import RUN, _link, server6
from openros_network import atomic


def listener(dev, downstream):
    index = socket.if_nametoindex(dev)
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode() + b"\0")
    sock.bind(("::", 547))
    if downstream:
        group = ip.IPv6Address("ff02::1:2").packed + struct.pack("@I", index)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, group)
    sock.setblocking(False)
    return sock, index


def _prefixes(values):
    for raw in values.get(25, ()):
        if len(raw) < 12:
            continue
        nested = parse(raw[12:])
        if not success(nested):
            continue
        for item in nested.get(26, ()):
            preferred, valid, length, address = struct.unpack_from("!IIB16s", item)
            network = ip.IPv6Network((ip.IPv6Address(address), length))
            if (length and preferred <= valid and not network.is_multicast and not network.is_link_local
                    and not network.network_address.is_unspecified and success(parse(item[25:]))):
                yield raw[:4].hex(), str(network), preferred, valid


def delegated(values):
    for _, network, _, valid in _prefixes(values):
        yield network, valid


def record(bindings, relay, peer, values, now, released=None, *, client=None, depth=0):
    if not relay.get("store-relayed-bindings") or not success(values):
        return
    owner = hashlib.sha256(single(values, 1)).hexdigest()
    if released is not None:
        # Release replies commonly contain only status. Only revoke the
        # requested IA_PD prefixes after a matching successful server reply.
        failed = {raw[:4].hex() for raw in values.get(25, ()) if len(raw) < 12 or not success(parse(raw[12:]))}
        for iaid, prefix in released:
            key = relay[".id"], prefix
            entry = bindings.get(key)
            if (entry and iaid not in failed and entry["peer-address"] == peer and
                    entry.get("iaid") == iaid and entry.get("owner") == owner):
                del bindings[key]
        return
    for iaid, prefix, preferred, valid in list(_prefixes(values)):
        key = relay[".id"], prefix
        if not valid:
            if (bindings.get(key, {}).get("owner") == owner and bindings[key].get("iaid") == iaid
                    and bindings[key].get("peer-address")==peer):
                bindings.pop(key, None)
        elif key in bindings or len(bindings) < 2048:
            uid = hashlib.sha256("|".join(key).encode()).hexdigest()[:8].upper()
            bindings[key] = {".id": "*" + uid, "relay": key[0], "prefix": prefix, "peer-address": peer,
                             "client-address":client or peer, "relay-depth":depth,
                             "expiry": now + valid, "seen": now, "iaid": iaid,
                             "owner": owner, "preferred-until": now + preferred}


def _neighbor(index, peer):
    """Read one IPv6 neighbor. A DUID need not contain the MAC of this link."""
    # RTM_GETNEIGH, NDA_DST. Never send a neighbor solicitation on a cache miss.
    request = struct.pack("=BBHiHBBHH16s", socket.AF_INET6, 0, 0, index, 0, 0, 0, 20, 1, peer)
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as nl:
            nl.settimeout(.025)
            nl.sendto(struct.pack("=IHHII", 16 + len(request), 30, 1, 1, 0) + request, (0, 0))
            raw, sender = nl.recvfrom(4096)
        length, kind, _, seq, _ = struct.unpack_from("=IHHII", raw)
        if sender[0] or seq != 1 or kind != 28 or not 28 <= length <= len(raw):
            return None
        family, _, _, link, state, _, _ = struct.unpack_from("=BBHiHBB", raw, 16)
        if family != socket.AF_INET6 or link != index or not state & 0xde:
            return None
        attrs, offset = {}, 28
        while offset + 4 <= length:
            size, key = struct.unpack_from("=HH", raw, offset)
            if size < 4 or offset + size > length:
                return None
            attrs[key] = raw[offset + 4:offset + size]
            offset += (size + 3) & ~3
        mac = attrs.get(2, b"")
        if attrs.get(1) == peer and len(mac) == 6 and not mac[0] & 1 and any(mac):
            return mac
    except (OSError, struct.error):
        pass
    return None


def _extra_options(row, index, peer):
    conditional = row.get("mac-required", ())
    mac = _neighbor(index, peer) if conditional and peer is not None else None
    extras = {}
    for code, value in row["options"]:
        if code in conditional and not mac:
            continue
        if code == 79:
            if mac:
                extras[code] = b"\x00\x01" + mac
        else:
            extras[code] = bytes.fromhex(value)
    return b"".join(option(code, value) for code, value in extras.items()), extras.get(18)


def _unwrap(data,kind):
    """Fingerprint each nested return path, including echoed Interface-IDs."""
    path = hashlib.sha256()
    depth, expected, client = 0, None, None
    while data and data[0]==kind:
        if len(data)<42 or depth>=32 or data[1]>=32 or expected is not None and data[1]!=expected:
            raise ValueError("Invalid DHCPv6 relay hop count")
        expected = data[1]-1
        depth += 1
        client = ip.IPv6Address(data[18:34])
        if client.is_multicast or client.is_unspecified or client.is_loopback or client.ipv4_mapped is not None:
            raise ValueError("Invalid relay peer")
        relay = parse(data[34:])
        interface_id = single(relay,18,b"")
        path.update(data[1:34]+option(18,interface_id))
        data = single(relay,9)
    if len(data)<4 or expected not in (None,-1):
        raise ValueError("Incomplete relay chain")
    return data,depth,path.digest(),str(client) if client else None


def main():
    rows = json.loads((RUN/"r6.json").read_text())
    upstream, up_index = listener(rows[0]["upstream-interface"], False)
    servers = rows[0]["dhcp-server"].split(",")
    sockets, links, by_peer = {}, {}, {}
    for row in rows:
        dev = row["interface"]
        addresses = [a for a in _link(dev, 6) if not ip.IPv6Address(a).is_link_local]
        link = server6._unicast(row.get("link-address", addresses[0]))
        if str(link) not in addresses or link.packed in links:
            raise ValueError("each downstream link needs its own assigned address")
        sock, index = listener(dev, True)
        links[link.packed] = sock, index, row
        sockets[sock] = link.packed
        for value in row.get("trusted-relays","").split(","):
            if value and not ip.IPv6Address(value).is_link_local:
                by_peer[ip.IPv6Address(value).packed] = link.packed
    pending, bindings = {}, {}
    # What each relay sent on: [requests, replies]. An older count has nothing to do with it.
    passed, told = {row[".id"]: [0, 0] for row in rows}, None
    (RUN/"r6.zero").unlink(missing_ok=True)
    dirty, flush = False, time.monotonic() + 1
    atomic(RUN/"r6.status", "[]")
    while True:
        ready = select.select([upstream, *sockets], [], [], 1)[0]
        now = time.monotonic()
        if now >= flush:
            pending = {k: v for k, v in pending.items() if v[0] > now}
            active = {k: v for k, v in bindings.items() if v["expiry"] > now}
            if dirty or len(active) != len(bindings):
                atomic(RUN/"r6.status", json.dumps(list(active.values())))
            bindings, dirty, flush = active, False, now + 1
            if json.dumps(passed) != told:
                told = json.dumps(passed)
                atomic(RUN/"r6.count", told)
        for sock in ready:
            try:
                data, address = sock.recvfrom(MAX_PACKET + 1)
                peer, port = address[:2]
                if not 4 <= len(data) <= MAX_PACKET:
                    continue
                if sock != upstream:
                    client = ip.IPv6Address(peer)
                    link = sockets[sock]
                    _, index, row = links[link]
                    nested = data[0]==12
                    if nested:
                        if port!=547 or peer not in row.get("trusted-relays","").split(","):
                            continue
                    elif port!=546 or not client.is_link_local:
                        continue
                    query,depth,route,_ = _unwrap(data,12)
                    if query[0] not in (1,3,4,5,6,8,9,11):
                        continue
                    values = parse(query[4:])
                    if "delay-threshold" in row and int.from_bytes(single(values, 8, b""), "big") < 100 * interval(row["delay-threshold"]):
                        continue
                    duid = single(values, 1, b"")
                    if len(duid) > 130 or not duid and query[0] != 11:
                        continue
                    key = link, client.packed, query[1:4], duid, route
                    if len(pending) >= 4096 and key not in pending:
                        continue
                    entry = pending.get(key)
                    if entry and now < entry[1] + 0.3:
                        continue
                    extras, expected_id = _extra_options(row,index,None if nested else client.packed)
                    wire_link = link if client.is_link_local else bytes(16)
                    packet = bytes((12,depth)) + wire_link + client.packed + extras + option(9, data)
                    if len(packet) > MAX_PACKET:
                        continue
                    server_id = single(values, 2, b"")
                    if query[0] in (3, 5, 8, 9) and not server_id:
                        continue
                    released = ([(iaid, p) for iaid, p, _, _ in _prefixes(values)] if query[0] == 8 else None)
                    pending[key] = now + 120, now, query[0], expected_id, server_id, released, wire_link, values.get(14)==[b""]
                    passed[row[".id"]][0] += 1
                    for server in servers:
                        try:
                            upstream.sendto(packet, (server, 547, 0, up_index))
                        except OSError:
                            continue
                    continue
                if peer not in servers or port != 547 or data[0]!=13 or len(data) < 42:
                    continue
                wire_link, client = data[2:18], data[18:34]
                link = wire_link if any(wire_link) else by_peer.get(client)
                if link not in links:
                    continue
                downstream, index, row = links[link]
                relay = parse(data[34:])
                reply = single(relay, 9)
                message,depth,route,origin = _unwrap(reply,13)
                if data[1]!=depth or message[0] not in (2,7):
                    continue
                values = parse(message[4:])
                key = link, client, message[1:4], single(values, 1, b""), route
                if key not in pending or pending[key][0] <= now or not single(values, 2):
                    continue
                request = pending[key][2]
                expected = pending[key][3]
                if pending[key][4] and pending[key][4] != single(values, 2):
                    continue
                released = pending[key][5]
                if relay.get(18, []) != ([] if expected is None else [expected]):
                    continue
                if pending[key][6]!=wire_link or message[0] == 2 and request != 1:
                    continue
                if message[0]==7 and request==1 and (not pending[key][7] or values.get(14)!=[b""]):
                    continue
                host = str(ip.IPv6Address(client))
                downstream.sendto(reply, (host, 547 if depth else 546, 0, index))
                passed[row[".id"]][1] += 1
                if message[0] == 7:
                    pending.pop(key)
                    if row.get("store-relayed-bindings") and request in (1, 3, 5, 6, 8):
                        record(bindings, row, host, values, now, released, client=origin, depth=depth)
                        dirty = True
            except (ValueError, OSError, struct.error):
                # Discard malformed messages and transient send failures.
                continue


if __name__ == "__main__" and sys.argv[1:] == ["r6"]:
    main()
