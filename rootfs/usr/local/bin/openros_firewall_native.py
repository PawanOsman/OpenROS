# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Firewall rules the kernel can carry out and the nft command cannot write: a search for a text anywhere in a packet, and
the removal of the options of an IPv4 header.

The nft command loads the tables with an empty chain where such a rule belongs. This module adds the rules to these chains
over the netlink interface of the firewall. Until then a chain matches nothing."""
import os
import socket
import struct

FAMILIES = {"inet": 1, "ip": 2, "ip6": 10}
NETFILTER = 12
BATCH_BEGIN, BATCH_END, NEW_RULE = 0x10, 0x11, 10 << 8 | 6
NESTED, REQUEST, ACK, CREATE, APPEND = 0x8000, 1, 4, 0x400, 0x800
INVERTED, ANY_CASE = 1, 2
# The longest text the kernel looks for, and the option that does nothing.
LONGEST, NOTHING = 128, 1


class Unloaded(ValueError):
    """The tables are in the kernel and rules of them are missing."""


def _attribute(kind, data):
    size = 4 + len(data)
    return struct.pack("=HH", size, kind) + data + bytes(-size % 4)


def _nested(kind, *parts):
    return _attribute(kind | NESTED, b"".join(parts))


def _number(kind, value):
    return _attribute(kind, struct.pack("!I", value & 0xFFFFFFFF))


def _name(kind, text):
    return _attribute(kind, text.encode("ascii") + b"\0")


def _expression(name, *parts):
    return _nested(1, _name(1, name), _nested(2, *parts))


def search(text, flags=0):
    """A match for a text of up to 128 bytes, wherever it is in the packet."""
    if not 1 <= len(text) <= LONGEST:
        raise ValueError(f"invalid content length (1..{LONGEST})")
    # Where to start and to end, how to search, the text, its length, and room for a pointer of the kernel.
    info = struct.pack("=HH16s128sBB2x8x", 0, 65535, b"kmp", text, len(text), flags)
    return _expression("match", _name(1, "string"), _number(2, 1), _attribute(3, info))


def _goto(chain):
    """Go on in another chain and not come back, so that a packet with two of the texts counts once. None: only leave."""
    return _expression("immediate", _number(1, 0), _nested(2, _nested(2, _number(1, -4), _name(2, chain)) if chain else
                                                           _nested(2, _number(1, -5))))


def blank(word):
    """Put four options that do nothing in the place of one word of the options, when the header is that long."""
    return b"".join((
        # The length of the header, in words.
        _expression("payload", _number(1, 1), _number(2, 1), _number(3, 0), _number(4, 1)),
        _expression("bitwise", _number(1, 1), _number(2, 1), _number(3, 1), _nested(4, _attribute(1, b"\x0f")),
                    _nested(5, _attribute(1, b"\0"))),
        _expression("cmp", _number(1, 1), _number(2, 4), _nested(3, _attribute(1, bytes([word])))),
        _expression("immediate", _number(1, 1), _nested(2, _attribute(1, bytes([NOTHING] * 4)))),
        # The checksum of the header, at its byte 10, follows the change.
        _expression("payload", _number(5, 1), _number(2, 1), _number(3, word * 4), _number(4, 4), _number(6, 1), _number(7, 10))))


def rule(table, chain, expressions):
    family, name = table.split()
    return struct.pack("!BBH", FAMILIES[family], 0, 0) + _name(1, name) + _name(2, chain) + _nested(4, expressions)


def rules(table, plan):
    """The rules one table lacks. One of the texts of a chain is enough to go on with the first of its two chains."""
    found = []
    for chain, (texts, hit, miss) in plan.texts.items():
        found += [rule(table, chain, search(*text) + _goto(hit)) for text in texts]
        if miss:
            found.append(rule(table, chain, _goto(miss)))
    return found + [rule(table, chain, blank(word)) for chain in sorted(plan.blanks) for word in range(5, 15)]


def load(bodies):
    """Add the rules in one transaction."""
    if not bodies:
        return
    message = struct.Struct("=IHHII")

    def framed(kind, flags, number, body):
        return message.pack(message.size + len(body), kind, flags, number, 0) + body + bytes(-len(body) % 4)
    batch = struct.pack("!BBH", 0, 0, 10)
    data = [framed(BATCH_BEGIN, REQUEST, 0, batch),
            *(framed(NEW_RULE, REQUEST | ACK | CREATE | APPEND, n, body) for n, body in enumerate(bodies, 1)),
            framed(BATCH_END, REQUEST, len(bodies) + 1, batch)]
    left = set(range(1, len(bodies) + 1))
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETFILTER) as sock:
            sock.bind((0, 0))
            sock.settimeout(5)
            # 32 and 33 set the buffers for sending and receiving past the usual limit.
            for buffer in (32, 33):
                sock.setsockopt(socket.SOL_SOCKET, buffer, 8 << 20)
            sock.sendall(b"".join(data))
            while left:
                answer = sock.recv(1 << 20)
                while len(answer) >= message.size:
                    size, kind, _, number, _ = message.unpack_from(answer)
                    if kind == 2:
                        code = struct.unpack_from("=i", answer, message.size)[0]
                        if code:
                            raise OSError(-code, os.strerror(-code))
                        left.discard(number)
                    answer = answer[max(size + 3 & ~3, message.size):]
    except OSError as failure:
        raise Unloaded("the kernel did not take a rule that looks into packets: " + str(failure)) from None
