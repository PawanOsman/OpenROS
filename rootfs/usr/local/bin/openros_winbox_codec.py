# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bounded typed M2 messages shared by the OpenROS session and object services."""
from __future__ import annotations

import struct

# ---------------------------------------------------------------------------
# M2 message codec
# ---------------------------------------------------------------------------
T_BOOL = 0x00000000
T_SHORT = 0x01000000
T_DWORD = 0x08000000
T_QWORD = 0x10000000
T_IP6 = 0x18000000
T_STRING = 0x20000000
T_MESSAGE = 0x28000000
T_RAW = 0x30000000
T_BOOL_ARRAY = 0x80000000
T_DWORD_ARRAY = 0x88000000
T_QWORD_ARRAY = 0x90000000
T_IP6_ARRAY = 0x98000000
T_STRING_ARRAY = 0xA0000000
T_MESSAGE_ARRAY = 0xA8000000
T_RAW_ARRAY = 0xB0000000


class M2:
    """Minimal M2 TLV message: list of (full_key, value) where full_key packs
    type<<24 | name (name = namespace<<16 | key). Serialization follows the
    on-wire layout: 4-byte (type|name) LE, then type-dependent payload."""

    def __init__(self):
        self.items: list[tuple[int, int, object]] = []

    def add(self, typ: int, name: int, value) -> "M2":
        self.items.append((typ, name, value))
        return self

    def get(self, name: int, default=None):
        for typ, nm, val in self.items:
            if nm == name:
                return val
        return default

    def has(self, name: int) -> bool:
        return any(nm == name for _, nm, _ in self.items)

    def one(self, typ, name, default=None):
        found = [(t, v) for t, n, v in self.items if n == name]
        if not found:
            return default
        if len(found) != 1 or found[0][0] != typ:
            raise ValueError(f"Invalid or duplicate field {name:#x}")
        return found[0][1]

    # --- parsing ---
    @classmethod
    def parse(cls, data: bytes, depth=0) -> "M2":
        if depth > 12 or len(data) > 65535:
            raise ValueError("M2 nesting or size limit exceeded")
        if not data and depth:
            # A field that holds an empty message, such as no address.
            return cls()
        if data[:2] != b"M2":
            raise ValueError(f"bad M2 magic: {data[:8]!r}")
        m = cls()
        i = 2
        n = len(data)

        def need(k):
            nonlocal i
            if i + k > n:
                raise ValueError("truncated M2")
            return data[i:i + k]

        while i < n:
            if len(m.items) >= 4096:
                raise ValueError('Too many fields')
            tn = struct.unpack("<I", need(4))[0]
            i += 4
            typ = tn & 0xF8000000
            name = tn & 0x00FFFFFF
            short = bool(tn & T_SHORT)
            if typ == T_BOOL:
                m.add(typ, name, short)
            elif typ == T_DWORD:
                if short:
                    v = need(1)[0]; i += 1
                else:
                    v = struct.unpack("<I", need(4))[0]; i += 4
                m.add(typ, name, v)
            elif typ == T_QWORD:
                v = struct.unpack("<Q", need(8))[0]; i += 8
                m.add(typ, name, v)
            elif typ == T_IP6:
                v = need(16); i += 16
                m.add(typ, name, v)
            elif typ in (T_RAW, T_STRING, T_MESSAGE):
                if short:
                    ln = need(1)[0]; i += 1
                else:
                    ln = struct.unpack("<H", need(2))[0]; i += 2
                v = need(ln); i += ln
                if typ == T_MESSAGE:
                    m.add(typ, name, cls.parse(v, depth + 1))
                else:
                    m.add(typ, name, v)
            elif typ == T_BOOL_ARRAY:
                cnt = struct.unpack("<H", need(2))[0]; i += 2
                arr = []
                for _ in range(cnt):
                    arr.append(need(1)[0] == 1); i += 1
                m.add(typ, name, arr)
            elif typ == T_DWORD_ARRAY:
                cnt = struct.unpack("<H", need(2))[0]; i += 2
                arr = list(struct.unpack(f"<{cnt}I", need(4 * cnt))) if cnt else []
                i += 4 * cnt
                m.add(typ, name, arr)
            elif typ == T_QWORD_ARRAY:
                cnt = struct.unpack("<H", need(2))[0]; i += 2
                arr = list(struct.unpack(f"<{cnt}Q", need(8 * cnt))) if cnt else []
                i += 8 * cnt
                m.add(typ, name, arr)
            elif typ == T_IP6_ARRAY:
                cnt = struct.unpack("<H", need(2))[0]; i += 2
                raw = need(16 * cnt)
                m.add(typ, name, [raw[j:j + 16] for j in range(0, len(raw), 16)])
                i += 16 * cnt
            elif typ in (T_STRING_ARRAY, T_RAW_ARRAY, T_MESSAGE_ARRAY):
                cnt = struct.unpack("<H", need(2))[0]; i += 2
                arr = []
                for _ in range(cnt):
                    ln = struct.unpack("<H", need(2))[0]; i += 2
                    v = need(ln); i += ln
                    arr.append(cls.parse(v, depth + 1) if typ == T_MESSAGE_ARRAY else v)
                m.add(typ, name, arr)
            else:
                raise ValueError(f"unknown M2 type {typ:#x}")
        return m

    # --- serialization ---
    def serialize(self) -> bytes:
        out = bytearray(b"M2")
        for typ, name, val in self.items:
            short = False
            if typ == T_BOOL:
                short = bool(val)
                tn = typ | (T_SHORT if short else 0) | name
                out += struct.pack("<I", tn)
            elif typ == T_DWORD:
                short = 0 <= val < 256
                tn = typ | (T_SHORT if short else 0) | name
                out += struct.pack("<I", tn)
                out += bytes([val]) if short else struct.pack("<I", val)
            elif typ == T_QWORD:
                out += struct.pack("<I", typ | name) + struct.pack("<Q", val)
            elif typ == T_IP6:
                out += struct.pack("<I", typ | name) + bytes(val)[:16].ljust(16, b"\0")
            elif typ in (T_RAW, T_STRING, T_MESSAGE):
                b = val.serialize() if isinstance(val, M2) else (val.encode() if isinstance(val, str) else bytes(val))
                short = len(b) < 256
                tn = typ | (T_SHORT if short else 0) | name
                out += struct.pack("<I", tn)
                out += (bytes([len(b)]) if short else struct.pack("<H", len(b))) + b
            elif typ == T_DWORD_ARRAY:
                out += struct.pack("<IH", typ | name, len(val)) + b"".join(struct.pack("<I", v) for v in val)
            elif typ in (T_STRING_ARRAY, T_MESSAGE_ARRAY):
                out += struct.pack("<IH", typ | name, len(val))
                for s in val:
                    b = s.serialize() if isinstance(s, M2) else (s.encode() if isinstance(s, str) else bytes(s))
                    out += struct.pack("<H", len(b)) + b
            elif typ == T_RAW_ARRAY:
                out += struct.pack("<IH", typ | name, len(val))
                for s in val:
                    b = bytes(s)
                    out += struct.pack("<H", len(b)) + b
            elif typ == T_IP6_ARRAY:
                if any(len(addr) != 16 for addr in val):
                    raise ValueError("Expected a 16-byte IPv6 address")
                out += struct.pack("<IH", typ | name, len(val)) + b"".join(val)
            elif typ == T_BOOL_ARRAY:
                out += struct.pack("<IH", typ | name, len(val)) + bytes(1 if v else 0 for v in val)
            elif typ == T_QWORD_ARRAY:
                out += struct.pack("<IH", typ | name, len(val)) + b"".join(struct.pack("<Q", v) for v in val)
            else:
                raise ValueError(f"cannot serialize type {typ:#x}")
        return bytes(out)

    def __repr__(self):
        return "M2(" + ", ".join(f"{t:#x}:{n:#08x}={v!r}" for t, n, v in self.items) + ")"


# System/standard key names (from the WinBox protocol research)
SYS_TO = 0xFF0001
SYS_FROM = 0xFF0002
SYS_TYPE = 0xFF0003
SYS_STATUS = 0xFF0004
SYS_REPLYEXP = 0xFF0005
SYS_REQID = 0xFF0006
SYS_CMD = 0xFF0007
SYS_ERRNO = 0xFF0008
SYS_ERRSTR = 0xFF0009
SYS_USER = 0xFF000A
SYS_POLICY = 0xFF000B
STD_ID = 0xFE0001
MEPTY_DATA = 0x0A0067
MEPTY_LOGIN = 0x0A0065
