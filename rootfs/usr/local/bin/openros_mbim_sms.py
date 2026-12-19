# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Dedicated MBIM SMS and bearer commands for the selected cdc_mbim device.

All callers hold the LTE session lock. No AT commands, shell arguments,
user-supplied PDU bytes or forwarding rules.
"""
from contextlib import contextmanager, suppress
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import json
import os
import re
import select
import struct
import time

import openros_lte as lte


BASIC = bytes.fromhex("a289cc33bcbb8b4fb6b0133ec2aae6df")
SMS = bytes.fromhex("533fbeeb14fe44679f9033a223e56c3f")
PHONE = re.compile(r"\+[1-9][0-9]{6,14}")
# TS 23.038 default and extension alphabets.
GSM = ("@£$¥èéùìòÇ\nØø\rÅå"
       "Δ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ"
       " !\"#¤%&'()*+,-./"
       "0123456789:;<=>?"
       "¡ABCDEFGHIJKLMNO"
       "PQRSTUVWXYZÄÖÑÜ§"
       "¿abcdefghijklmno"
       "pqrstuvwxyzäöñüà")
EXT = {10:"\f", 20:"^", 40:"{", 41:"}", 47:"\\", 60:"[", 61:"~", 62:"]", 64:"|", 101:"€"}
ENC = {c: (i,) for i, c in enumerate(GSM) if c != "\x1b"}
ENC.update({c: (27, i) for i, c in EXT.items()})


def submit(phone, text):
    if not PHONE.fullmatch(phone):
        raise ValueError("Specify one international number including the plus sign")
    if not text or not text.isprintable() or not text.strip() or len(text) > 160:
        raise ValueError("Supply one line of up to 160 GSM or 70 UTF-16 units")
    digits = phone[1:]
    bcd = digits + ("F" if len(digits) % 2 else "")
    destination = bytes.fromhex("".join(bcd[i+1] + bcd[i] for i in range(0, len(bcd), 2)))
    if all(c in ENC for c in text):
        units = [v for c in text for v in ENC[c]]
        length, coding = len(units), 0
        payload = sum(v << (7*i) for i, v in enumerate(units)).to_bytes((7*length+7)//8, "little")
    else:
        payload = text.encode("utf-16-be")
        length, coding = len(payload), 8
    if len(payload) > 140:
        raise ValueError("Message exceeds one SMS. GSM extension characters use two positions")
    # Default SMSC, SMS-SUBMIT, modem message reference, E.164 destination,
    # normal short message, default validity, no delivery report.
    return bytes([0, 1, 0, len(digits), 0x91]) + destination + bytes([0, coding, length]) + payload


def _unpack(data, count, skip=0):
    if count > 160 or len(data) * 8 < count * 7 or skip > count:
        raise ValueError("Invalid GSM text")
    bits = int.from_bytes(data, "little")
    output = []
    escaped = False
    for i in range(skip, count):
        unit = bits >> (7*i) & 127
        if escaped:
            output.append(EXT.get(unit, "�"))
            escaped = False
        elif unit == 27:
            escaped = True
        else:
            output.append(GSM[unit])
    return "".join(output)


def _digits(raw):
    return "".join(f"{b & 15:x}{b >> 4:x}" for b in raw)


def _timestamp(raw):
    if len(raw) != 7:
        raise ValueError("Truncated SMS time")
    nums = [int(_digits(bytes([n]))) for n in raw[:6]]
    quarters = int(_digits(bytes([raw[6] & 0xf7]))) * (-1 if raw[6] & 8 else 1)
    year = nums[0] + (2000 if nums[0] < 90 else 1900)
    return datetime(year, *nums[1:], tzinfo=timezone(timedelta(minutes=quarters * 15))).isoformat()


def _header(data):
    if not data or data[0] + 1 > len(data):
        raise ValueError("Invalid user data header")
    end = data[0] + 1
    fields = {}
    i = 1
    while i < end:
        if i+2 > end:
            raise ValueError("Short header item")
        kind, size = data[i:i+2]
        i += 2
        if i+size > end:
            raise ValueError("Short header value")
        if (kind, size) in ((0, 3), (8, 4)):
            ref, total, part = int.from_bytes(data[i:i+size-2], "big"), data[i+size-2], data[i+size-1]
            if not 1 <= part <= total:
                raise ValueError("Invalid part index")
            fields = {"reference": ref, "parts": total, "part": part}
        i += size
    return end, fields


def deliver(pdu):
    if not pdu or pdu[0] > 12:
        raise ValueError("Invalid message service centre")
    data = pdu[pdu[0]+1:]
    if len(data) < 3 or data[0] & 3:
        raise ValueError("Expected SMS-DELIVER")
    count, toa = data[1:3]
    offset = 3 + (count+1)//2
    if not 1 <= count <= 24 or len(data) < offset + 10:
        raise ValueError("Invalid sender address")
    sender = data[3:offset]
    if toa & 0x70 == 0x50:
        phone = _unpack(sender, count*4//7)
        if not phone.isprintable() or not phone:
            raise ValueError("Invalid alphanumeric sender")
    else:
        digits = _digits(sender)[:count]
        if not digits.isdecimal():
            raise ValueError("Invalid number")
        phone = ("+" if toa & 0x70 == 0x10 else "") + digits
    coding = data[offset+1]
    stamp = _timestamp(data[offset+2:offset+9])
    size, payload = data[offset+9], data[offset+10:]
    if coding < 0x40 and not coding & 0x20:
        alphabet = (coding >> 2) & 3
    elif coding & 0xf0 in (0xc0, 0xd0, 0xe0):
        alphabet = 2 if coding & 0xf0 == 0xe0 else 0
    elif coding & 0xf0 == 0xf0:
        alphabet = (coding >> 2) & 1
    else:
        raise ValueError("Unsupported text encoding")
    octets = size if alphabet else (size*7+7)//8
    if octets > 140 or len(payload) < octets:
        raise ValueError("Invalid message length")
    payload = payload[:octets]
    start, fields = _header(payload) if data[0] & 64 else (0, {})
    if alphabet == 0:
        text = _unpack(payload, size, (start*8+6)//7)
    elif alphabet == 2:
        text = payload[start:].decode("utf-16-be")
    else:
        raise ValueError("Binary SMS is not a text message")
    return {"phone": phone, "timestamp": stamp, **fields,
            "message": "".join(c if c.isprintable() or c in "\n\r\t" else "�" for c in text)}


def _words(*values):
    return struct.pack("<" + "I" * len(values), *values)


def _get(data, offset=0, n=1):
    if offset < 0 or offset+4*n > len(data):
        raise ValueError("Short MBIM record")
    return struct.unpack_from("<" + "I"*n, data, offset)


def _slice(data, pos, minimum, maximum):
    start, size = _get(data, pos, 2)
    if start < minimum or size > maximum or start+size > len(data):
        raise ValueError("Invalid MBIM record")
    return data[start:start+size]


class _Device:
    def __init__(self, fd, state):
        self.fd, self.state = fd, state
        self.trid = int(state.get("trid", 1))
        self.maximum = 4096
        try:
            # IOCTL_WDM_MAX_COMMAND from linux/usb/cdc-wdm.h (x86).
            self.maximum = struct.unpack("<H", fcntl.ioctl(fd, 0x800248A0, b"\0\0"))[0]
        except OSError:
            pass
        if not 512 <= self.maximum <= 65535 or not 1 <= self.trid <= 0xffffffff:
            raise ValueError("Invalid modem control limits")

    def exchange(self, kind, command=b"", timeout=10):
        seq = self.trid
        self.trid = seq + 1 if seq < 0xffffffff else 1
        if self.state:
            # Reserve the next ID even if the modem request times out.
            self.state["trid"] = self.trid
            lte.net.atomic(lte.ACTIVE, json.dumps(self.state))
        packet = _words(kind, 12+len(command), seq) + command
        if len(packet) > self.maximum or not select.select([], [self.fd], [], 3)[1]:
            raise ValueError("Modem not ready for the requested control message")
        if os.write(self.fd, packet) != len(packet):
            raise ValueError("Incomplete modem request")
        deadline = time.monotonic() + timeout
        payload = bytearray()
        expected, fragments = 0, None
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.fd], [], [], remaining)[0]:
                raise ValueError("Modem did not acknowledge the request")
            try:
                raw = os.read(self.fd, self.maximum)
            except BlockingIOError:
                continue
            msg, length, tid = _get(raw, 0, 3)
            if length != len(raw):
                raise ValueError("Invalid MBIM response length")
            if tid != seq:
                continue
            if msg != 0x80000000 | kind:
                raise ValueError("Modem rejected MBIM request")
            if kind != 3:
                if _get(raw, 12)[0]:
                    raise ValueError("Modem refused MBIM session")
                return
            total, index = _get(raw, 12, 2)
            if not 1 <= total <= 1024 or total <= index or index != expected or fragments not in (None, total):
                raise ValueError("Unexpected MBIM response fragments")
            fragments = total
            payload.extend(raw[20:])
            if len(payload) > 1 << 20:
                raise ValueError("Oversized modem reply")
            expected += 1
            if expected == total:
                return bytes(payload)

    def command(self, service, cid, data=b"", write=False, timeout=15):
        header = _words(1, 0) + service + _words(cid, int(write), len(data))
        reply = self.exchange(3, header + data, timeout)
        returned, status, size = _get(reply, 16, 3)
        if reply[:16] != service or returned != cid or status or size != len(reply)-28:
            raise ValueError("Modem rejected the requested service")
        return reply[28:]

    def sim(self):
        info = self.command(BASIC, 2)
        if _get(info)[0] != 1:
            raise ValueError("SIM is unavailable or requires unlocking")
        iccid = _slice(info, 12, 28, 48).decode("utf-16-le").rstrip("\0")
        if not re.fullmatch("[0-9]{18,22}[fF]?", iccid):
            raise ValueError("Modem did not report a SIM identity")
        return hashlib.sha256(iccid.upper().encode()).hexdigest()

    def registration(self):
        # Basic Connect REGISTER_STATE. Never send automatically while roaming.
        info = self.command(BASIC, 9)
        if _get(info, 4)[0] != 3:
            raise ValueError("Sending requires registration on the home network")

    def messages(self):
        reply = self.command(SMS, 2, _words(0, 0, 0), timeout=25)
        fmt, count = _get(reply, 0, 2)
        if fmt or count > 2048 or len(reply) < 8+8*count:
            raise ValueError("Expected a bounded PDU inbox")
        seen = set()
        for i in range(count):
            record = _slice(reply, 8+i*8, 8+8*count, 512)
            slot, state = _get(record, 0, 2)
            if slot in seen:
                raise ValueError("Ambiguous SMS index")
            seen.add(slot)
            if state in (0, 1):
                yield slot, state, _slice(record, 8, 16, 256)

    def send(self, pdu):
        # The PDU offset is relative to the embedded SMS_PDU_SEND_RECORD.
        info = _words(0, 8, len(pdu)) + pdu + bytes(-len(pdu) % 4)
        return _get(self.command(SMS, 3, info, write=True, timeout=60))[0]

    def delete(self, slot):
        self.command(SMS, 4, _words(1, slot), write=True)


@contextmanager
def _transport(device, state):
    fd = os.open(device["control"], os.O_NONBLOCK | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        live = lte._devices().get(device["name"], {})
        path = os.stat(device["control"], follow_symlinks=False)
        if live.get("token") != device["token"] or not os.path.samestat(path, os.fstat(fd)):
            raise ValueError("Selected modem changed")
        modem = _Device(fd, state)
        if not state:
            modem.exchange(1, _words(modem.maximum))
        try:
            yield modem
        finally:
            if not state:
                with suppress(OSError, ValueError):
                    modem.exchange(2)
    finally:
        os.close(fd)


@contextmanager
def channel(device):
    """Caller owns lte-session throughout. Never close an active IP channel."""
    state = lte._load(lte.ACTIVE)
    if state and (not state.get("owned") or state.get("phase") != "configured" or
                  state.get("token") != device["token"] or not state.get("trid")):
        raise ValueError("Finish configuring or disconnect the LTE session first")
    with _transport(device, state) as modem:
        yield modem


def authenticate(device, state, profile):
    """Activate session zero on the already-open, explicitly authorized bearer."""
    if (not state.get("owned") or not state.get("trid") or state.get("phase") != "connecting"
            or state.get("token") != device["token"] or state.get("interface") != device["name"]
            or lte._load(lte.ACTIVE) != state):
        raise ValueError("The requested data session is no longer owned by OpenROS")
    lte._profile(profile)
    auth = {"pap": 1, "chap": 2, "mschapv2": 3}[profile["authentication"]]
    family = {"ipv4": 1, "ipv6": 2, "ipv4v6": 3}[state["ip-type"]]
    # MBIM_CID_CONNECT_SET relative offsets refer to its information buffer.
    # The fixed portion is eleven 32-bit words and the Internet context UUID.
    offsets, strings = [], bytearray()
    for key in ("apn", "user", "password"):
        value = profile[key].encode("utf-16-le")
        offsets.extend((60 + len(strings), len(value)))
        strings.extend(value)
        strings.extend(bytes(-len(strings) % 4))
    internet = bytes.fromhex("7e5e2a7e4e6f7272736b656e7e5e2a7e")
    data = _words(0, 1, *offsets, 0, auth, family) + internet + strings
    try:
        with _transport(device, state) as modem:
            reply = modem.command(BASIC, 12, data, write=True, timeout=65)
            if (len(reply) < 36 or _get(reply, 0, 2) != (0, 1) or reply[16:32] != internet
                    or _get(reply, 32)[0]):
                raise ValueError("Carrier rejected the selected data profile")
    except OSError:
        raise ValueError("Authenticated modem activation unavailable") from None
