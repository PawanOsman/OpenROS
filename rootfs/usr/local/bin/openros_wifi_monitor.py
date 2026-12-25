# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The frames a radio hears on the air.

A monitor interface stands next to the others of a radio while somebody watches, and goes away afterwards. A radio in
service stays on its channel. Only a radio that does nothing else can walk through the channels.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import select
import socket
import struct
import subprocess
import time
from collections import deque
from contextlib import contextmanager
from pathlib import Path
from typing import NamedTuple

import openros_wifi as wifi

# The interface lists leave out a device with this name and note.
NAME, NOTE = "orbp", "OpenROS-pw-monitor-"
FOLDER = Path("/rw/diagnostics")
FILE_NAME = re.compile(r"(?!.*\.\.)[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}")
SOL_PACKET, PACKET_STATISTICS = 263, 6
EVERYBODY = "ff:ff:ff:ff:ff:ff"
BEACON, PROBE_RESPONSE, ACTION, DATA = 8, 5, 13, 32
PCAP = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127)
# Size and alignment of the values in a radiotap header, in the order of their bits.
FIELDS = ((8, 8), (1, 1), (1, 1), (4, 2), (2, 2), (1, 1), (1, 1), (2, 2), (2, 2), (2, 2), (1, 1), (1, 1), (1, 1), (1, 1), (2, 2),
          (2, 2), (1, 1), (1, 1), (8, 4), (3, 1), (8, 4), (12, 2), (12, 8), (12, 2))
# Data bits per symbol and carrier of each modulation.
CODES = (.5, 1, 1.5, 2, 3, 4, 4.5, 5, 6, 20 / 3, 7.5, 25 / 3)
# Frames of the alignment tool are vendor actions with this mark.
MARK = b"\x7f\x4f\x52\x4falign"


class Frame(NamedTuple):
    time: float
    size: int
    data: bytes      # with the radiotap header in front
    start: int       # where the frame itself begins
    kind: int        # type and subtype in one number: 8 is a beacon, 32 data
    flags: int
    to: str
    by: str
    third: str
    signal: int | None
    rate: float
    frequency: int
    bad: bool

    @property
    def network(self):
        """The address of the network the frame belongs to."""
        if self.kind >= DATA:
            return (self.third, self.to, self.by, "")[self.flags & 3]
        return self.third if self.kind < 16 else self.to if self.kind == 26 else ""

    @property
    def ends(self):
        """The first sender and the last receiver."""
        if self.kind < DATA or not self.flags & 3:
            return self.by, self.to
        fourth = _mac(self.data, self.start + 24)
        return {1: (self.by, self.third), 2: (self.third, self.to), 3: (fourth, self.third)}[self.flags & 3]

    @property
    def body(self):
        head = 24
        if self.kind >= DATA:
            head += (6 if self.flags & 3 == 3 else 0) + (2 if self.kind & 8 else 0)
        return self.data[self.start + head + (4 if self.flags & 0x80 else 0):]

    def airtime(self, rate=0):
        """Microseconds on the air, from the size and the rate. Drivers do not tell the rate of a frame they send."""
        rate = self.rate or rate or (24 if self.kind >= DATA else 6 if self.frequency > 4000 else 1)
        return (192 if rate in (1, 2, 5.5, 11) else 20 if rate <= 54 else 36) + self.size * 8 / rate


def _mac(data, at):
    part = data[at:at + 6]
    return ":".join(f"{byte:02x}" for byte in part) if len(part) == 6 else ""


def _speed(found):
    """Mbit/s of a frame."""
    if 19 in found and found[19][0] & 2 and found[19][2] < 32:
        flags, scheme = found[19][1:]
        return (108 if flags & 3 == 1 else 52) * CODES[scheme % 8] * (scheme // 8 + 1) / (3.6 if flags & 4 else 4)
    if 21 in found and found[21][4] >> 4 < 10:
        wide, part = found[21][3], found[21][4]
        carriers = 52 if not wide else 108 if wide < 4 else 234 if wide < 11 else 468
        return carriers * CODES[part >> 4] * (part & 15) / (3.6 if found[21][2] & 4 else 4)
    if 23 in found:
        _, _, third, _, fifth, sixth = struct.unpack("<6H", found[23])
        if fifth & 15 < 4 and third >> 8 & 15 < 12:
            return (234, 468, 980, 1960)[fifth & 15] * CODES[third >> 8 & 15] * max(1, sixth & 15) / (12.8 + (.8, 1.6, 3.2, 3.2)[fifth >> 4 & 3])
    return found[2][0] / 2 if 2 in found else 0


def parse(data, now, frequency=0):
    """The frame in a packet of a monitor interface, or None."""
    if len(data) < 8:
        return None
    version, start, present = struct.unpack_from("<BxHI", data)
    at, word = 8, present
    while word >> 31 and at + 4 <= len(data):
        word, = struct.unpack_from("<I", data, at)
        at += 4
    if version or not at <= start <= len(data) - 10:
        return None
    found = {}
    for bit, (size, align) in enumerate(FIELDS):
        if present >> bit & 1:
            at = -(-at // align) * align
            if at + size > start:
                break
            found[bit], at = data[at:at + size], at + size
    marks, control, flags = found.get(1, b"\0")[0], data[start], data[start + 1]
    # The four bytes of the checksum are not part of the frame.
    whole = data[:-4] if marks & 0x10 and len(data) - start > 14 else data
    kind = (control >> 2 & 3) << 4 | control >> 4
    if control & 3 or kind >= 48:
        return None
    alone = 16 <= kind < 32 and kind in (28, 29)
    return Frame(now, len(whole) - start, whole, start, kind, flags, _mac(data, start + 4), "" if alone else _mac(data, start + 10),
                 "" if 16 <= kind < 32 else _mac(data, start + 16), struct.unpack("b", found[5])[0] if 5 in found else None,
                 round(_speed(found), 1), struct.unpack_from("<H", found[3])[0] if 3 in found else frequency, bool(marks & 0x40))


# ---- what frames say about networks and stations ----
def elements(data):
    at = 0
    while at + 2 <= len(data) and at + 2 + data[at + 1] <= len(data):
        yield data[at], data[at + 2:at + 2 + data[at + 1]]
        at += 2 + data[at + 1]


def _suites(data, at):
    count, = struct.unpack_from("<H", data, at)
    if count > 32 or at + 2 + 4 * count > len(data):
        raise struct.error
    return list(struct.unpack_from(f">{count}I", data, at + 2)), at + 2 + 4 * count


def described(frame):
    """What a frame tells about the network or the station that sent it."""
    fixed = {BEACON: 12, PROBE_RESPONSE: 12, 0: 4, 2: 10, 4: 0, 1: 6, 3: 6}.get(frame.kind)
    if fixed is None or frame.flags & 0x40:
        return {}
    body, row, rates = frame.body, {}, b""
    if fixed == 12 and len(body) >= 12:
        row["clock"], row["interval"], row["capabilities"] = struct.unpack_from("<QHH", body)
    elif frame.kind != 4 and len(body) >= 2:
        row["capabilities"], = struct.unpack_from("<H", body)
    for number, value in elements(body[fixed:]):
        if number == 0:
            name = value.decode("utf-8", "replace").strip("\0")
            row["hidden"], row["ssid"] = not name, "".join(c for c in name if c.isprintable())[:32]
        elif number in (1, 50):
            rates += value
        elif number == 3 and value:
            row["channel"] = value[0]
        elif number == 7 and len(value) >= 2:
            row["country"] = "".join(c for c in value[:2].decode("ascii", "replace") if c.isalnum())
        elif number == 11 and len(value) >= 2:
            row["stations"], = struct.unpack_from("<H", value)
        elif number == 42 and value:
            row["erp"] = value[0]
        elif number == 48:
            row["rsn"] = True
            try:
                row["group"], = struct.unpack_from(">2xI", value)
                row["pairwise"], at = _suites(value, 6)
                row["methods"], at = _suites(value, at)
                row["rsn-capabilities"], = struct.unpack_from("<H", value, at)
                count, = struct.unpack_from("<H", value, at + 2)
                row["management"], = struct.unpack_from(">I", value, at + 4 + 16 * count)
            except struct.error:
                pass  # The parts at the end may be left out.
    if rates:
        row["rates"] = [(byte & 127) / 2 for byte in rates if byte & 127 < 120]
        row["basic-rates"] = [(byte & 127) / 2 for byte in rates if byte > 127 and byte & 127 < 120]
    return row


def person(address):
    """Whether an address is one of a single device."""
    return bool(address) and not int(address[:2], 16) & 1


class Air:
    """Networks and stations that were heard, and how much of the air each used since the last look."""

    LIMIT = 1000

    def __init__(self):
        self.channels, self.networks, self.stations, self.moment = {}, {}, {}, time.monotonic()

    def _count(self, table, mark, frame):
        if mark not in table and len(table) >= self.LIMIT:
            del table[min(table, key=lambda item: table[item]["last"])]
        row = table.setdefault(mark, {"first": frame.time, "frames": 0, "airtime": 0, "bits": 0})
        row["last"], row["frames"] = frame.time, row["frames"] + 1
        row["airtime"] += frame.airtime(self.stations.get((frame.frequency, frame.to), {}).get("rate", 0))
        row["bits"] += frame.size * 8
        return row

    def add(self, frame):
        if frame.bad:
            channel = self.channels.setdefault(frame.frequency, {"first": frame.time, "frames": 0, "airtime": 0, "bits": 0})
            channel["errors"] = channel.get("errors", 0) + 1
            return
        self._count(self.channels, frame.frequency, frame)
        home, sender, about = frame.network, frame.by, described(frame)
        home = home if person(home) else ""
        if home:
            network = self._count(self.networks, (frame.frequency, home), frame)
            if frame.kind in (BEACON, PROBE_RESPONSE) and sender == home:
                name = about.pop("ssid", "") or network.get("ssid", "")
                source = 0 if not name else 3 if frame.kind == BEACON and not about["hidden"] else 2 if frame.kind == PROBE_RESPONSE else None
                network.update(about, ssid=name, **({} if source is None else {"source": source}))
                if frame.kind == BEACON:
                    network.update({"beacon": frame.time, "beacon-size": frame.size, "beacon-rate": frame.rate,
                                    "beacon-signal": frame.signal, "hides": about.get("hidden", False)})
            elif frame.kind in (0, 2) and about.get("ssid"):
                network.update({"ssid": about["ssid"], "source": 1})
        if person(sender):
            station = self._count(self.stations, (frame.frequency, sender), frame)
            if frame.signal is not None:
                station["signal"] = frame.signal
            if frame.rate:
                station["rate"] = frame.rate
            source = 4 if sender == home else 1 if frame.kind >= DATA else 0
            if home and source:
                station["network"] = home
            station["source"] = max(source, station.get("source", 0))
            if frame.kind in (0, 2, 4):
                station.update({key: about[key] for key in ("rates", "capabilities") if key in about})
            body = frame.body
            if frame.kind >= DATA and frame.flags & 0x40 and len(body) > 4 and not body[3] & 0x20:
                station["wep"] = True
        if frame.kind in (1, 3, 11) and sender == home and (frame.frequency, frame.to) in self.stations:
            body, station = frame.body, self.stations[frame.frequency, frame.to]
            if frame.kind == 11 and body[4:6] == b"\0\0" or frame.kind != 11 and body[2:4] == b"\0\0":
                station.update({"source": 2 if frame.kind == 11 else 3, "network": home})
                if frame.kind != 11 and len(body) >= 6:
                    station["number"] = struct.unpack_from("<H", body, 4)[0] & 0x3FFF

    def shares(self):
        """Fill in the share of the time and of all traffic that each row had since the last call."""
        now = time.monotonic()
        elapsed, self.moment = max(.001, now - self.moment), now
        busy = {mark: row["airtime"] for mark, row in self.channels.items()}
        for table in (self.channels, self.networks, self.stations):
            for mark, row in table.items():
                total = busy.get(mark if table is self.channels else mark[0], 0)
                row["of-time"] = min(100, row["airtime"] / elapsed / 10000)
                row["of-traffic"] = 100 * row["airtime"] / total if total else 0
                row["bandwidth"] = round(row["bits"] / elapsed)
                row["airtime"] = row["bits"] = 0


# ---- the monitor interface ----
def _run(*args):
    try:
        return subprocess.run(args, capture_output=True, timeout=5).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _remove(name):
    _run("iw", "dev", name, "del")


def _sweep():
    """Remove what a process that was killed left behind."""
    for dev in wifi.NET.glob(NAME + "*"):
        note = wifi._text(dev / "ifalias")
        if note.startswith(NOTE) and not Path("/proc", note[len(NOTE):]).exists():
            _remove(dev.name)


def frequencies(phy):
    """The channels a radio may listen on."""
    try:
        reply = subprocess.run(["iw", "phy", phy, "channels"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    return [int(mhz) for mhz, rest in re.findall(r"(?m)^\s*\* (\d+)(?:\.\d+)? MHz (.*)$", reply) if "disabled" not in rest]


class Listener:
    def __init__(self, name, radio, sock):
        self.name, self.sock, self.channels, self.lost = name, sock, [], 0
        self.frequency = int(radio["frequency"] or 0)
        self.poll = select.poll()
        self.poll.register(sock, select.POLLIN)
        if not self.frequency:
            self.channels = deque(frequencies(radio["radio"]))
            self.move()

    def move(self):
        """Go on to the next channel. False when the radio is in service or the only channel is this one."""
        for _ in range(len(self.channels)):
            mhz = self.channels[0]
            self.channels.rotate(-1)
            if _run("iw", "dev", self.name, "set", "freq", str(mhz)):
                self.frequency = mhz
                return True
        self.channels = []
        return False

    def frames(self, seconds):
        """The frames of the next moments."""
        end = time.monotonic() + seconds
        while True:
            left = end - time.monotonic()
            if self.poll.poll(max(0, left * 1000)):
                try:
                    for _ in range(256):
                        frame = parse(self.sock.recv(65535, socket.MSG_DONTWAIT), time.time(), self.frequency)
                        if frame:
                            yield frame
                except BlockingIOError:
                    pass
                except OSError:
                    raise ValueError("The radio was turned off or removed") from None
            if left <= 0:
                break
        self.lost += struct.unpack("II", self.sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))[1]

    def send(self, frame):
        """Put a frame on the air as it is."""
        try:
            self.sock.send(b"\0\0\x08\0\0\0\0\0" + frame)
            return True
        except OSError:
            return False


@contextmanager
def listen(interface, errors=False):
    """Hear everything that arrives at the radio of an interface."""
    radio = next((row for row in wifi._radios().values() if row["interface"] == interface), None)
    if radio is None:
        raise ValueError("Select a WiFi interface")
    _sweep()
    name = NAME + secrets.token_hex(4)
    add = "iw", "phy", radio["radio"], "interface", "add", name, "type", "monitor"
    if not _run(*add, "flags", "otherbss", "control", *(["fcsfail"] if errors else [])) and not _run(*add):
        raise ValueError("The driver of this radio cannot listen to the frames of others")
    try:
        if not _run("ip", "link", "set", "dev", name, "alias", NOTE + str(os.getpid())) or not _run("ip", "link", "set", "dev", name, "up"):
            raise ValueError("The radio could not start to listen. Check that it is not blocked")
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
            sock.bind((name, 3))
            yield Listener(name, radio, sock)
    finally:
        _remove(name)


# ---- files and streams ----
def record(frame, data=None):
    """One packet of a capture file."""
    data = frame.data if data is None else data
    return struct.pack("<IIII", int(frame.time), int(frame.time % 1 * 10**6), len(data), frame.start + frame.size) + data


def head(frame):
    """A frame without the data it carries."""
    return frame.data[:len(frame.data) - len(frame.body)] if frame.kind >= DATA else frame.data


def create(name, head=PCAP):
    """A new capture file in the private folder of the diagnostic tools. head: what every such file starts with."""
    if not isinstance(name, str) or not FILE_NAME.fullmatch(name):
        raise ValueError("Use a simple file name of letters, digits, dots and dashes")
    try:
        FOLDER.mkdir(mode=0o700, exist_ok=True)
        output = os.fdopen(os.open(FOLDER / name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "wb")
    except OSError:
        raise ValueError("The capture file cannot be written") from None
    output.write(head)
    return output


def room():
    """Bytes a capture may still take. The rest of the disk stays free for the router."""
    state = os.statvfs(FOLDER)
    return max(0, state.f_bavail * state.f_frsize - (16 << 20))


class Stream:
    """Sends frames to a program that takes TZSP."""

    def __init__(self, server, rate=0, port=37008):
        address = ipaddress.ip_address(server)
        if address.is_unspecified or address.is_multicast:
            raise ValueError("Enter the address of the streaming server")
        self.sock = socket.socket(socket.AF_INET if address.version == 4 else socket.AF_INET6, socket.SOCK_DGRAM)
        self.sock.setblocking(False)
        self.target, self.rate, self.times, self.sent, self.dropped = (str(address), port), int(rate or 0), deque(), 0, 0

    def send(self, frame, data=None):
        now = time.monotonic()
        while self.times and now - self.times[0] >= 1:
            self.times.popleft()
        if self.rate and len(self.times) >= self.rate:
            self.dropped += 1
            return
        data = (frame.data if data is None else data)[frame.start:]
        level = b"" if frame.signal is None else struct.pack("BBb", 10, 1, frame.signal)
        try:
            self.sock.sendto(b"\x01\0\0\x12" + level + b"\x01" + data[:65000], self.target)
            self.times.append(now)
            self.sent += 1
        except OSError:
            self.dropped += 1


# ---- filters ----
def _values(frame, name):
    sender, receiver = frame.ends
    read = {"wlan.addr": lambda: [frame.to, frame.by, frame.third, sender, receiver], "wlan.ra": lambda: [frame.to], "wlan.ta": lambda: [frame.by],
            "wlan.sa": lambda: [sender], "wlan.da": lambda: [receiver], "wlan.bssid": lambda: [frame.network],
            "wlan.fc.type": lambda: [frame.kind >> 4], "wlan.fc.subtype": lambda: [frame.kind & 15],
            "wlan.fc.type_subtype": lambda: [frame.kind], "wlan.fc.retry": lambda: [frame.flags >> 3 & 1],
            "wlan.fc.protected": lambda: [frame.flags >> 6 & 1], "wlan.ssid": lambda: [described(frame).get("ssid")],
            "frame.len": lambda: [frame.size], "wlan_radio.signal_dbm": lambda: [frame.signal],
            "radiotap.dbm_antsignal": lambda: [frame.signal], "radiotap.channel.freq": lambda: [frame.frequency],
            "wlan_radio.data_rate": lambda: [frame.rate]}
    return read[name] if frame is not SAMPLE else read


SAMPLE = Frame(0, 0, b"", 0, 0, 0, "", "", "", None, 0, 0, False)
NAMES = _values(SAMPLE, "")
WORDS = re.compile(r'\s*(\(|\)|&&|\|\||==|!=|<=|>=|<|>|!|"[^"]*"|[^\s()!=<>&|"]+)')
COMPARE = {"==": lambda a, b: a == b, "!=": lambda a, b: a != b, "<": lambda a, b: a < b, ">": lambda a, b: a > b,
           "<=": lambda a, b: a <= b, ">=": lambda a, b: a >= b, "eq": lambda a, b: a == b, "ne": lambda a, b: a != b}
WORDY = {"wlan.ssid", "wlan.addr", "wlan.ra", "wlan.ta", "wlan.sa", "wlan.da", "wlan.bssid"}


def matcher(text):
    """A test for frames from an expression such as wlan.fc.type_subtype == 8 && wlan.ssid == "Office"."""
    if not text:
        return lambda frame: True
    words, at = [], 0
    while text[at:].strip():
        found = WORDS.match(text, at)
        if not found or len(words) >= 100:
            raise ValueError("The filter cannot be read")
        words.append(found[1])
        at = found.end()

    def take(*wanted):
        return words.pop(0) if words and words[0] in wanted else None

    def either():
        parts = [both()]
        while take("||", "or"):
            parts.append(both())
        return parts[0] if len(parts) == 1 else lambda frame: any(part(frame) for part in parts)

    def both():
        parts = [one()]
        while take("&&", "and"):
            parts.append(one())
        return parts[0] if len(parts) == 1 else lambda frame: all(part(frame) for part in parts)

    def one():
        if take("!", "not"):
            inner = one()
            return lambda frame: not inner(frame)
        if take("("):
            inner = either()
            if not take(")"):
                raise ValueError("A bracket of the filter is not closed")
            return inner
        name = words.pop(0) if words else ""
        if name not in NAMES:
            raise ValueError("A filter knows " + ", ".join(sorted(NAMES)))
        test = COMPARE.get(take(*COMPARE) or "")
        if test is None:
            return lambda frame: any(_values(frame, name)())
        if not words:
            raise ValueError(f"Compare {name} with a value")
        value = words.pop(0).strip('"')
        if name not in WORDY:
            try:
                value = float(value) if "." in value else int(value, 0)
            except ValueError:
                raise ValueError(f"Compare {name} with a number") from None
        elif name != "wlan.ssid":
            value = value.lower()
        return lambda frame: any(found is not None and test(found, value) for found in _values(frame, name)())
    result = either()
    if words:
        raise ValueError("The filter cannot be read after " + words[0])
    return result


# ---- alignment ----
def aligner(own, ssid, number, rate, heard, size):
    """A frame that lets another router measure this one, and tells how well that one is heard here."""
    note = json.dumps({"n": number, "rate": rate, "ssid": ssid, "heard": heard}, separators=(",", ":")).encode()
    own = bytes.fromhex(own.replace(":", ""))
    frame = b"\xd0\0\0\0" + b"\xff" * 6 + own + own + struct.pack("<H", (number & 0xFFF) << 4) + MARK + note
    return frame + b"\0" * (size - len(frame))


def aligned(frame):
    """The note in a frame of the alignment tool of another router, or None."""
    body = frame.body
    if frame.kind != ACTION or not body.startswith(MARK):
        return None
    try:
        note = json.loads(body[len(MARK):].rstrip(b"\0"))
        heard = {str(mac): int(level) for mac, level in note["heard"].items() if -120 <= int(level) <= 0}
        return {"n": int(note["n"]), "rate": int(note["rate"]), "ssid": "".join(c for c in str(note["ssid"]) if c.isprintable())[:32],
                "heard": heard}
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return None
