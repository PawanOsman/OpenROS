# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Loopback-only Modbus/TCP to USB RTU gateway for explicit read operations."""
from contextlib import contextmanager, suppress
from datetime import datetime, timezone
import fcntl
import ipaddress as ip
import os
from pathlib import Path
import re
import select
import socket
import stat
import struct
import termios
import time

import openros_hardware as hardware
import openros_provider as provider

BASE = "iot/modbus"
ACL = BASE + "/security"
SCHEMAS = {
    BASE: ("set enable disable", "hardware-port #tcp-port #timeout #unit-id additional-units #baud-rate parity #stop-bits "
           "?disabled !disable-security-rules !listen-address !status !read-count !denied !errors !timeouts !exceptions "
           "!last-error !last-read !response-ms"),
    ACL: (provider.EDIT, "*ip-range *allowed-function-codes #unit-id #first-address #last-address #max-quantity "
                        "?disabled comment !matched !read-count !errors !last-read !last-function !last-address-read "
                        "!last-quantity !response-ms !last-unit !timeouts !exceptions"),
}
DEFAULTS = {
    BASE: {"hardware-port": "", "tcp-port": 502, "timeout": 1000, "unit-id": 1, "baud-rate": 9600,
           "parity": "even", "stop-bits": 1, "disabled": True},
    ACL: {"first-address": 0, "last-address": 65535, "disabled": True},
}
HINTS = {
    BASE: "Disabled by default. Read-only bridge from 127.0.0.1 to a dedicated ttyUSB or ttyACM RTU port. "
          "Pin one unit and enable a security rule first. For an owned multi-drop bus, enroll up to 15 additional "
          "unit IDs as a comma-separated list. Each requires its own access rule. Timeout is in ms. Eight data bits.",
    ACL: "Use a source host, CIDR or inclusive start-end range within 127.0.0.0/8 and comma-separated read functions 1–4. "
         "The entire requested span must fit one enabled rule for the selected unit. Omit Unit ID for the "
         "primary device. Max Quantity defaults to 512 bits or 64 registers. All other requests are denied.",
}
READ_CODES = {"read-coils": "1", "read-discrete-inputs": "2", "read-holding-registers": "3",
              "read-input-registers": "4"}


def _codes(row):
    return [READ_CODES.get(s.strip(), s.strip()) for s in row["allowed-function-codes"].split(",")]


def _units(cfg):
    result = {cfg["unit-id"]}
    value = cfg.get("additional-units", "")
    for text in value.split(",") if value and value != "none" else ():
        text = text.strip()
        if (not re.fullmatch(r"[1-9][0-9]{0,2}", text) or int(text) > 247
                or int(text) in result or len(result) >= 16):
            raise ValueError("Select up to 15 distinct additional RTU unit IDs from 1 to 247")
        result.add(int(text))
    return result


def _bounds(row):
    value = row["ip-range"]
    if "-" in value:
        first, last = (ip.IPv4Address(part.strip()) for part in value.split("-"))
    else:
        network = ip.IPv4Network(value)
        first, last = network.network_address, network.broadcast_address
    if not first.is_loopback or not last.is_loopback or last < first:
        raise ValueError("Only ascending loopback ranges are supported")
    return first, last


def validate(tables):
    cfg = tables[BASE][0]
    if (cfg["hardware-port"] or not cfg["disabled"]) and not re.fullmatch(r"tty(?:ACM|USB)[0-9]{1,4}", cfg["hardware-port"]):
        raise ValueError("Specify a USB serial device such as ttyUSB0")
    if cfg["tcp-port"] != 502 and not 1024 <= cfg["tcp-port"] <= 65535:
        raise ValueError("Use port 502 or a port from 1024 to 65535")
    if not 1 <= cfg["unit-id"] <= 247 or not 100 <= cfg["timeout"] <= 3000:
        raise ValueError("Choose unit ID 1–247 and timeout 100–3000 ms")
    if (cfg["parity"] not in ("none", "odd", "even") or cfg["stop-bits"] not in (1, 2)
            or cfg["baud-rate"] not in (9600, 19200, 38400, 57600, 115200)):
        raise ValueError("Use standard 9600–115200 baud, 1 or 2 stop bits and none/even/odd parity")
    if len(tables[ACL]) > 32:
        raise ValueError("At most 32 Modbus rules")
    units = _units(cfg)
    for row in tables[ACL]:
        _bounds(row)
        codes = _codes(row)
        if not set(codes) <= {"1", "2", "3", "4"} or len(set(codes)) != len(codes):
            raise ValueError("Choose distinct read functions from 1,2,3,4")
        if row.get("unit-id", cfg["unit-id"]) not in units:
            raise ValueError("Select an enrolled RTU unit for each security rule")
        if "max-quantity" in row:
            maximum = 125 if set(codes) & {"3", "4"} else 2000
            if not 1 <= row["max-quantity"] <= maximum:
                raise ValueError(f"Use a read quantity of 1–{maximum} for this rule")
        if not row["first-address"] <= row["last-address"] <= 65535:
            raise ValueError("Choose an inclusive address window in 0–65535")
    if not cfg["disabled"] and not any(not r["disabled"] for r in tables[ACL]):
        raise ValueError("Enable at least one read rule before starting Modbus")


@contextmanager
def _serial(cfg):
    name = cfg["hardware-port"]
    if name in hardware._busy():
        raise ValueError("Port already occupied")
    expected = (Path("/sys/class/tty") / name / "dev").read_text().strip()
    fd = os.open("/dev/" + name, os.O_NOFOLLOW | os.O_NOCTTY | os.O_NONBLOCK | os.O_RDWR)
    old = None
    try:
        info = os.fstat(fd)
        if not stat.S_ISCHR(info.st_mode) or f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}" != expected:
            raise ValueError("Unexpected serial device")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        old = termios.tcgetattr(fd)
        mode = termios.tcgetattr(fd)
        mode[0] = mode[1] = mode[3] = 0
        mode[2] = termios.CS8 | termios.CLOCAL | termios.CREAD
        if cfg["parity"] != "none":
            mode[2] |= termios.PARENB
            if cfg["parity"] == "odd":
                mode[2] |= termios.PARODD
        if cfg["stop-bits"] == 2:
            mode[2] |= termios.CSTOPB
        mode[4] = mode[5] = getattr(termios, "B" + str(cfg["baud-rate"]))
        mode[6][termios.VMIN] = 0
        mode[6][termios.VTIME] = 0
        termios.tcsetattr(fd, termios.TCSANOW, mode)
        yield fd
    finally:
        if old is not None:
            with suppress(OSError, termios.error):
                termios.tcsetattr(fd, termios.TCSANOW, old)
        os.close(fd)


def _crc(data):
    crc = 0xffff
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0xa001 if crc & 1 else 0)
    return crc.to_bytes(2, "little")


def _read_rtu(fd, request, expected, timeout):
    time.sleep(0.005)  # RTU quiet interval even at the lowest supported rate.
    termios.tcflush(fd, termios.TCIFLUSH)
    frame = request + _crc(request)
    deadline = time.monotonic() + timeout
    if os.write(fd, frame) != len(frame):
        raise OSError("Short RTU write")
    data = bytearray()
    length = 3
    while len(data) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            raise TimeoutError("No RTU reply")
        chunk = os.read(fd, length - len(data))
        if not chunk:
            raise OSError("RTU endpoint removed")
        data.extend(chunk)
        if len(data) == 3:
            if data[0] != request[0] or data[1] & 0x7f != request[1]:
                raise ValueError("RTU unit or function mismatch")
            if data[1] & 0x80:
                length = 5
            elif data[2] == expected:
                length = expected + 5
            else:
                raise ValueError("Invalid RTU byte count")
    if _crc(data[:-2]) != data[-2:]:
        raise ValueError("RTU CRC mismatch")
    return bytes(data[1:-2])


def _receive(peer, length, deadline):
    data = b""
    while len(data) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("Request deadline exceeded")
        peer.settimeout(remaining)
        chunk = peer.recv(length - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


class Gateway:
    def __init__(self, tables):
        self.cfg = tables[BASE][0]
        self.units = _units(self.cfg)
        self.rules = [(*_bounds(r), _codes(r), r["first-address"], r["last-address"],
                       r.get("unit-id", self.cfg["unit-id"]), r.get("max-quantity"), r[".id"])
                      for r in tables[ACL] if not r["disabled"]]
        self.counters = {"read-count": 0, "denied": 0, "errors": 0, "timeouts": 0, "exceptions": 0}
        self.stats = {rule[-1]:{"matched": 0, "read-count": 0, "errors": 0, "timeouts": 0, "exceptions": 0}
                      for rule in self.rules}

    def _request(self, fd, peer, client, current):
        limit = time.monotonic() + 1
        header = _receive(peer, 7, limit)
        tx, protocol, length, unit = struct.unpack(">HHHB", header)
        if protocol or not 2 <= length <= 254:
            raise ValueError("Invalid MBAP header")
        data = _receive(peer, length - 1, limit)
        fn = data[0]
        exception = 0
        if unit not in self.units:
            exception = 11
        elif fn not in (1, 2, 3, 4):
            exception = 1
        elif len(data) != 5:
            exception = 3
        else:
            start, count = struct.unpack(">HH", data[1:])
            if not 1 <= count <= (2000 if fn <= 2 else 125):
                exception = 3
            else:
                selected = next((ref for begin, end, codes, low, high, address, cap, ref in self.rules
                                 if unit == address and begin <= client <= end and str(fn) in codes and low <= start
                                 and count <= (cap or (512 if fn <= 2 else 64))
                                 and start + count - 1 <= high), None)
                if selected is None:
                    exception = 2
        if exception:
            self.counters["denied"] += 1
        else:
            if not current():
                return False
            stats = self.stats[selected]
            stats["matched"] += 1
            stats.update({"last-function": fn, "last-address-read": start, "last-quantity": count,
                          "last-unit": unit})
            before = time.monotonic()
            try:
                expected = (count + 7) // 8 if fn <= 2 else 2 * count
                answer = _read_rtu(fd, bytes([unit]) + data, expected, self.cfg["timeout"] / 1000)
                if answer[0] & 0x80:
                    stats["exceptions"] += 1
                    self.counters["exceptions"] += 1
                    self.counters["errors"] += 1
                    self.counters["last-error"] = "RTU exception " + str(answer[1])
                    stats["errors"] += 1
                else:
                    stats["last-read"] = self.counters["last-read"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
                    self.counters["read-count"] += 1
                    stats["read-count"] += 1
            except (TimeoutError, ValueError) as error:
                stats["timeouts"] += int(isinstance(error, TimeoutError))
                self.counters["errors"] += 1
                stats["errors"] += 1
                self.counters["last-error"] = str(error)
                self.counters["timeouts"] += int(isinstance(error, TimeoutError))
                exception = 11
            stats["response-ms"] = self.counters["response-ms"] = round((time.monotonic()-before)*1000, 2)
            if not current():
                return False
        if exception:
            answer = bytes([fn | 0x80, exception])
        peer.settimeout(0.5)
        peer.sendall(struct.pack(">HHHB", tx, 0, len(answer) + 1, unit) + answer)
        return True

    def serve(self, current, report):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(("127.0.0.1", self.cfg["tcp-port"]))
            with _serial(self.cfg) as fd:
                server.listen(4)
                server.settimeout(0.5)
                while current():
                    report("listening", self.counters)
                    try:
                        peer, source = server.accept()
                    except socket.timeout:
                        continue
                    with peer:
                        client = ip.IPv4Address(source[0])
                        if not any(first <= client <= last for first, last, *_ in self.rules):
                            self.counters["denied"] += 1
                            continue
                        for _ in range(16):
                            try:
                                if not current() or not self._request(fd, peer, client, current):
                                    break
                                report("listening", self.counters)
                            except (EOFError, ConnectionError, socket.timeout, ValueError):
                                break
