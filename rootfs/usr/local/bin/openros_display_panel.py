# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Dedicated tty8 presentation helpers. No global console or input changes."""
from contextlib import contextmanager
import ctypes
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import struct

import openros_storage as storage

# KDFONTOP changes the selected VC font under fbcon. VGA fonts can be
# shared across consoles, so never apply this operation to that driver.
FONT_OP = 0x4B72
FONT = struct.Struct("@5IP")
REVERSE = bytes(int(f"{v:08b}"[::-1], 2) for v in range(256))
TOUCH = 0x14a
TARGETS = ((.12, .14), (.88, .14), (.12, .86), (.88, .86))


def _framebuffer():
    drivers = []
    for path in Path("/sys/class/vtconsole").glob("vtcon*"):
        if (path / "bind").read_text().strip() == "1":
            name = (path / "name").read_text().lower()
            if "dummy" not in name:
                drivers.append(name)
    return bool(drivers) and all("frame buffer device" in name for name in drivers)


@contextmanager
def orientation(fd, flip):
    if not flip:
        yield
        return
    if not _framebuffer():
        raise ValueError("Flip requires a framebuffer console")
    # On x86-64 the kernel's KD_FONT_OP_GET uses a 32-byte pitch for 8-pixel cells.
    buf = ctypes.create_string_buffer(512 * 32)
    request = bytearray(FONT.pack(1, 0, 8, 32, 512, ctypes.addressof(buf)))
    fcntl.ioctl(fd, FONT_OP, request, True)
    _, _, width, height, count, _ = FONT.unpack(request)
    if width != 8 or not 1 <= height <= 32 or count not in (256, 512):
        raise ValueError("Flip requires an eight-pixel framebuffer font")
    original = buf.raw
    changed = bytearray(original)
    for i in range(0, count*32, 32):
        changed[i:i+height] = original[i:i+height][::-1].translate(REVERSE)
    request = FONT.pack(0, 1, width, height, count, ctypes.addressof(buf))
    buf.raw = bytes(changed)
    fcntl.ioctl(fd, FONT_OP, request)
    try:
        yield
    finally:
        buf.raw = original
        fcntl.ioctl(fd, FONT_OP, request)


def _get(fd, code, size):
    return fcntl.ioctl(fd, 0x80004500 | size << 16 | code, bytes(size))


def _axis(fd, axis):
    value, low, high, _, _, _ = struct.unpack("=6i", _get(fd, 0x40 + axis, 24))
    if high - low < 64:
        raise ValueError("Touch axis is not usable")
    return (value-low)/(high-low)


def _calibration_path():
    return (storage.RW if storage.status()["persistent"] else Path("/run")) / ".openros-panel-calibration.json"


def _map(raw, anchors):
    if not anchors:
        return raw
    (x, y), (a, b), (c, d) = anchors
    det = (a-x)*(d-y) - (c-x)*(b-y)
    if abs(det) < 0.25:
        raise ValueError("Touch calibration points too close")
    dx, dy = raw[0]-x, raw[1]-y
    return (.12 + .76*(dx*(d-y)-dy*(c-x))/det, .14 + .72*(dy*(a-x)-dx*(b-y))/det)


class Panel:
    def __init__(self, selection):
        self.fd = None
        self.anchors = None
        self.contact = True
        name, _, expected = selection.partition("/")
        if not re.fullmatch(r"event[0-9]{1,4}", name):
            raise ValueError("Select a dedicated Linux event device")
        path = Path("/dev/input") / name
        self.fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(self.fd)
            sysfs = Path("/sys/class/input") / name / "dev"
            if (not stat.S_ISCHR(info.st_mode) or os.major(info.st_rdev) != 13
                    or sysfs.read_text().strip() != f"13:{os.minor(info.st_rdev)}"):
                raise ValueError("Unsupported input device")
            # Restrict to absolute direct-touch devices. Refuse keyboards,
            # touchpads and composite panels with unrelated input controls.
            props = int.from_bytes(_get(self.fd, 0x09, 4), "little")
            keys = int.from_bytes(_get(self.fd, 0x21, 96), "little")
            axes = int.from_bytes(_get(self.fd, 0x23, 8), "little")
            allowed = sum(1 << key for key in (TOUCH, 0x145, 0x148, 0x14d, 0x14e, 0x14f))
            if (not props & 2 or axes & 3 != 3 or not keys & (1 << TOUCH) or keys & ~allowed):
                raise ValueError("Choose a dedicated direct touchscreen with BTN_TOUCH and absolute X/Y")
            _axis(self.fd, 0)
            _axis(self.fd, 1)
            identity = _get(self.fd, 0x02, 8) + _get(self.fd, 0x06, 128) + _get(self.fd, 0x07, 128)
            self.identity = hashlib.sha256(identity).hexdigest()[:24]
            if expected and expected != self.identity:
                raise ValueError("Touch hardware changed. Select the panel again")
            self.selection = name + "/" + self.identity
            try:
                data = json.loads(storage._read(_calibration_path(), 2048))
                anchors = data.get("anchors")
                if (data.get("panel") == self.identity and isinstance(anchors, list) and len(anchors) == 3
                        and all(isinstance(p, list) and len(p) == 2 and all(
                            type(v) in (int, float) and 0 <= v <= 1 for v in p) for p in anchors)):
                    _map((0, 0), anchors)
                    self.anchors = anchors
            except (ValueError, AttributeError, OSError):
                pass
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def tap(self):
        # Poll only the selected panel's current touch state. No global
        # input stream, event grab, keyboard access or event recording.
        active = bool(int.from_bytes(_get(self.fd, 0x18, 96), "little") & (1 << TOUCH))
        first = active and not self.contact
        self.contact = active
        if first:
            return (_axis(self.fd, 0), _axis(self.fd, 1))
        return None

    def position(self, point, flip):
        x, y = _map(point, self.anchors)
        return (1-x, 1-y) if flip else (x, y)

    def calibrate(self, taps):
        if (len(taps) != 4 or any(not 0 <= n <= 1 for point in taps for n in point)
                or math.dist(_map(taps[3], taps[:3]), TARGETS[3]) > .08):
            raise ValueError("Touch calibration failed")
        anchors = taps[:3]
        storage._write(_calibration_path(), json.dumps({"panel": self.identity, "anchors": anchors}).encode())
        self.anchors = anchors


def target_lines(width, height, index, flip):
    x, y = TARGETS[index]
    if flip:
        x, y = 1-x, 1-y
    rows = [""] * height
    rows[height//2-1] = f"Tap +  ({index+1}/4)".center(width)
    rows[height//2] = "Esc cancels".center(width)
    rows[int(height*y)] = " " * int(width*x) + "+"
    return rows


KEYPAD = ("123", "456", "789", "\b0\r")


def keypad(width, height, prompt):
    rows = [""] * height
    rows[0] = "OpenROS    Locked".center(width)
    rows[1] = prompt.center(width)
    for i, line in enumerate(KEYPAD):
        y = int(2+(i+.5)*(height-2)/4)
        rows[y] = "".join(("<" if c == "\b" else "OK" if c == "\r" else c).center(width//3) for c in line)
    return rows


def button(point, height, locked, writable):
    x, y = point
    if not 0 <= x < 1 or not 0 <= y < 1:
        return ""
    if locked:
        if y*height < 2:
            return ""
        return KEYPAD[int(4*(y*height-2)/(height-2))][int(3*x)]
    if writable and y < .2:
        return "c" if x < .5 else "d"
    return "pln"[int(3*x)]
