# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Fixed pppd serial connect helper for a single data call or an inbound answer."""
import json
import os
from pathlib import Path
import re
import select
import stat
import sys
import time

RUN = Path("/run/openros-lines")
NUMBERS = ("*99#", "*99***1#")


def validate(row, incoming):
    if row.get("modem-init", "ATE0") not in ("ATE0", "ATZ"):
        raise ValueError("Use ATE0 or ATZ as the modem initialization")
    if incoming:
        if not 1 <= row.get("ring-count", 1) <= 16:
            raise ValueError("Select a ring count from 1 through 16")
        return
    if row.get("dial-command", "ATD") not in ("ATD", "ATDT") or row.get("phone", "*99***1#") not in NUMBERS:
        raise ValueError("Only cellular packet data using ATD or ATDT is supported")
    apn = row.get("apn", "")
    if (not 1 <= len(apn) <= 100 or any(not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part)
                                        for part in apn.split("."))):
        raise ValueError("Use a valid packet data APN")
    if row.get("dial-on-demand"):
        raise ValueError("A cellular link requires manual activation")


def _send(command):
    data = (command + "\r").encode("ascii")
    if os.write(1, data) != len(data):
        raise OSError


def _wait(wanted, timeout, count=1):
    deadline = time.monotonic() + timeout
    line = bytearray()
    for _ in range(8192):
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([0], [], [], left)[0]:
            raise TimeoutError
        octet = os.read(0, 1)
        if not octet:
            raise OSError
        if octet not in (b"\r", b"\n"):
            if len(line) >= 256:
                raise ValueError
            line.extend(octet)
            continue
        result = line.decode("ascii", errors="replace").strip()
        line.clear()
        if result in ("NO CARRIER", "BUSY", "NO DIALTONE", "NO ANSWER", "ERROR") or result.startswith("+CME ERROR"):
            raise ValueError
        if result == wanted or wanted == "CONNECT" and result.startswith("CONNECT "):
            count -= 1
            if not count:
                return result
    raise ValueError


def connect(token):
    if os.geteuid() or not re.fullmatch("[0-9A-F]{1,8}", token) or not os.isatty(0) or not os.isatty(1):
        raise ValueError
    path = RUN / (token + ".modem")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        info = os.fstat(f.fileno())
        if info.st_uid or info.st_mode & 0o077 or not stat.S_ISREG(info.st_mode) or info.st_size > 1024:
            raise ValueError
        cfg = json.loads(f.read(1024))
    if not re.fullmatch("tty(?:USB|ACM)[0-9]{1,3}", cfg["port"]):
        raise ValueError
    device = (Path("/dev") / cfg["port"]).lstat()
    if not stat.S_ISCHR(device.st_mode) or any(os.fstat(fd).st_rdev != device.st_rdev for fd in (0, 1)):
        raise ValueError
    validate(cfg, cfg["incoming"])
    for command in (cfg.get("modem-init", "ATE0"), "ATE0Q0V1", "ATS0=0"):
        _send(command)
        _wait("OK", 5)
    if cfg["incoming"]:
        _wait("RING", 300, cfg.get("ring-count", 1))
        _send("ATA")
    else:
        _send('AT+CGDCONT=1,"IP","' + cfg["apn"] + '"')
        _wait("OK", 8)
        _send(cfg.get("dial-command", "ATD") + cfg.get("phone", "*99***1#"))
    response = _wait("CONNECT", 60)
    speed = re.fullmatch(r"CONNECT ([0-9]{1,9})(?:[/ ].*)?", response)
    if speed:
        fd = os.open(RUN / (token + ".speed"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as out:
            out.write(speed[1])


if __name__ == "__main__":
    try:
        connect(sys.argv[1])
    except (OSError, KeyError, ValueError, TypeError, IndexError):
        sys.exit(1)
