# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Optional PIN-protected status console on a dedicated Linux virtual terminal."""
from contextlib import contextmanager, suppress, closing
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import secrets
import select
import signal
import socket
import stat
import struct
import sys
import termios
import time

import openros_extras as extras
import openros_display_panel as panel
import openros_provider as provider
import openros_storage as storage

LCD, PIN = "lcd", "lcd/pin"
SCREENS, LINKS, PAGES = ("lcd/lcd-" + name + "-list" for name in ("screen", "interface", "page"))
SCHEMAS = {
    LCD: ("set backlight recalibrate", "?enabled ?touchscreen touch-device backlight-timeout default-screen "
          "time-interval color-scheme ?read-only-mode ?flip-screen !status !terminal !current-screen !locked !backlight "
          "!touch-status !calibrated !calibration !orientation"),
    PIN: ("set", "pin-number ?hide-pin-number !configured !locked !retry-after !failed-attempts"),
    SCREENS: ("set enable disable display", "*+name timeout ?disabled !displayed"),
    LINKS: (provider.EDIT + " display", "*name #timeout max-speed ?disabled !displayed !state !rx-rate !tx-rate"),
    PAGES: ("add set remove display", "*interfaces #timeout !displayed !enabled-interfaces"),
}
HINTS = {
    LCD: "Set a PIN before enabling tty8. Ctrl+Alt+F8 selects it. Optional Touch Device is a dedicated event number such as event5. "
         "Recalibrate requires local unlock. Flip needs an eight-pixel framebuffer font. Backlight blanks or wakes the console. "
         "With read-only mode off, unlocked users may save display preferences.",
    PIN: "Set a separate 6–12 digit PIN. The saved verifier cannot be displayed. Hiding the PIN also "
         "hides its length while typing. Changing the PIN locks the display.",
    SCREENS: "Built-in main menu, stats, interfaces and pages. Use a timeout from 1s to 60s. "
             "Choose another default screen before disabling it.",
    LINKS: "One Linux interface per row. Timeout is in seconds. Max speed sets the meter scale, "
           "for example 100M, 1G or auto. Display selects this interface without unlocking the console.",
    PAGES: "Comma-separated interface names from the interface list, up to six per page. "
           "Disabled interfaces are skipped. Set an optional per-page timeout in seconds, or zero to inherit the screen timeout.",
}
SINGLE = {LCD, PIN}
SECRET_FIELDS = {PIN: {"pin-number"}}
DEFAULTS = {
    LCD: {"enabled": False, "backlight-timeout": "5m", "default-screen": "main menu",
          "time-interval": "2s", "color-scheme": "dark"},
    PIN: {"hide-pin-number": True},
    SCREENS: {"timeout": "10s", "disabled": False},
    LINKS: {"timeout": 10, "max-speed": "auto", "disabled": False},
    PAGES: {},
}
# provider.Database reserves the 'name' column for single-token object names.
SCREEN_NAMES = ("main", "stats", "interfaces", "pages")
INITIAL = {SCREENS: [{"name": name} for name in SCREEN_NAMES]}
TTY = "/dev/tty8"
RUNTIME = Path("/run/openros-display.json")
CONTROL = Path("/run/openros-display-control.json")
CLEAR = b"\033[0m\033[H\033[2J\033[3J"
VT_GETSTATE, KDGETMODE = 0x5603, 0x4b3b


def _seconds(text, low, high):
    match = re.fullmatch(r"([0-9]{1,4})(s|m|h)?", text)
    if match:
        result = int(match[1]) * {"s": 1, "m": 60, "h": 3600}[match[2] or "s"]
        if low <= result <= high:
            return result
    raise ValueError(f"Choose an interval from {low}s to {high}s")


def _scale(text):
    if text == "auto":
        return None
    match = re.fullmatch(r"([1-9][0-9]{0,12})([kKmMgG]?)", text)
    if not match:
        raise ValueError("Use auto or a positive bit rate such as 100M")
    return int(match[1]) * {"": 1, "k": 1000, "m": 10**6, "g": 10**9}[match[2].lower()]


def _members(row):
    return [key.strip() for key in row["interfaces"].split(",")]


def _default(cfg):
    return "main" if cfg["default-screen"] == "main menu" else cfg["default-screen"]


def _validate(tables):
    cfg = tables[LCD][0]
    digest = tables[PIN][0].get("pin-number")
    if digest is not None and not re.fullmatch(r"scrypt:[a-f0-9]{32}:[a-f0-9]{64}", digest):
        raise ValueError("Invalid display PIN verifier")
    if cfg["enabled"] and not digest:
        raise ValueError("Set a separate display PIN before enabling the console")
    _seconds(cfg["backlight-timeout"], 5, 7200)
    selection = cfg.get("touch-device", "")
    if (selection or cfg.get("touchscreen")) and not re.fullmatch(r"event[0-9]{1,4}/[a-f0-9]{24}", selection):
        raise ValueError("Select a dedicated input device such as event5 before enabling touch")
    _seconds(cfg["time-interval"], 1, 60)
    if cfg["color-scheme"] not in ("dark", "light"):
        raise ValueError("Choose dark or light")
    if [r["name"] for r in tables[SCREENS]] != list(SCREEN_NAMES):
        raise ValueError("The built-in screen list is fixed")
    for screen in tables[SCREENS]:
        _seconds(screen["timeout"], 1, 60)
    if _default(cfg) not in {r["name"] for r in tables[SCREENS] if not r["disabled"]}:
        raise ValueError("Choose an enabled default screen")
    if len(tables[LINKS]) > 32 or len(tables[PAGES]) > 16:
        raise ValueError("Up to 32 display interfaces and 16 pages")
    names = set()
    for row in tables[LINKS]:
        if len(row["name"]) > 15 or not 1 <= row["timeout"] <= 60:
            raise ValueError("Use a Linux interface name and timeout of 1–60 seconds")
        _scale(row["max-speed"])
        names.add(row["name"])
    seen = set()
    for row in tables[PAGES]:
        if not 0<=row.get("timeout",0)<=60:
            raise ValueError("Use 0–60 seconds per page")
        group = tuple(_members(row))
        if not 1 <= len(group) <= 6 or len(set(group)) != len(group) or set(group) - names or group in seen:
            raise ValueError("Select up to six distinct configured interfaces per unique page")
        seen.add(group)


DB = provider.Database("display", SCHEMAS, DEFAULTS, SINGLE, _validate, initial=INITIAL, secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def _verifier(pin, salt):
    result = hashlib.scrypt(pin.encode("ascii"), salt=bytes.fromhex(salt), n=16384, r=8, p=1, dklen=32)
    return "scrypt:" + salt + ":" + result.hex()


def _prepare(path, attrs):
    if path == LCD and attrs.get("touch-device") and "/" not in attrs["touch-device"]:
        with closing(panel.Panel(attrs["touch-device"])) as device:
            attrs["touch-device"] = device.selection
    if path == PIN and "pin-number" in attrs:
        value = attrs["pin-number"]
        if not re.fullmatch("[0-9]{6,12}", value):
            raise ValueError("Use 6–12 digits for the local display PIN")
        attrs["pin-number"] = _verifier(value, secrets.token_hex(16))


def _start(tables, previous=None):
    if tables[LCD][0]["enabled"]:
        provider.worker(__file__, "display")


def boot():
    with provider.locked("display"):
        _start(DB.load())


def _revision():
    info = DB.path.stat()
    return [info.st_ino, info.st_mtime_ns]


def _load(path):
    try:
        return json.loads(storage._read(path, 65536))
    except (OSError, ValueError):
        return {}


def change(path, verb, attrs):
    if (path, verb) in ((LCD, "backlight"), (LCD, "recalibrate"), (LINKS, "display"),(PAGES,"display"),(SCREENS,"display")):
        with provider.locked("display"):
            tables = DB.load()
            if not tables[LCD][0]["enabled"] or attrs.keys() - {".id"}:
                raise ValueError("Enable the display and select the action without additional settings")
            if path == LCD and attrs.get(".id", "*1") != "*1":
                raise ValueError("Choose the display console")
            if verb == "recalibrate":
                state = _load(RUNTIME)
                if (not tables[LCD][0].get("touchscreen") or state.get("revision") != _revision()
                        or state.get("locked", True) or state.get("touch-status") != "ready"
                        or time.monotonic() - state.get("at", 0) > 5):
                    raise ValueError("Enable and unlock the local touchscreen before calibration")
            if path in (SCREENS,PAGES):
                chosen = next((r for r in tables[path] if r[".id"]==attrs.get(".id")),None)
                if not chosen or chosen.get("disabled"):
                    raise ValueError("Select an enabled screen or page")
                if path==PAGES and tables[SCREENS][3]["disabled"]:
                    raise ValueError("Enable the pages screen first")
            if path == LINKS:
                if not any(r[".id"] == attrs.get(".id") and not r["disabled"] for r in tables[LINKS]):
                    raise ValueError("Select one enabled interface")
                if tables[SCREENS][2]["disabled"]:
                    raise ValueError("Enable the interfaces screen first")
            _start(tables)
            cmd = {"action": verb, "path":path, "id": attrs.get(".id"), "revision": _revision(), "token": secrets.token_hex(8),
                   "deadline": time.monotonic() + 10}
            storage._write(CONTROL, json.dumps(cmd).encode())
            return {".id": attrs.get(".id", "*1"), "status": "requested"}
    def linked(tables,previous,row):
        if path==LINKS and verb=="set" and "name" in attrs:
            old = next(r["name"] for r in previous[LINKS] if r[".id"]==row[".id"])
            for page in tables[PAGES]:
                page["interfaces"] = ",".join(row["name"] if member==old else member for member in _members(page))
    return DB.change(path, verb, attrs, apply=_start, prepare=_prepare,linked=linked)


def read(path):
    with provider.locked("display"):
        tables = DB.load()
        state = _load(RUNTIME)
        enabled = tables[LCD][0]["enabled"]
        if not enabled or state.get("revision") != _revision() or time.monotonic() - state.get("at", 0) > 5:
            state = {}
    locked = state.get("locked", True)
    active = state.get("current-screen", "")
    if path == LCD:
        return [{"read-only-mode": True, "touchscreen": False, "flip-screen": False, **tables[path][0],
                 "touch-status": state.get("touch-status", "inactive"), "calibrated": state.get("calibrated", False),
                 "calibration": state.get("calibration", ""), "orientation": state.get("orientation", ""),
                 "status": state.get("status", "waiting" if enabled else "disabled"), "terminal": TTY,
                 "current-screen": active, "locked": locked, "backlight": state.get("visible", False)}]
    if path == PIN:
        row = tables[path][0]
        return [{**DB.public(PIN, row), "configured": "pin-number" in row, "locked": locked,
                 "failed-attempts":state.get("failures",0),"retry-after":state.get("retry",0)}]
    if path == SCREENS:
        return [{**row, "displayed": row["name"] == active} for row in tables[path]]
    if path == LINKS:
        return [{**row, "displayed": row["name"] in state.get("interfaces", []),
                 **state.get("metrics", {}).get(row["name"], {})} for row in tables[path]]
    enabled = {r["name"] for r in tables[LINKS] if not r["disabled"]}
    return [{**row, "displayed": row[".id"] == state.get("page"),
             "enabled-interfaces": ",".join(k for k in _members(row) if k in enabled)} for row in tables[PAGES]]


def _available():
    for line in Path("/proc/consoles").read_text().splitlines():
        if line.split()[0] == "tty8" or line.split()[0] == "tty0" and "C" in line.partition("(")[2]:
            raise ValueError("Reserved system console")
    # A session can keep a controlling terminal after redirecting its file
    # descriptors. A free device node alone does not imply a free console.
    for entry in Path("/proc").glob("[0-9]*/stat"):
        with suppress(OSError):
            fields = entry.read_text(errors="replace").rpartition(") ")[2].split()
            if len(fields) > 4 and fields[4] == str(os.makedev(4, 8)):
                raise ValueError("Virtual terminal belongs to a session")
    for entry in Path("/proc").glob("[0-9]*/fd/*"):
        with suppress(OSError):
            if os.readlink(entry) == TTY:
                raise ValueError("Virtual terminal busy")


def _active(fd):
    if struct.unpack("=I", fcntl.ioctl(fd, KDGETMODE, bytes(4)))[0] != 0:
        raise ValueError("Graphics terminal unavailable")
    return struct.unpack("=HHH", fcntl.ioctl(fd, VT_GETSTATE, bytes(6)))[0] == 8


@contextmanager
def _terminal():
    _available()
    fd = os.open(TTY, os.O_RDWR | os.O_NOFOLLOW | os.O_NOCTTY | os.O_NONBLOCK)
    saved = None
    exclusive = False
    try:
        info = os.fstat(fd)
        if not stat.S_ISCHR(info.st_mode) or info.st_rdev != os.makedev(4, 8):
            raise ValueError("Unexpected console device")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _active(fd)
        fcntl.ioctl(fd, termios.TIOCEXCL)
        exclusive = True
        saved = termios.tcgetattr(fd)
        mode = termios.tcgetattr(fd)
        mode[3] &= ~(termios.ECHO | termios.ECHONL | termios.ICANON | termios.ISIG | termios.IEXTEN)
        mode[0] &= ~(termios.IXON | termios.IXOFF)
        mode[6][termios.VMIN] = 1
        mode[6][termios.VTIME] = 0
        termios.tcsetattr(fd, termios.TCSAFLUSH, mode)
        os.write(fd, CLEAR + b"\033[?25l")
        yield fd
    finally:
        if saved is not None:
            with suppress(OSError):
                os.write(fd, CLEAR + b"\033[?25h")
            with suppress(OSError, termios.error):
                termios.tcsetattr(fd, termios.TCSAFLUSH, saved)
        if exclusive:
            with suppress(OSError):
                fcntl.ioctl(fd, termios.TIOCNXCL)
        os.close(fd)


def _readings(links, before, now):
    result, counters = {}, {}
    for key in links:
        dev = Path("/sys/class/net") / key
        state = extras._text(dev / "operstate", "unavailable")
        result[key] = {"state": state}
        identity = extras._text(dev / "ifindex")
        for direction in ("rx", "tx"):
            text = extras._text(dev / "statistics" / (direction + "_bytes"))
            if not text.isdecimal():
                continue
            k = key, identity, direction
            value = int(text)
            then, old = before.get(k, (now, value))
            if then < now and old <= value:
                result[key][direction + "-rate"] = round(8 * (value - old) / (now - then))
            counters[k] = now, value
    return result, counters


def _slides(tables, links):
    screens = [row for row in tables[SCREENS] if not row["disabled"]]
    slides = []
    for row in screens:
        name = row["name"]
        seconds = _seconds(row["timeout"], 1, 60)
        if name == "interfaces" and links:
            for interface, rule in links.items():
                slides.append((name, rule[".id"], [interface], min(seconds, rule["timeout"])))
        elif name == "pages" and tables[PAGES]:
            for page in tables[PAGES]:
                members = [k for k in _members(page) if k in links]
                slides.append((name, page[".id"], members, page.get("timeout") or seconds))
        else:
            slides.append((name, "", [], seconds))
    return slides


def _rate(value):
    if value is None:
        return "--"
    for divisor, suffix in ((10**9, "G"), (10**6, "M"), (1000, "k")):
        if value >= divisor:
            return f"{value / divisor:.1f}{suffix}"
    return str(value)


def _content(slide, metrics, links):
    name, _, targets, _ = slide
    lines = [f"OpenROS   {name.upper()}   {time.strftime('%H:%M:%S')}", ""]
    if name == "main":
        lines += ["Identity  " + socket.gethostname(), "Uptime    " + extras._text("/proc/uptime").split()[0] + "s",
                  "Links     " + str(len(links))]
    elif name == "stats":
        info = {s.split(":")[0]: int(s.split()[1]) for s in Path("/proc/meminfo").read_text().splitlines()
                if s.startswith(("MemTotal:", "MemAvailable:"))}
        volume = os.statvfs(storage.RW)
        lines += ["Load      " + " ".join(extras._text("/proc/loadavg").split()[:3]),
                  f"RAM free  {info['MemAvailable']//1024} / {info['MemTotal']//1024} MiB",
                  f"Disk free {volume.f_bavail * volume.f_frsize // 1048576} MiB"]
    elif not targets:
        lines.append("No enabled interfaces on this screen")
    else:
        lines.append("Interface         RX bit/s   TX bit/s   Link")
        for key in targets:
            values = metrics.get(key, {})
            rx, tx = values.get("rx-rate"), values.get("tx-rate")
            lines.append(f"{key:15} {_rate(rx):>10} {_rate(tx):>10}   {values.get('state', '')}")
            if name == "interfaces":
                limit = _scale(links[key]["max-speed"])
                if not limit:
                    speed = extras._text(Path("/sys/class/net") / key / "speed")
                    limit = int(speed) * 1000000 if speed.isdecimal() else None
                if limit:
                    for title, rate in (("RX", rx), ("TX", tx)):
                        if rate is not None:
                            fill = min(24, round(rate * 24 / limit))
                            lines.append(f"{title}  [{'#' * fill}{'-' * (24-fill)}] {100*rate/limit:.1f}%")
    return lines + ["", "N next   P previous   L lock"]


def _draw(fd, lines, light, flip=False):
    width, height = os.get_terminal_size(fd)
    if width < 32 or height < 8:
        raise ValueError("Display requires a larger terminal")
    # Never pass host names or reported device text as terminal control data.
    rows = ["".join(c if " " <= c <= "~" else "?" for c in s)[:width-1] for s in lines[:height-1]]
    if flip:
        rows.extend([""]*(height-1-len(rows)))
        rows = [line[::-1].rjust(width-1) for line in reversed(rows)]
    palette = b"\033[30;47m" if light else b"\033[37;40m"
    message = palette + b"\033[H\033[2J" + b"\r\n".join(r.encode("ascii") for r in rows)
    deadline = time.monotonic() + 0.5
    while message:
        if time.monotonic() >= deadline or not select.select([], [fd], [], 0.5)[1]:
            raise OSError(errno.EIO, "Console busy")
        size = os.write(fd, message[:2048])
        if size <= 0:
            raise OSError(errno.EIO, "Short console write")
        message = message[size:]


def _save(revision, **state):
    state.update(at=time.monotonic(), revision=revision)
    storage._write(RUNTIME, json.dumps(state).encode())


def _preference(verb, slide, revision, cfg):
    # A local presentation change cannot race a PIN rotation or remote lock.
    def guarded(tables, previous):
        if previous[LCD][0].get("read-only-mode", True) or _revision() != revision:
            raise ValueError("Display permissions changed")

    values = ({"default-screen": slide[0]} if verb == "d" else
              {"color-scheme": "dark" if cfg["color-scheme"] == "light" else "light"})
    DB.change(LCD, "set", values, apply=guarded)


def _session(fd, tables, revision, touch):
    cfg, security = tables[LCD][0], tables[PIN][0]
    digest = security["pin-number"]
    timeout = _seconds(cfg["backlight-timeout"], 5, 7200)
    flip = cfg.get("flip-screen", False)
    writable = not cfg.get("read-only-mode", True)
    calibration, deadline, taps = "", 0, None
    refresh = _seconds(cfg["time-interval"], 1, 60)
    links = {r["name"]: r for r in tables[LINKS] if not r["disabled"]}
    slides = _slides(tables, links)
    position = next(i for i, slide in enumerate(slides) if slide[0] == _default(cfg))
    locked, visible, active = True, False, False
    entered, command = "", ""
    last_input = time.monotonic()
    render_at = measure_at = next_slide = heartbeat = 0
    failed = _load(Path("/run/openros-display-retry.json"))
    failures, retry = failed.get("count",0),failed.get("until",0)
    metrics, counters = {}, {}
    while revision == _revision():
        now = time.monotonic()
        selected = _active(fd)
        if active != selected:
            active, visible, locked = selected, selected, True
            entered = ""
            taps, calibration = None, ""
            if touch:
                touch.contact = True
            last_input = now
            termios.tcflush(fd, termios.TCIFLUSH)
            os.write(fd, CLEAR)
            render_at = heartbeat = 0
        if now >= measure_at:
            metrics, counters = _readings(links, counters, now)
            measure_at = now + refresh
        action = _load(CONTROL)
        if (action.get("revision") == revision and action.get("token") != command
                and now <= action.get("deadline", 0)):
            command = action["token"]
            if action["action"] == "backlight" and active:
                visible, locked, entered = not visible, True, ""
                last_input = now
            elif action["action"] == "recalibrate" and active and touch and not locked:
                taps, deadline, calibration = [], now + 60, "tap 1 of 4"
                last_input = now
            elif action["action"] == "display":
                if action.get("path")==SCREENS:
                    name = next(row["name"] for row in tables[SCREENS] if row[".id"]==action["id"])
                    position = next(i for i,slide in enumerate(slides) if slide[0]==name)
                else:
                    name = "pages" if action.get("path")==PAGES else "interfaces"
                    position = next(i for i,slide in enumerate(slides) if slide[0]==name and slide[1]==action["id"])
                next_slide = now + slides[position][3]
            render_at = heartbeat = 0
        if visible and now - last_input >= timeout:
            visible, locked, entered = False, True, ""
            render_at = heartbeat = 0
        if taps is not None and (locked or now >= deadline):
            taps, calibration = None, "cancelled"
            render_at = heartbeat = 0
        if active:
            chars = os.read(fd, 64).decode("ascii", "ignore") if select.select([fd], [], [], 0)[0] else ""
            width, height = os.get_terminal_size(fd)
            if touch:
                try:
                    point = touch.tap()
                except (ValueError, OSError):
                    touch.close()
                    touch, taps, calibration = None, None, "panel unavailable"
                    locked, entered = True, ""
                    render_at = heartbeat = 0
                    point = None
                if point is not None:
                    last_input = now
                    render_at = heartbeat = 0
                    if not visible:
                        visible = True
                    elif taps is not None:
                        taps.append(point)
                        if len(taps) < 4:
                            calibration = f"tap {len(taps)+1} of 4"
                        else:
                            try:
                                touch.calibrate(taps)
                                calibration = "complete"
                            except (ValueError, OSError):
                                calibration = "failed"
                            taps = None
                    elif height >= 8:
                        chars += panel.button(touch.position(point, flip), height-1, locked, writable)
            for char in chars:
                last_input = now
                render_at = heartbeat = 0
                if taps is not None:
                    if char in ("\x1b", "l", "L"):
                        taps, calibration = None, "cancelled"
                        if char.lower() == "l":
                            locked, entered = True, ""
                    continue
                if not visible:
                    visible = True
                    continue
                if locked:
                    if now < retry:
                        continue
                    if char in "\r\n":
                        if not entered:
                            continue
                        match = secrets.compare_digest(digest, _verifier(entered, digest.split(":")[1]))
                        entered = ""
                        if match:
                            locked, failures, retry = False, 0, 0
                            Path("/run/openros-display-retry.json").unlink(missing_ok=True)
                            next_slide = now + slides[position][3]
                        else:
                            failures = min(failures + 1, 5)
                            retry = now + min(30, 2**failures)
                            storage._write(Path("/run/openros-display-retry.json"),
                                           json.dumps({"count":failures,"until":retry}).encode())
                    elif char in "\x7f\b":
                        entered = entered[:-1]
                    elif char.isdigit() and len(entered) < 12:
                        entered += char
                elif char.lower() == "l":
                    locked, entered = True, ""
                elif writable and char.lower() in ("c", "d"):
                    _preference(char.lower(), slides[position], revision, cfg)
                    return
                elif writable and touch and char.lower() == "r":
                    taps, deadline, calibration = [], now + 60, "tap 1 of 4"
                elif char.lower() in ("n", "p", " "):
                    position = (position + (-1 if char.lower() == "p" else 1)) % len(slides)
                    next_slide = now + slides[position][3]
        if not locked and taps is None and now >= next_slide:
            position = (position + 1) % len(slides)
            next_slide = now + slides[position][3]
            render_at = heartbeat = 0
        slide = slides[position]
        if active and now >= render_at:
            if not visible:
                os.write(fd, CLEAR)
            elif locked:
                prompt = "Display PIN  " + ("" if security["hide-pin-number"] else "*" * len(entered))
                if now < retry:
                    prompt = f"Retry in {int(retry-now)+1}s"
                lines = panel.keypad(width-1, height-1, prompt) if touch and height >= 8 else ["OpenROS    Locked", "", prompt]
                _draw(fd, lines, False, flip)
            elif taps is not None:
                _draw(fd, panel.target_lines(width-1, height-1, len(taps), flip), False, flip)
            else:
                lines = _content(slide, metrics, links)
                if writable:
                    lines[1] = "C color scheme       D save default" + ("       R recalibrate" if touch else "")
                if touch:
                    lines[-1] = "P previous       L lock       N next"
                _draw(fd, lines, cfg["color-scheme"] == "light", flip)
            render_at = now + (1 if locked else refresh)
        if now >= heartbeat:
            name = "" if locked else slide[0]
            _save(revision, status="inactive VT" if not active else "blank" if not visible else "locked" if locked else "active",
                  visible=visible, locked=locked, metrics=metrics, page=slide[1] if name == "pages" else "",
                  failures=failures,retry=max(0,int(retry-now+0.99)),
                  interfaces=[] if locked else slide[2], calibrated=bool(touch and touch.anchors),
                  calibration=calibration, orientation="180 degrees" if flip else "normal",
                  **{"current-screen": name, "touch-status": "ready" if touch else
                     "unavailable" if cfg.get("touchscreen") else "disabled"})
            heartbeat = now + 1
        time.sleep(0.04 if active and touch else 0.15)


def _worker():
    while True:
        try:
            with provider.locked("display"):
                tables, revision = DB.load(), _revision()
            cfg = tables[LCD][0]
            if cfg["enabled"]:
                try:
                    with _terminal() as fd:
                        touch = None
                        if cfg.get("touchscreen"):
                            with suppress(OSError, ValueError):
                                touch = panel.Panel(cfg["touch-device"])
                        try:
                            with panel.orientation(fd, cfg.get("flip-screen", False)):
                                _session(fd, tables, revision, touch)
                        finally:
                            if touch:
                                touch.close()
                except (OSError, ValueError, termios.error, IndexError, KeyError, StopIteration):
                    status = "tty8 unavailable or occupied"
                    if cfg.get("flip-screen"):
                        status = "tty8 or framebuffer rotation unavailable"
                    _save(revision, status=status, locked=True)
        except (OSError, ValueError, KeyError):
            pass
        time.sleep(2)


def _terminate(signum, frame):
    # Unwind _terminal() so normal shutdown restores the saved tty mode.
    raise SystemExit(0)


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit("Expected --worker")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGTERM, _terminate)
    _worker()
