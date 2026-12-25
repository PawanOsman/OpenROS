# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Managed read-only gpsd receiver and local UPS health monitors.

No serial initialization strings, clock changes, NUT credentials, hardware
commands, shutdown helpers or shell fragments are accepted. Alerts can use
the host's timed console speaker. The UPS itself never receives a command.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import select
import shlex
import signal
import stat
import subprocess
import sys
import syslog
import time

import openros_extras as local
import openros_packages as packages
import openros_provider as provider
import openros_system_watchdog as watchdog
from openros_dhcp import elapsed, interval
from openros_network import atomic, number

GPS, UPS, USB = "system/gps", "system/ups", "system/ups/usb-port"
RUN = Path("/run/openros-peripherals")
GPSD = "/usr/sbin/gpsd"
PLUGGED = "system/resource/hardware/usb-settings"
HUBS = Path("/sys/bus/usb/devices")
TTY = Path("/sys/class/tty")
SERIAL = re.compile(r"tty(?:ACM|USB)[0-9]{1,4}")
OWNER, SAMPLE = RUN / "gpsd.owner", RUN / "monitors.json"
SINGLE = {GPS, PLUGGED, watchdog.WATCHDOG}
SCHEMAS = {
    GPS: ("set", "?enabled port #channel channel-port coordinate-format ?show-coordinates !status !running !mode !satellites "
          "!channel-ports !effective-port !satellites-used !latitude !longitude !altitude !speed !course "
          "!date-and-time !antenna-status !hdop !vdop !pdop !horizontal-error !vertical-error"),
    UPS: (provider.EDIT + " beep", "*name *port off-line-time min-run-time alarm-setting ?disabled comment !status !dynamic "
          "!alarm !offline-after !on-line !on-battery !model !version !serial-number !manufacture-date "
          "!nominal-battery-voltage !transfer-cause !run-time-left !battery-runtime !battery-charge "
          "!battery-voltage !line-voltage !output-voltage !load !temperature !frequency "
          "!ouput-voltage !replace-battery !smart-boost !smart-trim !overload !low-battery "
          "!alarm-active !speaker-status !last-beep !on-battery-for !device-beeper !device-alarm !vendor-id !product-id"),
    USB: ("", "!name !vendor-id !product-id !manufacturer !model !serial-number !monitor-ports !monitors !status"),
    watchdog.WATCHDOG: watchdog.SCHEMA,
    PLUGGED: ("set", "?authorization"),
}
HINTS = {
    GPS: "Choose a USB serial receiver such as ttyACM0 or ttyUSB0. The managed gpsd runs locally "
         "in read-only mode. Location display is opt-in. Use dd, dm, ddmm or dms. "
         "Channel selects a listed sibling of the same USB device. Omit it for the named port. "
         "Channel Port pins the expected tty and is filled at activation time for connected hardware. "
         "Submitting a port without a channel restores direct selection.",
    UPS: "Choose nut:NAME on the local NUT server or kernel:NAME from a detected power supply. "
         "New monitors start disabled. Offline time and minimum remaining runtime trigger warnings only. "
         "Use 0s to disable a threshold. Alarm Setting operates the local console speaker only. "
         "Delayed uses the offline threshold. None leaves warnings active. Beep requests one short local tone.",
    USB: "USB HID power devices identified by the Linux HID report descriptor. Monitoring requires "
         "a kernel power supply or a local NUT driver.",
    watchdog.WATCHDOG: watchdog.HINT,
    PLUGGED: "With authorization, a USB device that is plugged in later does nothing until /system resource hardware "
             "authorize names it.",
}
DEFAULTS = {
    GPS: {"enabled": False, "port": "", "coordinate-format": "ddmm", "show-coordinates": False},
    UPS: {"disabled": True, "off-line-time": "5m", "min-run-time": "2m"},
    watchdog.WATCHDOG: watchdog.DEFAULTS,
    PLUGGED: {"authorization": False},
}


def _seconds(value):
    return 0 if value in ("0s", "never") else number(interval(value), 1, 7 * 86400)


def _validate(tables):
    watchdog.check(tables[watchdog.WATCHDOG][0])
    receiver = tables[GPS][0]
    if (receiver["enabled"] or receiver["port"]) and not SERIAL.fullmatch(receiver["port"]):
        raise ValueError("Select a USB serial receiver such as ttyACM0")
    if "channel" in receiver and (not receiver["port"] or not 0 <= receiver["channel"] <= 31):
        raise ValueError("Select a USB receiver and one channel in 0–31")
    if "channel-port" in receiver and ("channel" not in receiver or not SERIAL.fullmatch(receiver["channel-port"])):
        raise ValueError("Specify the expected channel tty for the selected USB receiver")
    if receiver["enabled"] and "channel" in receiver and not receiver.get("channel-port"):
        raise ValueError("No serial function pinned to the selected channel")
    if receiver["coordinate-format"] not in ("dd", "dm", "ddmm", "dms"):
        raise ValueError("Use dd, dm, ddmm or dms")
    ports = set()
    if len(tables[UPS]) > 16:
        raise ValueError("Up to 16 local UPS monitors are supported")
    for row in tables[UPS]:
        port = row["port"]
        if not re.fullmatch(r"(?:nut|kernel):[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", port) or port in ports:
            raise ValueError("Choose a unique local nut:NAME or kernel:NAME port")
        ports.add(port)
        _seconds(row["off-line-time"])
        _seconds(row["min-run-time"])
        if row.get("alarm-setting", "none") not in ("immediate", "delayed", "low-battery", "none"):
            raise ValueError("Choose immediate, delayed, low-battery or none")
        if row.get("alarm-setting") == "delayed" and not _seconds(row["off-line-time"]):
            raise ValueError("Set an offline delay before selecting a delayed alarm")


class Database(provider.Database):
    def validate_settings(self, data):
        # Settings that were saved before the watchdog and the USB devices had any lack their tables.
        if isinstance(data, dict) and isinstance(data.get("tables"), dict) and {GPS, UPS} <= data["tables"].keys():
            data["tables"].setdefault(watchdog.WATCHDOG, [{".id": "*1", **watchdog.DEFAULTS, "watchdog-timer": False}])
            data["tables"].setdefault(PLUGGED, [{".id": "*1", **DEFAULTS[PLUGGED]}])
        super().validate_settings(data)


DB = Database("peripherals", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _snapshot(path):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return {}


def _identity(pid):
    proc = Path("/proc") / str(pid)
    start = (proc / "stat").read_text().rsplit(")", 1)[1].split()[19]
    return {"pid": pid, "start": start, "exe": os.readlink(proc / "exe")}


def _owner():
    record = _snapshot(OWNER)
    if type(record.get("pid")) is not int or record["pid"] < 2 or record.get("exe") != os.path.realpath(GPSD):
        return None
    try:
        if record == _identity(record["pid"]):
            return record
    except (FileNotFoundError, ProcessLookupError):
        pass
    return None


def _stop():
    owner = _owner()
    if not owner:
        return
    try:
        fd = os.pidfd_open(owner["pid"])
        try:
            if _identity(owner["pid"]) != owner:
                raise ValueError("GPS daemon ownership changed")
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            if not select.select([fd], [], [], 3)[0]:
                raise ValueError("Managed gpsd did not stop")
        finally:
            os.close(fd)
    except (FileNotFoundError, ProcessLookupError):
        pass
    OWNER.unlink(missing_ok=True)


def _usb_parent(node):
    return next((p for p in node.resolve(strict=True).parents
                 if (p / "idVendor").is_file() and (p / "idProduct").is_file()), None)


def _channel_map(port):
    """Enumerate sibling serial functions without opening any serial device."""
    parent = _usb_parent(TTY / port / "device")
    if parent is None:
        raise ValueError("Selected GPS port is not a USB serial interface")
    channels = []
    for node in TTY.iterdir():
        if not SERIAL.fullmatch(node.name):
            continue
        try:
            function = (node / "device").resolve(strict=True)
            if parent not in function.parents:
                continue
            interface = next((p for p in (function, *function.parents)
                              if p.parent == parent and (p / "bInterfaceNumber").is_file()), None)
            if not interface:
                continue
            index = int((interface / "bInterfaceNumber").read_text().strip(), 16)
            subport = local._text(function / "port_number")
            channels.append((index, int(subport) if subport.isdecimal() else 0, node.name))
        except OSError:
            continue
    if (not channels or len(channels) > 32 or len({x[:2] for x in channels}) != len(channels)
            or port not in {item[2] for item in channels}):
        raise ValueError("GPS serial channel mapping is unavailable or ambiguous")
    return [name for _, _, name in sorted(channels)]


def _selected_port(receiver):
    if "channel" not in receiver:
        return receiver["port"]
    channels = _channel_map(receiver["port"])
    if receiver["channel"] >= len(channels):
        raise ValueError("The configured GPS channel does not exist on this receiver")
    selected = channels[receiver["channel"]]
    if receiver.get("channel-port", selected) != selected:
        raise ValueError("The USB channel mapping changed. Review the receiver and select a channel again")
    return selected


def _start(receiver):
    device = Path("/dev") / _selected_port(receiver)
    if local._processes("gpsd"):
        raise ValueError("An existing gpsd is already active")
    if (not device.exists() or not stat.S_ISCHR(device.lstat().st_mode)
            or not (Path("/sys/class/tty") / device.name / "device").exists()):
        raise ValueError("USB serial receiver is unavailable")
    expected = (Path("/sys/class/tty") / device.name / "dev").read_text().strip()
    actual = device.stat().st_rdev
    if expected != f"{os.major(actual)}:{os.minor(actual)}":
        raise ValueError("Receiver device does not match its kernel port")
    for proc in Path("/proc").glob("[0-9]*"):
        for fd in (proc / "fd").glob("*"):
            try:
                used = os.readlink(fd)
            except OSError:
                continue
            if used == str(device):
                raise ValueError("USB serial port already in use")
    # No -G or control socket. -b forbids receiver writes. -N keeps the
    # daemon in the foreground so the managed PID belongs to this launch.
    proc = subprocess.Popen([GPSD, "-N", "-n", "-b", "-S", "2947", str(device)],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            close_fds=True, start_new_session=True, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    try:
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and proc.poll() is None:
            handles = local._processes("gpsd").get("gpsd", set())
            if str(device) in handles and ("127.0.0.1", 2947) in local._listeners(handles):
                if device.name != _selected_port(receiver) or device.stat().st_rdev != actual:
                    raise ValueError("GPS port changed during receiver activation")
                atomic(OWNER, json.dumps(_identity(proc.pid)))
                return
            time.sleep(0.1)
        raise ValueError("Local read-only gpsd could not open the selected receiver")
    except Exception:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        raise


def _coordinate(value, axis, fmt):
    if not math.isfinite(value) or abs(value) > (90 if axis == "lat" else 180):
        raise ValueError("invalid coordinate")
    if fmt == "dd":
        return f"{value:.7f}"
    hemisphere = ("NS" if axis == "lat" else "EW")[value < 0]
    scale = 6000000 if fmt in ("dm", "ddmm") else 3600000
    degrees, remainder = divmod(round(abs(value) * scale), scale)
    if fmt == "ddmm":
        width = 2 if axis == "lat" else 3
        return f"{degrees:0{width}d}{remainder / 100000:08.5f}{hemisphere}"
    if fmt == "dm":
        return f"{degrees}°{remainder / 100000:08.5f}'{hemisphere}"
    minutes, millis = divmod(remainder, 60000)
    return f"{degrees}°{minutes:02d}'{millis / 1000:06.3f}\"{hemisphere}"


def _gps(row):
    processes = local._processes("gpsd")
    handles = processes.get("gpsd", set())
    managed = bool(_owner())
    row.update(running=managed, status="stopped" if row["enabled"] else "disabled")
    if row["port"]:
        try:
            ports = _channel_map(row["port"])
            row["channel-ports"] = ",".join(f"{i}={name}" for i, name in enumerate(ports))
        except (OSError, ValueError, RuntimeError):
            if "channel" in row:
                row["status"] = "channel unavailable"
                return row
        try:
            row["effective-port"] = _selected_port(row)
        except (OSError, ValueError, RuntimeError):
            row["status"] = "channel unavailable"
            return row
    if processes and not managed:
        row["status"] = "external gpsd"
    if not managed or not row["enabled"]:
        return row
    device = "/dev/" + row["effective-port"]
    if device not in handles:
        row["status"] = "receiver unavailable"
        return row
    try:
        with local._loopback(handles, 2947) as sock, sock.makefile("rb") as stream:
            sock.sendall(b"?POLL;\n")
            for _ in range(4):
                report = json.loads(stream.readline(65536))
                if report.get("class") != "POLL":
                    continue
                fixes = [r for r in report.get("tpv", []) if r.get("device") == device]
                sky = [r for r in report.get("sky", []) if r.get("device") == device]
                satellites = [s for entry in sky for s in entry.get("satellites", [])]
                fix = max(fixes, key=lambda r: int(r.get("mode", 0)), default={})
                mode = number(fix.get("mode", 0), 0, 3)
                row.update(mode=mode, satellites=len(satellites))
                row["satellites-used"] = sum(bool(s.get("used")) for s in satellites)
                row["status"] = "fix" if mode >= 2 else "no fix"
                if type(fix.get("ant")) is int and 0 <= fix["ant"] <= 3:
                    row["antenna-status"] = fix["ant"]
                for field in ("hdop", "vdop", "pdop"):
                    value = sky[-1].get(field) if sky else None
                    if type(value) in (int, float) and 0 <= value < 1e6:
                        row[field] = round(value, 3)
                if mode >= 2 and row["show-coordinates"]:
                    for key, field in (("lat", "latitude"), ("lon", "longitude")):
                        row[field] = _coordinate(float(fix[key]), key, row["coordinate-format"])
                    for key, field in (("altMSL", "altitude"), ("speed", "speed"), ("track", "course"),
                                       ("eph", "horizontal-error"), ("epv", "vertical-error")):
                        if key in fix and math.isfinite(float(fix[key])):
                            row[field] = round(float(fix[key]), 3)
                    if re.fullmatch(r"[0-9T:.Z+-]{10,40}", str(fix.get("time", ""))):
                        row["date-and-time"] = fix["time"]
                return row
    except (OSError, ValueError, TypeError, AttributeError, KeyError, OverflowError):
        pass
    if managed:
        row["status"] = "waiting for data"
    return row


NUT_FIELDS = {
    "ups.status": "status", "device.model": "model", "ups.model": "model",
    "ups.firmware": "version", "device.serial": "serial-number", "ups.serial": "serial-number",
    "ups.mfr.date": "manufacture-date", "battery.voltage.nominal": "nominal-battery-voltage",
    "input.transfer.reason": "transfer-cause", "battery.runtime": "battery-runtime",
    "battery.charge": "battery-charge", "battery.voltage": "battery-voltage", "input.voltage": "line-voltage",
    "output.voltage": "output-voltage", "ups.load": "load", "ups.temperature": "temperature",
    "input.frequency": "frequency", "ups.beeper.status": "device-beeper", "ups.alarm": "device-alarm",
    "device.vendorid": "vendor-id", "device.productid": "product-id",
}
FLAGS = {"OL": "on-line", "OB": "on-battery", "RB": "replace-battery", "BOOST": "smart-boost",
         "TRIM": "smart-trim", "OVER": "overload", "LB": "low-battery"}


def _nut():
    result = {}
    if not packages.enabled("ups"):
        return result
    handles = local._processes("upsd").get("upsd", set())
    deadline = time.monotonic() + 1.5
    try:
        with local._loopback(handles, 3493) as sock, sock.makefile("rb") as stream:
            def listing(command, limit):
                sock.sendall(("LIST " + command + "\n").encode("ascii"))
                for _ in range(limit):
                    if time.monotonic() >= deadline:
                        raise TimeoutError
                    line = stream.readline(2048)
                    if not line.endswith(b"\n"):
                        raise ValueError("Invalid NUT reply")
                    parts = shlex.split(line.decode("utf-8", "replace"))
                    if parts[:2] == ["END", "LIST"] or parts[:1] == ["ERR"]:
                        return
                    yield parts
                raise ValueError("NUT reply exceeds limits")

            names = [p[1] for p in listing("UPS", 66) if len(p) >= 2 and p[0] == "UPS"
                     and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", p[1])]
            for name in names[:32]:
                row = {}
                for p in listing("VAR " + name, 256):
                    if len(p) == 4 and p[:2] == ["VAR", name] and p[2] in NUT_FIELDS:
                        row[NUT_FIELDS[p[2]]] = local._clean(p[3])[:128]
                if "status" in row:
                    flags = set(row["status"].split())
                    row.update({key: token in flags for token, key in FLAGS.items()})
                else:
                    row["status"] = "unavailable"
                result["nut:" + name] = row
    except (OSError, ValueError):
        pass
    return result


def _sources():
    result = _nut()
    for item in Path("/sys/class/power_supply").glob("*"):
        if local._text(item / "type").upper() != "UPS" or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", item.name):
            continue
        status = local._clean(local._text(item / "status"))
        row = {"status": status or "unavailable", "model": local._clean(local._text(item / "model_name")),
               "serial-number": local._clean(local._text(item / "serial_number"))}
        if status in ("Charging", "Full", "Discharging"):
            row.update({"on-battery": status == "Discharging", "on-line": status != "Discharging"})
        level = local._text(item / "capacity_level")
        if level in ("Critical", "Low", "Normal", "High", "Full"):
            row["low-battery"] = level in ("Critical", "Low")
        for key, field in (("capacity", "battery-charge"), ("time_to_empty_now", "battery-runtime"),
                           ("voltage_now", "battery-voltage"), ("temp", "temperature")):
            value = local._text(item / key)
            if re.fullmatch(r"-?\d{1,12}", value):
                divisor = {"voltage_now": 1000000, "temp": 10}.get(key, 1)
                row[field] = int(value) / divisor if divisor > 1 else int(value)
        result["kernel:" + item.name] = row
    for row in result.values():
        if "output-voltage" in row:
            # Keep the RouterOS misspelled column name available as an alias.
            row["ouput-voltage"] = row["output-voltage"]
        if re.fullmatch(r"\d{1,9}", str(row.get("battery-runtime", ""))):
            row["battery-runtime"] = int(row["battery-runtime"])
            row["run-time-left"] = elapsed(row["battery-runtime"])
    return result


def _usb():
    devices = {}
    for hid in Path("/sys/bus/hid/devices").glob("0003:*"):
        try:
            with (hid / "report_descriptor").open("rb") as source:
                descriptor = source.read(4096)
            # Power Device usage page (0x84), UPS Application usage (0x04).
            if not re.search(rb"(?:\x05\x84|\x06\x84\x00)\x09\x04\xa1\x01", descriptor):
                continue
            usb = next((p for p in hid.resolve().parents if (p / "idVendor").is_file()), None)
            if usb is None:
                continue
            devices[usb.name] = {".id": _id(usb.name), "name": usb.name,
                                 **{field: local._clean(local._text(usb / key))[:128] for key, field in (
                                     ("idVendor", "vendor-id"), ("idProduct", "product-id"),
                                     ("manufacturer", "manufacturer"), ("product", "model"), ("serial", "serial-number"))}}
        except OSError:
            continue
    if devices:
        monitors = {r["port"]: r for r in DB.read(UPS)}
        sources = _sources()
        for item in devices.values():
            serial = item["serial-number"]
            ports = []
            for port, source in sources.items():
                if port.startswith("kernel:"):
                    try:
                        parent = _usb_parent(Path("/sys/class/power_supply") / port.partition(":")[2])
                    except (OSError, RuntimeError):
                        continue
                    if parent and parent.name == item["name"]:
                        ports.append(port)
                elif (serial and serial == source.get("serial-number")
                      and all(source.get(k, "").lower() == item[k].lower() for k in ("vendor-id", "product-id"))
                      and sum(i["serial-number"] == serial for i in devices.values()) == 1):
                    ports.append(port)
            active = [monitors[p]["name"] for p in ports if p in monitors and not monitors[p]["disabled"]]
            item.update({"monitor-ports": ",".join(sorted(ports)), "monitors": ",".join(sorted(active)),
                         "status": "monitored" if active else "available" if ports else "no matching source"})
    return list(devices.values())


def _id(key):
    return "*" + hashlib.sha256(key.encode()).hexdigest()[:8].upper()


def _tone():
    """Caller holds peripherals. One fixed local console request per five seconds."""
    marker = RUN / "last-tone.json"
    now = time.monotonic()
    if now - _snapshot(marker).get("time", -10) < 5:
        raise ValueError("Wait five seconds between speaker requests")
    if not Path("/sys/bus/platform/devices/pcspkr/driver").exists():
        raise ValueError("The host has no active PC speaker driver")
    fd = os.open("/dev/tty0", os.O_WRONLY | os.O_NOCTTY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISCHR(info.st_mode) or info.st_rdev != os.makedev(4, 0):
            raise ValueError("Local virtual console is unavailable")
        atomic(marker, json.dumps({"time": now}))
        # KDMKTONE includes a kernel timer, so worker termination cannot leave it sounding.
        fcntl.ioctl(fd, 0x4B30, (125 << 16) | (1193180 // 880))
    finally:
        os.close(fd)
    return int(time.time())


def _monitor(row, source, previous, now):
    start = now
    continuous = (previous.get("port") == row["port"] and previous.get("serial") == source.get("serial-number")
                  and 0 <= now - previous.get("time", -60) < 30)
    if continuous and previous.get("on-battery"):
        start = previous["start"]
    offline = _seconds(row["off-line-time"])
    minimum = _seconds(row["min-run-time"])
    runtime = source.get("battery-runtime")
    alerts = []
    if source.get("status", "unavailable") == "unavailable":
        alerts.append("unavailable")
    if source.get("device-alarm"):
        alerts.append("device alarm")
    for flag in ("low-battery", "replace-battery", "overload"):
        if source.get(flag):
            alerts.append(flag)
    if source.get("on-battery"):
        if offline and now - start >= offline:
            alerts.append("on-battery timeout")
        if minimum and type(runtime) is int and runtime <= minimum:
            alerts.append("short runtime")
    setting = row.get("alarm-setting", "none")
    audible = bool(source.get("on-battery") and (
        setting == "immediate" or setting == "delayed" and offline and now - start >= offline
        or setting == "low-battery" and source.get("low-battery")))
    return {"time": now, "start": start, "port": row["port"], "on-battery": bool(source.get("on-battery")),
            "serial": source.get("serial-number"), "alarm-setting": setting, "alarm-active": audible,
            "on-battery-for": elapsed(int(now-start)) if source.get("on-battery") else "",
            "last-beep": previous.get("last-beep", "") if continuous else "",
            "speaker-status": previous.get("speaker-status", "") if continuous and audible else "",
            "ring": audible and not (continuous and previous.get("alarm-active")
                                     and setting == previous.get("alarm-setting")),
            "offline-after": elapsed(max(0, int(offline - (now - start)))) if offline and source.get("on-battery") else "",
            "alarm": ", ".join(alerts)}


def _worker():
    while True:
        with provider.locked("peripherals"):
            active = [r for r in DB.load()[UPS] if not r["disabled"]]
            if not active or not packages.enabled("ups"):
                SAMPLE.unlink(missing_ok=True)
                return
        sources, samples = _sources(), {}
        with provider.locked("peripherals"):
            if not packages.enabled("ups") or active != [r for r in DB.load()[UPS] if not r["disabled"]]:
                continue
            previous = _snapshot(SAMPLE)
            tone = None
            for row in active:
                rid = row[".id"]
                old = previous.get(rid, {})
                current = _monitor(row, sources.get(row["port"], {}), old, time.monotonic())
                if current["alarm"] != old.get("alarm", ""):
                    syslog.syslog(syslog.LOG_WARNING if current["alarm"] else syslog.LOG_INFO,
                                  "OpenROS UPS " + row["name"] + " " + (current["alarm"] or "alarm cleared"))
                if current.pop("ring"):
                    if tone is None:
                        try:
                            tone = _tone()
                        except (ValueError, OSError):
                            tone = False
                    if tone:
                        current["last-beep"] = tone
                    current["speaker-status"] = "tone requested" if tone else "speaker unavailable or busy"
                    syslog.syslog(syslog.LOG_WARNING, "OpenROS UPS " + row["name"] + " " + current["speaker-status"])
                samples[rid] = current
            atomic(SAMPLE, json.dumps(samples))
        time.sleep(5)


def read(path):
    if path == GPS:
        with provider.locked(DB.name):
            return [_gps(DB.load()[GPS][0])]
    if path == USB:
        return _usb()
    if path == PLUGGED:
        return DB.read(path)
    if path == watchdog.WATCHDOG:
        return [watchdog.shown(row) for row in DB.read(path)]
    if path != UPS:
        raise ValueError("Unknown peripheral menu")
    sources, previous = _sources(), _snapshot(SAMPLE)
    rows = DB.read(UPS)
    for row in rows:
        source = sources.pop(row["port"], {"status": "unavailable"})
        row["dynamic"] = False
        row.setdefault("alarm-setting", "none")
        if row["disabled"]:
            row["status"] = "disabled"
            continue
        row.update(source)
        info = _monitor(row, source, previous.get(row[".id"], {}), time.monotonic())
        row.update({k: info[k] for k in ("offline-after", "alarm", "alarm-active", "on-battery-for",
                                         "last-beep", "speaker-status")})
    for port, source in sources.items():
        rows.append({".id": _id(port), "name": port.split(":", 1)[1], "port": port, "dynamic": True, **source})
    return rows


def _authorize(wanted):
    """Whether the hubs keep a new device out until somebody lets it in."""
    for hub in HUBS.glob("usb*/authorized_default"):
        hub.write_text("0" if wanted else "1")


def _apply(tables, previous):
    RUN.mkdir(mode=0o700, exist_ok=True)
    if tables[PLUGGED] != previous[PLUGGED]:
        _authorize(tables[PLUGGED][0]["authorization"])
    watchdog.prepare(tables[watchdog.WATCHDOG][0], previous[watchdog.WATCHDOG][0])
    if any(not r["disabled"] for r in tables[UPS]):
        provider.worker(__file__, "peripherals")
    before, after = previous[GPS][0], tables[GPS][0]
    if not any(before.get(k) != after.get(k) for k in ("enabled", "port", "channel", "channel-port")):
        return
    restore = bool(_owner())
    _stop()
    if after["enabled"]:
        try:
            packages.require("gps")
            _start(after)
        except Exception:
            if restore and before["enabled"]:
                _start(before)
            raise


def change(path, verb, attrs):
    if path not in DEFAULTS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported peripheral action")
    attrs = attrs.copy()
    if path == GPS and isinstance(attrs.get("port"), str):
        attrs["port"] = attrs["port"].removeprefix("/dev/")
    if path == UPS and verb == "beep":
        packages.require("ups")
        with provider.locked(DB.name):
            row = next((r for r in DB.load()[UPS] if r[".id"] == attrs.get(".id") and not r["disabled"]), None)
            if row is None or attrs.keys() != {".id"}:
                raise ValueError("Select one enabled UPS monitor")
            RUN.mkdir(mode=0o700, exist_ok=True)
            try:
                stamp = _tone()
            except OSError:
                raise ValueError("Local console speaker unavailable") from None
            samples = _snapshot(SAMPLE)
            sample = samples.get(row[".id"])
            if sample and sample.get("port") == row["port"]:
                sample["last-beep"] = stamp
                atomic(SAMPLE, json.dumps(samples))
            return {".id": row[".id"], "last-beep": stamp, "speaker-status": "tone requested"}
    if path == UPS and "port" in attrs and str(attrs["port"]).startswith("nut:"):
        packages.require("ups")
    def select_channel(tables, previous, row):
        if path != GPS:
            return
        if "port" in attrs and "channel" not in attrs:
            row.pop("channel", None)
            row.pop("channel-port", None)
        if "channel" in attrs and "channel-port" not in attrs:
            row.pop("channel-port", None)
        if "channel" in row and not row.get("channel-port") and row["enabled"]:
            if not SERIAL.fullmatch(row["port"]) or type(row["channel"]) is not int or not 0 <= row["channel"] <= 31:
                raise ValueError("Select a local USB serial function")
            try:
                row["channel-port"] = _selected_port(row)
            except (OSError, RuntimeError):
                raise ValueError("Selected USB GPS receiver is unavailable") from None
    result = DB.change(path, verb, attrs, apply=_apply, linked=select_channel)
    if path == watchdog.WATCHDOG and watchdog.active(result):
        provider.worker(watchdog.__file__, "watchdog")
    return result


def boot():
    with provider.locked("peripherals"):
        tables = DB.load()
        if watchdog.active(tables[watchdog.WATCHDOG][0]):
            provider.worker(watchdog.__file__, "watchdog")
        if not DB.path.is_file():
            return
        RUN.mkdir(mode=0o700, exist_ok=True)
        if tables[PLUGGED][0]["authorization"]:
            _authorize(True)
        if any(not r["disabled"] for r in tables[UPS]):
            provider.worker(__file__, "peripherals")
        if tables[GPS][0]["enabled"] and packages.enabled("gps") and not _owner():
            _start(tables[GPS][0])


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    _worker()
