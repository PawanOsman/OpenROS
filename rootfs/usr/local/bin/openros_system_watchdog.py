# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Watchdog: restart the router when it hangs or when an address stops answering.

A hang is only noticed by a watchdog device of the kernel, which this module feeds. The other test sends echo
requests. Before such a restart a support report can be kept, and sent by mail once the router runs again.
"""
import fcntl
import ipaddress
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import syslog
import time

from openros_dhcp import elapsed, interval

WATCHDOG = "system/watchdog"
SCHEMA = ("set", "?watchdog-timer watch-address ping-start-after-boot #ping-timeout ?automatic-supout ?auto-send-supout "
          "send-email-to send-email-from send-smtp-server !status")
HINT = ("Watchdog Timer needs a watchdog device in the kernel. Watch Address restarts the router when the address gave no answer "
        "for the time in Ping Timeout. Ping Start After Boot leaves time to correct a wrong address. The report is sent by the "
        "account set in E-mail.")
DEFAULTS = {"watchdog-timer": True, "watch-address": "", "ping-start-after-boot": "5m", "ping-timeout": 60, "automatic-supout": True,
            "auto-send-supout": False, "send-email-to": "", "send-email-from": "", "send-smtp-server": ""}
DEVICES, CLASS = Path("/dev"), Path("/sys/class/watchdog")
SOFTWARE = "Software Watchdog"
STATUS = Path("/run/openros-watchdog.status")
REPORT = "autosupout.rif"
SENT = b"user.openros.sent"
MAILBOX = re.compile(r"[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,190}")
WDIOC_SETTIMEOUT = 0xC0045706
LIMIT = 60


def _delay(value):
    return 0 if value in ("0", "0s", "00:00:00") else interval(value)


def check(row):
    if row["watch-address"]:
        address = ipaddress.ip_address(row["watch-address"])
        if address.is_unspecified or address.is_multicast or address.is_loopback:
            raise ValueError("Watch the address of another device")
    if _delay(row["ping-start-after-boot"]) > 86400:
        raise ValueError("Start the test within a day after the boot")
    if not 10 <= row["ping-timeout"] <= 600:
        raise ValueError("The ping timeout is 10 to 600 seconds")
    for key in ("send-email-to", "send-email-from"):
        if row[key] and not MAILBOX.fullmatch(row[key]):
            raise ValueError("Give one mail address")
    if row["send-smtp-server"] and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}", row["send-smtp-server"]):
        raise ValueError("Give the name or the address of the mail server")
    if row["auto-send-supout"] and not row["send-email-to"]:
        raise ValueError("Give the address that receives the report")


def device():
    """The watchdog to feed. The one in the kernel cannot see that the kernel itself hangs, so it is the last choice."""
    found = []
    for entry in sorted(CLASS.glob("watchdog*")):
        try:
            name = (entry / "identity").read_text().strip()
        except OSError:
            name = ""
        if (DEVICES / entry.name).exists():
            found.append((name == SOFTWARE, entry.name))
    return DEVICES / min(found)[1] if found else None


def prepare(row, previous):
    if row["watchdog-timer"] and not (previous or {}).get("watchdog-timer") and device() is None:
        raise ValueError("This kernel has no watchdog device")


def active(row):
    return bool(row["watchdog-timer"] or row["watch-address"] or row["auto-send-supout"])


def shown(row):
    text = STATUS.read_text() if STATUS.exists() and active(row) else ""
    return {**row, "ping-start-after-boot": elapsed(_delay(row["ping-start-after-boot"])), "status": text or "stopped"}


def _uptime():
    return float(Path("/proc/uptime").read_text().split()[0])


def _answers(address):
    result = subprocess.run(["ping", "-n", "-q", "-c", "1", "-W", "2", address], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=10)
    return result.returncode == 0


def _report():
    import openros_files as files
    files.change("system/sup-output", "add", {"name": REPORT})


def _send(row):
    """Mail the report of the last restart once."""
    import openros_files as files
    import openros_mail as mail
    path = files.DIRECTORY / REPORT
    if not path.is_file() or path.is_symlink():
        return
    try:
        os.getxattr(path, SENT)
        return
    except OSError:
        pass
    server = {"server": row["send-smtp-server"]} if row["send-smtp-server"] else {}
    sender = {"from": row["send-email-from"]} if row["send-email-from"] else {}
    mail.change(mail.MAIL, "send-email", {"to": row["send-email-to"], "subject": "Router restarted by the watchdog",
                                          "body": path.read_text()[:16000], **server, **sender})
    os.setxattr(path, SENT, b"1")


def _restart(row):
    syslog.syslog(syslog.LOG_CRIT, f"watchdog: {row['watch-address']} gave no answer for {row['ping-timeout']} s, restarting")
    if row["automatic-supout"]:
        try:
            _report()
        except (OSError, ValueError):
            syslog.syslog(syslog.LOG_WARNING, "watchdog: no support report was made")
    subprocess.run(["/usr/local/bin/openros", "system", "reboot"], stdin=subprocess.DEVNULL, timeout=60)


def feed(timer, row):
    """Open, feed or close the watchdog. Returns what stands for it from now on."""
    if row["watchdog-timer"] and timer is None and (path := device()):
        timer = os.open(path, os.O_WRONLY | os.O_CLOEXEC)
        fcntl.ioctl(timer, WDIOC_SETTIMEOUT, struct.pack("i", LIMIT))
    elif not row["watchdog-timer"] and timer is not None:
        # The device needs this letter before it is closed. It fires otherwise.
        os.write(timer, b"V")
        os.close(timer)
        return None
    if timer is not None:
        os.write(timer, b"\0")
    return timer


def run(load, restart=_restart):
    """The worker. load() gives the settings. It ends when they need no worker any more."""
    syslog.openlog("openros-watchdog")
    timer, answered, sent, target, row = None, None, 0, None, None
    while True:
        try:
            row = load()
        except (OSError, ValueError):
            # The router works on with what it has. Settings that cannot be read are no reason to restart it.
            row = row or {**DEFAULTS, "watch-address": ""}
        if not active(row):
            break
        try:
            timer = feed(timer, row)
        except OSError:
            syslog.syslog(syslog.LOG_ERR, "watchdog: the device does not answer")
        now, state = time.monotonic(), "running" if timer is not None else "waiting"
        if row["watch-address"] != target:
            target, answered = row["watch-address"], None
        if target and _uptime() >= _delay(row["ping-start-after-boot"]):
            if answered is None or _answers(target):
                answered = time.monotonic()
            state = f"{target} answered {int(time.monotonic() - answered)} s ago"
            if time.monotonic() - answered >= row["ping-timeout"]:
                restart(row)
                answered = None
        if row["auto-send-supout"] and now - sent > 300:
            sent = now
            try:
                _send(row)
            except (OSError, ValueError) as exc:
                syslog.syslog(syslog.LOG_WARNING, "watchdog: the report was not sent: " + str(exc)[:120])
        try:
            STATUS.write_text(state)
        except OSError:
            pass
        time.sleep(5)
    if timer is not None:
        os.write(timer, b"V")
        os.close(timer)
    STATUS.unlink(missing_ok=True)


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    import openros_peripherals
    run(lambda: openros_peripherals.DB.load()[WATCHDOG][0])
