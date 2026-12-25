# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What the router is and how busy it is, read from the kernel. The console asks often, so little is imported here."""
import os
from pathlib import Path
import socket
import threading
import time

LOCK = threading.Lock()
SAMPLE, PERCENT = None, 0


def cpu_percent():
    """Report recent non-idle ticks over an interval, not system load average."""
    global SAMPLE, PERCENT

    def sample():
        counters = [int(n) for n in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
        return time.monotonic(), sum(counters), counters[3] + counters[4]

    with LOCK:
        if SAMPLE is None:
            SAMPLE = sample()
            time.sleep(.08)
        now, total, idle = sample()
        stamp, previous, past_idle = SAMPLE
        if now - stamp >= .075 and total > previous:
            PERCENT = max(0, min(100, round(100 * (1 - (idle - past_idle) / (total - previous)))))
            SAMPLE = now, total, idle
        return PERCENT


# RouterOS names all PC processors after the first one.
PROCESSORS = {"x86_64": "i386", "i686": "i386"}


def board():
    """"x86" on a PC, as the conditions in the windows expect, or the model of another board."""
    if os.uname().machine in PROCESSORS:
        return "x86"
    try:
        return Path("/proc/device-tree/model").read_text().strip("\0\n ") or os.uname().machine
    except OSError:
        return os.uname().machine


def board_name():
    """The board as RouterOS names it: the kind of board, then the maker and the model of a PC."""
    names = []
    for part in ("sys_vendor", "product_name"):
        try:
            names.append(Path("/sys/class/dmi/id", part).read_text().strip())
        except OSError:
            pass
    return " ".join([board(), *dict.fromkeys(filter(None, names))])


def build_time():
    from openros_packages import rows
    return next((row["build-time"] for row in rows() if row["name"] == "openros"), "")


def written():
    """Sectors written to the data disk since the start, or to all disks when there is none."""
    disks = {}
    for line in Path("/proc/diskstats").read_text().splitlines():
        words = line.split()
        if len(words) > 9 and not words[2].startswith(("loop", "ram", "zram", "sr", "fd")):
            disks[words[2]] = int(words[9])
    source = next((line.split()[0] for line in Path("/proc/mounts").read_text().splitlines()
                   if line.split()[1:2] == ["/rw"]), "").removeprefix("/dev/")
    if source in disks:
        return disks[source]
    return sum(count for name, count in disks.items() if Path("/sys/block", name).exists())


def resource():
    """Memory in KiB, the disk in bytes, the time since the start in seconds."""
    memory = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        label, _, value = line.partition(":")
        memory[label] = int(value.split()[0])
    cpu = {}
    for line in Path("/proc/cpuinfo").read_text().split("\n\n", 1)[0].splitlines():
        key, _, value = line.partition(":")
        cpu[key.strip()] = value.strip()
    disk = os.statvfs("/rw" if os.path.ismount("/rw") else "/")
    return {
        "uptime": time.clock_gettime(time.CLOCK_BOOTTIME), "cpus": os.cpu_count() or 1, "memory": memory["MemTotal"],
        "free-memory": memory.get("MemAvailable", memory["MemFree"]), "cpu": cpu.get("model name", os.uname().machine),
        "load": cpu_percent(), "frequency": int(float(cpu["cpu MHz"])) if "cpu MHz" in cpu else None,
        "disk": disk.f_blocks * disk.f_frsize, "free-disk": disk.f_bavail * disk.f_frsize,
        "used-disk": (disk.f_blocks - disk.f_bfree) * disk.f_frsize, "version": Path("/etc/openros/version").read_text().strip(),
        "machine": os.uname().machine, "name": socket.gethostname(), "board": board_name(), "build-time": build_time(),
        # Linux keeps no count over reboots.
        "sectors": written(),
    }
