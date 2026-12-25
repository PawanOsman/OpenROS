# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Hardware inventory and interrupt placement as the Resources window shows them."""
from functools import lru_cache
import os
from pathlib import Path
import re

import openros_hardware as hardware
from openros_files import _number, _text

PCI_IDS = Path("/usr/share/misc/pci.ids")
IRQ, RPS = hardware.IRQ, hardware.RPS


@lru_cache(maxsize=1)
def _catalogue():
    """The installed PCI ID list by line. It is read once, on the first look at the hardware."""
    try:
        return PCI_IDS.read_text(errors="replace").splitlines()
    except OSError:
        return []


@lru_cache(maxsize=256)
def _pci_names(vendor, device):
    maker, known = "", False
    for line in _catalogue():
        if line.startswith("C "):
            break
        if line[:1] not in ("", "#", "\t"):
            if known:
                break
            known = line[:4] == vendor
            maker = line[4:].strip() if known else maker
        elif known and line.startswith("\t" + device + " "):
            return maker, line[5:].strip()
    return maker, ""


@lru_cache(maxsize=64)
def _pci_class(code):
    """Name of a class such as 0200, or of its base class."""
    name, inside = "", False
    for line in _catalogue():
        if line.startswith("C "):
            inside = line[2:4] == code[:2]
            name = line[4:].strip() if inside else name
        elif inside and line.startswith("\t" + code[2:4] + " "):
            return line[3:].strip()
    return name


def _ranges(path):
    """Memory and I/O address ranges of a PCI device."""
    memory, ports = [], []
    for line in _text(path / "resource").splitlines()[:6]:
        first, last, flags = (int(part, 16) for part in line.split())
        # The lowest ports are those that every PC has at the same place.
        if last >= 0x400 and flags & 0x300:
            (memory if flags & 0x200 else ports).append(f"0x{first:X}-0x{last:X}")
    return ",".join(memory), ",".join(ports)


def _driver(path):
    try:
        return (path / "driver").readlink().name
    except OSError:
        return ""


def _padded(path):
    """A SCSI device fills its names up with spaces."""
    try:
        return path.read_text(errors="replace").rstrip("\n")
    except OSError:
        return ""


def inventory():
    """PCI, USB and SCSI devices, each with the item it hangs on."""
    rows, places = [], {}

    def add(path, **values):
        parent = path.resolve().parent
        while parent != Path("/sys/devices") and parent.parent != parent and str(parent) not in places:
            parent = parent.parent
        number = len(rows) + 1
        places[str(path.resolve())] = number
        rows.append({".id": f"*{number:X}", "parent": places.get(str(parent), 0xFFFFFFFF), "owner": _driver(path),
                     "serial-number": "", **{k: v for k, v in values.items() if v not in (None, "")}})
        rows[-1]["description"] = f"{path.name} ({rows[-1].get('name') or 'unknown device'})"

    for path in sorted(Path("/sys/bus/pci/devices").glob("*")):
        vendor, device = (_text(path / name).removeprefix("0x") for name in ("vendor", "device"))
        maker, model = _pci_names(vendor, device)
        memory, ports = _ranges(path)
        speed = _text(path / "current_link_speed")
        add(path, location=path.name, type="pci", vendor=maker or "0x" + vendor,
            name=f"{model or 'devid:0x' + device} (rev: {int(_text(path / 'revision', '0') or '0', 16)})",
            category=_pci_class(_text(path / "class").removeprefix("0x")[:4]), irq=_number(path / "irq"),
            memory=memory, io=ports, speed="" if speed.startswith("Unknown") else speed,
            **{"vendor-id": "0x" + vendor, "device-id": "0x" + device})
    # A hub comes before what is plugged into it.
    for path in sorted(Path("/sys/bus/usb/devices").glob("*"), key=lambda path: (not path.name.startswith("usb"), path.name)):
        if not (path / "idVendor").is_file():
            continue
        vendor, device = _text(path / "idVendor"), _text(path / "idProduct")
        add(path, location=path.name, type="usb", vendor=_text(path / "manufacturer") or "0x" + vendor,
            name=_text(path / "product") or "devid:0x" + device, speed=_text(path / "speed") + " Mbps",
            ports=_number(path / "maxchild") or None,
            **{"vendor-id": "0x" + vendor, "device-id": "0x" + device, "serial-number": _text(path / "serial"),
               "usb-version": _text(path / "version"), "manufacturer-reported-max-power": _text(path / "bMaxPower")})
    for path in sorted(Path("/sys/bus/scsi/devices").glob("[0-9]*:*:*:*")):
        disks = sorted(p.name for p in (path / "block").glob("*"))
        devices = [name for disk in disks for name in (disk, *sorted(
            p.name for p in (path / "block" / disk).glob(disk + "*")))]
        add(path, location=path.name, type="scsi", vendor=_padded(path / "vendor"),
            name=f"{_padded(path / 'model')} (rev: {_padded(path / 'rev')})", devices=",".join(reversed(devices)))
    # Every device follows the one it hangs on.
    below = {}
    for row in rows:
        below.setdefault(row["parent"], []).append(row)

    def tree(number):
        for row in below.get(number, ()):
            yield row
            yield from tree(int(row[".id"][1:], 16))
    return list(tree(0xFFFFFFFF))


def _links():
    """The interface behind each interrupt of a network card."""
    found = {}
    for link in Path("/sys/class/net").glob("*/device"):
        card = link.resolve()
        for place in (card, card.parent):
            numbers = [p.name for p in (place / "msi_irqs").glob("*")] or [_text(place / "irq")]
            for number in numbers:
                if number.isdecimal() and int(number):
                    found.setdefault(int(number), link.parent.name)
            if any(n.isdecimal() and int(n) for n in numbers):
                break
    return found


def interrupts():
    links, rows = _links(), []
    online = hardware._cpus(_text("/sys/devices/system/cpu/online") or "0")
    for row in hardware.read(IRQ):
        users = [links.get(row["irq"], "")] if row["irq"] in links else str(row["users"]).split(",")
        chosen, active = (hardware._cpus(value) if value else set() for value in (row["cpu"], row["active-cpu"]))
        spot = Path("/proc/irq", str(row["irq"]), "smp_affinity_list")
        rows.append({**row, "users": ",".join(u.strip() for u in users if u.strip()),
                     "cpu": "auto" if chosen >= online else str(min(chosen)) if len(chosen) == 1 else "",
                     "active-cpu": str(min(active)) if active else "", "key": row[".id"], ".id": f"*{row['irq']:X}",
                     # An interrupt that the hardware places has no write permission.
                     "read-only": not spot.exists() or not spot.stat().st_mode & 0o200})
    return rows


def place(verb, attrs, row):
    """Move an interrupt to one processor, or give it back to all of them."""
    if verb != "set" or attrs.keys() != {"cpu"}:
        raise ValueError("Only the processor of an interrupt can be changed")
    if row["read-only"]:
        raise ValueError("The hardware places this interrupt")
    online = _text("/sys/devices/system/cpu/online")
    return hardware.change(IRQ, "set", {".id": row["key"], "cpu": online if attrs["cpu"] == "auto" else attrs["cpu"]})


def steering():
    """Receive packet steering, one row for each network card over all of its queues."""
    rows = {}
    for row in hardware.read(RPS):
        if not Path("/sys/class/net", row["interface"], "device").exists():
            continue
        item = rows.setdefault(row["interface"], {"name": row["interface"], "interface": row["interface"],
                                                  "disabled": True, "keys": []})
        item["disabled"] = item["disabled"] and row["disabled"]
        item["keys"].append(row[".id"])
    return [{".id": f"*{number:X}", **rows[name]} for number, name in sorted(
        (int(_text(Path("/sys/class/net", name, "ifindex"), "0")), name) for name in rows)]


def steer(verb, attrs, row):
    if verb == "set" and attrs.keys() == {"disabled"}:
        verb = "disable" if attrs["disabled"] == "true" else "enable"
    if verb not in ("enable", "disable"):
        raise ValueError("Packet steering can be enabled or disabled")
    for key in row["keys"]:
        if verb == "enable":
            hardware.change(RPS, "set", {".id": key, "disabled": False, "cpu": _text("/sys/devices/system/cpu/online")})
        else:
            hardware.change(RPS, "disable", {".id": key})


def processors():
    from openros_files import read
    return [{**row, ".id": f"*{number:X}"} for number, row in enumerate(read("system/resource/cpu"))]


def serial_name(name):
    """serial0 for ttyS0, as the ports are listed."""
    match = re.fullmatch(r"ttyS([0-9]+)", name)
    return "serial" + match[1] if match else name.removeprefix("tty").lower()


# The same for the fields of a window: what the settings hold, and what the list of ports calls it.
SERIAL_NAMES = {node: serial_name(node) for kind in ("ttyS", "ttyUSB", "ttyACM") for node in (f"{kind}{n}" for n in range(64))}


def device(name):
    """The device node of a listed port."""
    match = re.fullmatch(r"serial([0-9]+)", name)
    node = "ttyS" + match[1] if match else "tty" + name.replace("usb", "USB").replace("acm", "ACM")
    if not re.fullmatch(r"tty(?:S|USB|ACM)[0-9]+", node) or not os.path.exists("/dev/" + node):
        raise ValueError("No such serial port")
    return node
