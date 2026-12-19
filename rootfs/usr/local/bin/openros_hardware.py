# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Live, identity-bound x86 device settings. Restore data never supplies a device path."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import termios

import openros_files as files
import openros_network as net
import openros_provider as provider
import openros_storage as storage

IRQ, RPS = "system/resource/irq", "system/resource/irq/rps"
CPU, USB = "system/routerboard/cpu-frequency", "system/routerboard/usb"
LEDS, LED_SET, PORT, HEALTH = "system/leds", "system/leds/settings", "port", "system/health"
ETH = "interface/ethernet"
STATE = Path("/etc/openros/hardware.json")
SYSNET = Path("/sys/class/net")
LED_DIR = Path("/sys/class/leds")
SINGLE = {LED_SET}
SCHEMAS = {
    IRQ: ("set reset", "!irq !name !users !count cpu !active-cpu !configured"),
    RPS: ("set enable disable reset", "!interface !queue cpu ?disabled !configured"),
    CPU: ("set reset", "!name !driver !cpus !frequency !hardware-min !hardware-max governor #min-frequency #max-frequency !available-governors !configured"),
    LEDS: ("set reset", "!leds type #brightness !max-brightness !triggers !configured"),
    LED_SET: ("set reset", "?all-leds-off !configured"),
    USB: ("set reset", "!name !vendor !product !driver power-control #autosuspend-delay-ms !state !configured"),
    PORT: ("set reset", "!name !used-by !channels #baud-rate #data-bits parity #stop-bits flow-control !configured"),
    HEALTH: ("", "!name !value !type !source"),
    ETH: ("set enable disable blink reset-counters reset-mac-address reset",
          "!name !mac-address !permanent-mac-address !state #mtu ?disabled !carrier !driver "
          "?auto-negotiation #speed duplex rx-flow-control tx-flow-control wake-on-lan "
          "fec-mode !fec !rate !?full-duplex !supported !advertising !link-partner-advertising !status "
          "!?module-present !connector-type !encoding !vendor-name !vendor-part-number !vendor-revision "
          "!vendor-serial !manufacturing-date !wavelength !temperature !supply-voltage !tx-bias-current "
          "!tx-power !rx-power !rx-packets !tx-packets !rx-bytes !tx-bytes !rx-errors !tx-errors "
          "!rx-fcs-error !rx-align-error !rx-overflow !rx-length-error !rx-multicast !rx-drop !tx-drop "
          "!tx-underrun !tx-carrier-error !tx-collision !configured"),
}
HINTS = {
    IRQ: "Write a CPU list such as 0,2-3. Hardware-managed interrupts may reject changes.",
    RPS: "Receive Packet Steering per Linux receive queue. Set a CPU list to enable, or disable to clear the mask.",
    CPU: "Set advertised scaling governors and limits in MHz. Only limits within the hardware range are accepted.",
    USB: "Power management for non-hub USB devices. Use auto or on. No port power cycling or USB disconnection.",
    LEDS: "Use on, off, timer, heartbeat or a trigger offered by this LED. Reset restores its initial trigger.",
    LED_SET: "Temporarily override LED profiles with all LEDs off. Clearing the option restores their saved triggers.",
    PORT: "Settings for idle USB serial ports. An active console, GPS receiver or other in-use port cannot be reconfigured.",
    ETH: "Link changes can interrupt access. Use speed in Mb/s and duplex full or half with auto-negotiation off. "
         "Flow control accepts on or off. FEC modes and optical readings depend on the driver. "
         "Reset Counters subtracts a baseline for this view only.",
    HEALTH: "Temperature, fan speed, voltage, power and current readings reported by the host.",
}
SAVED = set(SCHEMAS) - {HEALTH}
BAUD = {n:getattr(termios, "B"+str(n)) for n in (1200,2400,4800,9600,19200,38400,57600,115200,230400,460800,921600)
        if hasattr(termios, "B"+str(n))}
RANGE = {"brightness": (0, 65535), "autosuspend-delay-ms": (0, 3600000),
         "min-frequency": (1, 20000), "max-frequency": (1, 20000), "speed": (1, 1600000)}
ENUM = {"power-control": ("auto", "on"), "baud-rate": tuple(BAUD), "data-bits": (5, 6, 7, 8),
        "parity": ("none", "odd", "even"), "stop-bits": (1,2), "flow-control": ("none","hardware","software"),
        "rx-flow-control": ("on","off"), "tx-flow-control": ("on","off"),
        "wake-on-lan": ("disabled","magic"), "duplex": ("half","full"),
        "fec-mode": ("auto","off","rs","baser","llrs")}


def _text(p):
    try:
        return p.read_text(errors="replace").strip()
    except OSError:
        return ""


def _int(p):
    raw = _text(p)
    return int(raw) if raw.isdecimal() else 0


def _cpus(s):
    if not isinstance(s, str) or not s or len(s) > 1024:
        raise ValueError("Expected a CPU list")
    result = set()
    for part in s.split(","):
        m = re.fullmatch(r"([0-9]{1,4})(?:-([0-9]{1,4}))?", part)
        if not m or not int(m[1]) <= int(m[2] or m[1]) <= 8191:
            raise ValueError("Invalid CPU range")
        result.update(range(int(m[1]), int(m[2] or m[1])+1))
    return result


def _mask(cpus):
    digits = f"{sum(1 << n for n in cpus):x}"
    return ",".join(reversed([digits[max(i-8,0):i] for i in range(len(digits),0,-8)]))


def _validate(path, attrs):
    from openros_sections import fields, _validate as typed
    norm = typed({"fields":fields(SCHEMAS[path][1])}, attrs)
    if not attrs or any(type(norm[k]) != type(v) for k,v in attrs.items()):
        raise ValueError("Invalid hardware parameters")
    if path == ETH and attrs.keys() & {"mtu", "disabled"}:
        raise ValueError("Use a separate network settings change")
    for k, value in attrs.items():
        if k == "cpu":
            _cpus(value)
        if k in ("type","governor") and not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,80}", value):
            raise ValueError("Invalid hardware option")
        if k in RANGE:
            net.number(value, *RANGE[k])
        if k in ENUM and value not in ENUM[k]:
            raise ValueError("Unsupported "+k)
    if path == ETH and attrs.get("auto-negotiation") and ("speed" in attrs or "duplex" in attrs):
        raise ValueError("Select forced speed and duplex or automatic negotiation")


def validate_settings(data):
    if (not isinstance(data, dict) or set(data) != {"schema","tables"} or data["schema"] != 1
            or not isinstance(data["tables"], dict) or data["tables"].keys() - SAVED
            or len(json.dumps(data)) > 1 << 20):
        raise ValueError("Invalid hardware configuration")
    for path, rows in data["tables"].items():
        if not isinstance(rows, dict) or len(rows) > 4096:
            raise ValueError("Invalid device settings")
        for key, attrs in rows.items():
            if not re.fullmatch("[0-9a-f]{64}", key) or not isinstance(attrs, dict):
                raise ValueError("Invalid hardware identifier")
            _validate(path, attrs)


def _load():
    data = json.loads(storage._read(STATE)) if STATE.exists() else {"schema":1,"tables":{}}
    validate_settings(data)
    return data


def _sensor_rows():
    measures = {"temp": ("C",1000), "fan": ("rpm",1), "in": ("V",1000),
                "power": ("W",1000000), "curr": ("A",1000)}
    for device in sorted(Path("/sys/class/hwmon").glob("hwmon*")):
        for sensor in sorted(device.glob("*_input")):
            match = re.fullmatch(r"(temp|fan|in|power|curr)[0-9]+", sensor.stem.split("_")[0])
            value = _text(sensor)
            if not match or not re.fullmatch(r"-?[0-9]+", value):
                continue
            unit, factor = measures[match[1]]
            label = _text(device/(match[0]+"_label")) or match[0]
            item = {".id": files._id("health", str(sensor)), "name": label, "value": int(value)/factor,
                    "type": unit, "source": _text(device/"name")}
            if unit=="rpm":
                maximum = _text(device/(match[0]+"_max"))
                if maximum.isdecimal() and 0<int(maximum)<=200000:
                    item["max-rpm"] = int(maximum)
            yield item
    for zone in sorted(Path("/sys/class/thermal").glob("thermal_zone*")):
        raw = _text(zone/"temp")
        if re.fullmatch(r"-?[0-9]+", raw):
            yield {".id": files._id("zone", zone.name), "name": _text(zone/"type") or zone.name,
                   "value": int(raw)/1000, "type":"C", "source":zone.name}


def _busy():
    occupied = {line.split()[0] for line in _text(Path("/proc/consoles")).splitlines() if line.split()}
    for p in Path("/proc").glob("[0-9]*/fd/*"):
        try:
            target = os.readlink(p)
        except OSError:
            continue
        if target.startswith(("/dev/ttyUSB","/dev/ttyACM")):
            occupied.add(Path(target).name)
    return occupied


def _serial(p, changes=None):
    fd = os.open(p, os.O_NOFOLLOW | os.O_NOCTTY | os.O_NONBLOCK | os.O_RDWR)
    try:
        if not stat.S_ISCHR(os.fstat(fd).st_mode):
            raise ValueError("Expected a serial device")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        mode = termios.tcgetattr(fd)
        sizes = {5:termios.CS5,6:termios.CS6,7:termios.CS7,8:termios.CS8}
        if changes is None:
            flags = mode[2]
            return {"baud-rate":next((k for k,v in BAUD.items() if v == mode[5]),0),
                    "data-bits": next(k for k,v in sizes.items() if flags & termios.CSIZE == v),
                    "stop-bits": 2 if flags & termios.CSTOPB else 1,
                    "parity":"none" if not flags & termios.PARENB else "odd" if flags & termios.PARODD else "even",
                    "flow-control":"hardware" if flags & termios.CRTSCTS else "software" if mode[0] & termios.IXON else "none"}
        if "baud-rate" in changes:
            mode[4] = mode[5] = BAUD[changes["baud-rate"]]
        if "data-bits" in changes:
            mode[2] = mode[2] & ~termios.CSIZE | sizes[changes["data-bits"]]
        if "stop-bits" in changes:
            mode[2] &= ~termios.CSTOPB
            if changes["stop-bits"] == 2:
                mode[2] |= termios.CSTOPB
        if "parity" in changes:
            mode[2] &= ~(termios.PARENB | termios.PARODD)
            if changes["parity"] != "none":
                mode[2] |= termios.PARENB | (termios.PARODD if changes["parity"] == "odd" else 0)
        if "flow-control" in changes:
            mode[0] &= ~(termios.IXON | termios.IXOFF)
            mode[2] &= ~termios.CRTSCTS
            if changes["flow-control"] == "hardware":
                mode[2] |= termios.CRTSCTS
            if changes["flow-control"] == "software":
                mode[0] |= termios.IXON | termios.IXOFF
        termios.tcsetattr(fd, termios.TCSANOW, mode)
    finally:
        os.close(fd)


def _tool(*args):
    proc = subprocess.run(["ethtool", *map(str,args)], capture_output=True, text=True, errors="replace", timeout=6,
                          env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
    if proc.returncode:
        raise ValueError("Driver does not support this Ethernet operation")
    return proc.stdout


def _ethtool(name, *args):
    try:
        out = _tool(*args, name)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return {}
    values, key = {}, None
    for line in out.splitlines():
        title, colon, value = line.partition(":")
        if colon:
            key = title.strip()
            values[key] = value.strip()
        elif key and key.endswith("link modes") and line[:1].isspace():
            values[key] += " " + line.strip()
    return values


def _media(row, details):
    for label, field in (("Supported link modes","supported"), ("Advertised link modes","advertising"),
                         ("Link partner advertised link modes","link-partner-advertising"), ("Speed","rate")):
        value = details.get(label, "")
        if value and value not in ("Not reported", "Unknown!"):
            row[field] = " ".join(value.split())[:1024]
    if row["duplex"]:
        row["full-duplex"] = row["duplex"] == "full"
    row["status"] = "link-ok" if row["carrier"] else "no-link" if not row["disabled"] else "disabled"
    if details.get("Supported FEC modes","Not reported") != "Not reported" or row["speed"] and row["speed"] >= 10000:
        fec = _ethtool(row["name"], "--show-fec")
        mode = fec.get("Configured FEC encodings","").lower()
        if mode in ENUM["fec-mode"]:
            row["fec-mode"] = mode
        if fec.get("Active FEC encoding"):
            row["fec"] = fec["Active FEC encoding"].lower()
    if details.get("Port","").lower() not in ("fibre","direct attach copper","other"):
        return
    # Some NICs can read EEPROM while link is down. No response is unknown,
    # because unsupported reads and empty slots can have the same errno.
    optics = _ethtool(row["name"], "-m")
    if not optics.get("Identifier"):
        return
    row["module-present"] = True
    for label, field in (("Connector","connector-type"), ("Encoding","encoding"), ("Vendor name","vendor-name"),
                         ("Vendor PN","vendor-part-number"), ("Vendor rev","vendor-revision"),
                         ("Vendor SN","vendor-serial"), ("Date code","manufacturing-date"),
                         ("Laser wavelength","wavelength"), ("Module temperature","temperature"),
                         ("Module voltage","supply-voltage"), ("Laser bias current","tx-bias-current"),
                         ("Laser output power","tx-power"), ("Receiver signal average optical power","rx-power")):
        value = optics.get(label, "")
        if value and value.isprintable():
            row[field] = value[:128]


def _stats(p):
    names = {"rx_crc_errors":"rx-fcs-error","rx_frame_errors":"rx-align-error","rx_over_errors":"rx-overflow",
             "rx_length_errors":"rx-length-error","multicast":"rx-multicast","rx_dropped":"rx-drop",
             "tx_dropped":"tx-drop","tx_fifo_errors":"tx-underrun","tx_carrier_errors":"tx-carrier-error",
             "collisions":"tx-collision"}
    return {names.get(key, key.replace("_","-")):_int(p/"statistics"/key)
            for key in ("rx_packets","tx_packets","rx_bytes","tx_bytes","rx_errors","tx_errors",*names)}


def _devices(path):
    if path == LED_SET:
        yield {".id":"*1","all-leds-off":False}, LED_DIR, "global"
    elif path == LEDS:
        for p in sorted(LED_DIR.glob("*")):
            triggers = _text(p/"trigger").split()
            trigger = next((x[1:-1] for x in triggers if x.startswith("[")), "none")
            light = _int(p/"brightness")
            yield {"leds":p.name, "type":trigger if trigger != "none" else "on" if light else "off",
                   "brightness":light, "max-brightness":_int(p/"max_brightness"),
                   "triggers":",".join(s.strip("[]") for s in triggers)}, p, str(p.resolve())
    elif path == CPU:
        for p in sorted(Path("/sys/devices/system/cpu/cpufreq").glob("policy[0-9]*")):
            row = {"name":p.name,"driver":_text(p/"scaling_driver"),"cpus":_text(p/"related_cpus"),
                   "governor":_text(p/"scaling_governor"),"available-governors":_text(p/"scaling_available_governors")}
            for k,v in (("min-frequency","scaling_min_freq"),("max-frequency","scaling_max_freq"),
                        ("frequency","scaling_cur_freq"),("hardware-min","cpuinfo_min_freq"),("hardware-max","cpuinfo_max_freq")):
                row[k] = _int(p/v)//1000
            yield row, p, (row["driver"],row["cpus"],p.name,row["hardware-max"])
    elif path == IRQ:
        for row in files._interrupts():
            p = Path("/proc/irq",str(row["irq"]))
            yield row, p, (row["irq"],row["name"],row["users"])
    elif path == RPS:
        for p in sorted(SYSNET.glob("*/queues/rx-*/rps_cpus")):
            dev = p.parents[2]
            if dev.name == "lo":
                continue
            mask = int(_text(p).replace(",","") or "0",16)
            row = {"interface":dev.name,"queue":p.parent.name,"disabled":not mask,
                   "cpu":",".join(str(i) for i in range(mask.bit_length()) if mask & 1<<i)}
            yield row, p, (str(p.resolve()),_text(dev/"address"))
    elif path == USB:
        for p in sorted(Path("/sys/bus/usb/devices").glob("*")):
            if not (p/"idVendor").is_file() or _text(p/"bDeviceClass") == "09":
                continue
            row = {"name":p.name,"vendor":_text(p/"idVendor"),"product":_text(p/"idProduct"),
                   "driver":(p/"driver").resolve().name,"power-control":_text(p/"power/control"),
                   "autosuspend-delay-ms":int(_text(p/"power/autosuspend_delay_ms") or -1),
                   "state":_text(p/"power/runtime_status")}
            yield row,p,(p.name,row["vendor"],row["product"],_text(p/"serial"))
    elif path == PORT:
        busy = _busy()
        for dev in sorted(Path("/sys/class/tty").glob("tty*")):
            if re.fullmatch(r"tty(?:USB|ACM)[0-9]+", dev.name):
                p = Path("/dev")/dev.name
                # Listing a serial port must never open it or toggle DTR.
                yield {"name":dev.name, "used-by":"in use" if dev.name in busy else "", "channels":1},p,str(dev.resolve())
    elif path == ETH:
        from openros_runtime import _ifaces
        for row in _ifaces():
            name = row["name"]
            p = SYSNET/name
            if row["type"] != "ether" or not (p/"device").exists() or (p/"phy80211").exists():
                continue
            details = _ethtool(name)
            pause = _ethtool(name, "-a")
            permanent = _ethtool(name,"-P").get("Permanent address","")
            if details.get("Auto-negotiation") in ("on","off"):
                row["auto-negotiation"] = details["Auto-negotiation"] == "on"
            if details.get("Wake-on") in ("g","d"):
                row["wake-on-lan"] = "magic" if details["Wake-on"] == "g" else "disabled"
            for key in ("RX","TX"):
                if pause.get(key) in ("on","off"):
                    row[key.lower()+"-flow-control"] = pause[key]
            row["speed"] = int(row["speed"]) if str(row["speed"]).isdecimal() else ""
            if row["duplex"] not in ("half", "full"):
                row["duplex"] = ""
            row.update({"driver":(p/"device/driver").resolve().name,"permanent-mac-address":permanent})
            _media(row, details)
            row.update(_stats(p))
            yield row,p,(str((p/"device").resolve()),permanent or row["mac-address"])


def _inventory(path):
    for row, p, identity in _devices(path):
        key = hashlib.sha256(json.dumps([path,identity]).encode()).hexdigest()
        row.setdefault(".id", "*"+key[:8].upper())
        if path == ETH:
            baseline = Path("/run/openros-ethernet-"+key)
            if baseline.exists():
                old = json.loads(baseline.read_text())
                for name, value in old.items():
                    if row[name] >= value:
                        row[name] -= value
        yield row, p, key


def read(path):
    if path == HEALTH:
        return list(_sensor_rows())
    with provider.locked("hardware"):
        saved = _load()["tables"].get(path,{})
        rows = []
        for row, p, key in _inventory(path):
            if path in (PORT, LED_SET):
                row.update(saved.get(key,{}))
            row["configured"] = key in saved
            rows.append(row)
        return rows


def _write(p,value):
    with p.open("w") as handle:
        handle.write(str(value)+"\n")


def _ethernet(name, attrs):
    link = []
    if "auto-negotiation" in attrs:
        link += ["autoneg","on" if attrs["auto-negotiation"] else "off"]
    if attrs.keys() & {"speed","duplex"}:
        if not {"speed","duplex"} <= attrs.keys() or attrs.get("auto-negotiation", True):
            raise ValueError("Specify speed, duplex and auto-negotiation=no together")
        link += ["speed",attrs["speed"],"duplex",attrs["duplex"]]
    if "wake-on-lan" in attrs:
        link += ["wol","g" if attrs["wake-on-lan"] == "magic" else "d"]
    if link:
        _tool("-s",name,*link)
    pause = []
    for k in ("rx","tx"):
        if k+"-flow-control" in attrs:
            pause += [k,attrs[k+"-flow-control"]]
    if pause:
        _tool("-A",name,*pause)
    if "fec-mode" in attrs:
        _tool("--set-fec",name,"encoding",attrs["fec-mode"])


def _apply(path, row, p, attrs):
    if path in (IRQ,RPS):
        online = _cpus(_text(Path("/sys/devices/system/cpu/online")))
        target = _cpus(attrs["cpu"]) if attrs.get("cpu") else online
        if not target <= online:
            raise ValueError("Choose online CPU numbers")
        if path == IRQ:
            _write(p/"smp_affinity_list", attrs["cpu"])
        else:
            _write(p,"0" if attrs.get("disabled") else _mask(target))
    elif path == CPU:
        low = attrs.get("min-frequency",row["min-frequency"])
        high = attrs.get("max-frequency",row["max-frequency"])
        if not 0 < row["hardware-min"] <= low <= high <= row["hardware-max"]:
            raise ValueError("Frequency range exceeds this CPU policy's limits")
        if "governor" in attrs and attrs["governor"] not in row["available-governors"].split():
            raise ValueError("Choose one of the available CPU governors")
        order = ("max","min") if low > _int(p/"scaling_max_freq")//1000 else ("min","max")
        for side in order:
            if side+"-frequency" in attrs:
                _write(p/("scaling_"+side+"_freq"), attrs[side+"-frequency"]*1000)
        if "governor" in attrs:
            _write(p/"scaling_governor", attrs["governor"])
    elif path == USB:
        if "autosuspend-delay-ms" in attrs:
            _write(p/"power/autosuspend_delay_ms", attrs["autosuspend-delay-ms"])
        if "power-control" in attrs:
            _write(p/"power/control",attrs["power-control"])
    elif path == PORT:
        if p.name in _busy():
            raise ValueError("Serial port in use")
        _serial(p, attrs)
    elif path == ETH:
        _ethernet(row["name"],attrs)
    elif path == LEDS:
        trigger = attrs.get("type", "on")
        if trigger in ("on","off"):
            brightness = attrs.get("brightness",row["max-brightness"]) if trigger == "on" else 0
            if not 0 <= brightness <= row["max-brightness"]:
                raise ValueError("LED brightness out of range")
            if (p/"trigger").exists():
                _write(p/"trigger","none")
            _write(p/"brightness",brightness)
        elif trigger in row["triggers"].split(",") and "brightness" not in attrs:
            _write(p/"trigger",trigger)
        else:
            raise ValueError("Unsupported LED trigger or brightness")


def _before(path, row, p, keys):
    if path == LEDS:
        return {"type":row["type"], **({"brightness":row["brightness"]} if row["type"]=="on" else {})}
    if path == PORT:
        old = _serial(p)
        if not old["baud-rate"]:
            raise ValueError("Unsupported existing serial baud rate")
        return old
    if path == RPS:
        return {"disabled": row["disabled"], **({"cpu": row["cpu"]} if row["cpu"] else {})}
    if path == ETH and keys & {"auto-negotiation","speed","duplex"}:
        keys = keys | {"auto-negotiation","speed","duplex"}
        if row.get("auto-negotiation"):
            keys -= {"speed","duplex"}
    if any(k not in row or row[k] == "" for k in keys):
        raise ValueError("Driver does not report the previous setting")
    return {k:row[k] for k in keys}


def _remember(key, old):
    path = Path("/run/openros-hw-default-"+key)
    initial = json.loads(path.read_text()) if path.is_file() else {}
    for k,v in old.items():
        initial.setdefault(k,v)
    if initial.get("auto-negotiation"):
        initial.pop("speed",None)
        initial.pop("duplex",None)
    net.atomic(path,json.dumps(initial))
    return initial


def _led_override(off, saved, undo):
    for row,p,key in _inventory(LEDS):
        old = _before(LEDS,row,p,set())
        initial = _remember(key, old)
        undo.append((LEDS,row,p,old))
        _apply(LEDS,row,p,{"type":"off"} if off else saved.get(key,initial))


def change(path, verb, attrs):
    if path not in SAVED or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported device action")
    attrs = dict(attrs)
    ref = attrs.pop(".id","*1" if path in SINGLE else None)
    with provider.locked("hardware"):
        data = _load()
        table = data["tables"].setdefault(path,{})
        match = [r for r in _inventory(path) if r[0][".id"] == ref]
        if len(match) != 1:
            raise ValueError("Select one attached device")
        row,p,key = match[0]
        if path == ETH:
            return _ether_action(row,p,key,verb,attrs) if verb in ("blink","reset-counters","reset-mac-address","enable","disable") or attrs.keys() & {"mtu","disabled"} else _edit(data,path,verb,attrs,row,p,key)
        if path == RPS and verb in ("enable","disable") and not attrs:
            attrs = {"disabled":verb=="disable"}
            verb = "set"
        if path == LEDS and any(r["all-leds-off"] for r in data["tables"].get(LED_SET,{}).values()):
            raise ValueError("Clear all-leds-off before changing an individual LED")
        return _edit(data,path,verb,attrs,row,p,key)


def _ether_action(row,p,key,verb,attrs):
    from openros_management import change as native, cli
    if verb != "set" and attrs:
        raise ValueError("Select one Ethernet device without additional settings")
    name = row["name"]
    if verb == "blink":
        _tool("--identify",name,"3")
    elif verb == "reset-counters":
        net.atomic(Path("/run/openros-ethernet-"+key),json.dumps(_stats(p)))
    elif verb == "reset-mac-address":
        permanent = row["permanent-mac-address"]
        if (not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", permanent)
                or permanent == "00:00:00:00:00:00" or int(permanent[:2],16) & 1):
            raise ValueError("Permanent MAC address unavailable")
        cli("interface","set",name,"mac-address="+permanent)
    elif verb in ("set","enable","disable") and not attrs.keys() - {"mtu","disabled"}:
        native("interface",verb,{"name":name, **{k:str(v).lower() for k,v in attrs.items()}})
    else:
        raise ValueError("Apply MTU and interface state separately from driver settings")
    return {".id":row[".id"]}


def _edit(data,path,verb,attrs,row,p,key):
    table = data["tables"][path]
    if verb == "set":
        _validate(path,attrs)
        new = {**table.get(key,{}),**attrs}
        if path == ETH and attrs.get("auto-negotiation"):
            new.pop("speed",None)
            new.pop("duplex",None)
        if path == RPS and "cpu" in attrs:
            new.setdefault("disabled",False)
            if "disabled" not in attrs:
                new["disabled"] = False
        if path == LEDS and "type" in attrs and "brightness" not in attrs:
            new.pop("brightness",None)
        table[key] = new
    elif verb == "reset" and not attrs and key in table:
        table.pop(key)
        new = None
    else:
        raise ValueError("Select an existing configured item")
    validate_settings(data)
    undo = []
    try:
        if path == LED_SET:
            _led_override(bool(new and new["all-leds-off"]),data["tables"].get(LEDS,{}),undo)
        else:
            initial = Path("/run/openros-hw-default-"+key)
            if new is None:
                if not initial.exists():
                    raise ValueError("No startup snapshot for this device")
                new = json.loads(initial.read_text())
            old = _before(path,row,p,set(new))
            _remember(key,old)
            undo.append((path,row,p,old))
            _apply(path,row,p,new)
        storage._write(STATE,json.dumps(data,sort_keys=True).encode())
    except Exception:
        for previous in reversed(undo):
            try:
                _apply(*previous)
            except (OSError, ValueError, termios.error, subprocess.SubprocessError):
                pass
        raise
    return {".id":row[".id"],"configured":key in table}


def boot():
    with provider.locked("hardware"):
        tables = _load()["tables"]
        failed = []
        for path in sorted(tables, key=lambda x: x == LED_SET):
            if not tables[path]:
                continue
            for row,p,key in _inventory(path):
                attrs = tables[path].get(key)
                if not attrs:
                    continue
                try:
                    if path == LED_SET:
                        if attrs["all-leds-off"]:
                            _led_override(True,tables.get(LEDS,{}),[])
                    else:
                        _remember(key,_before(path,row,p,set(attrs)))
                        _apply(path,row,p,attrs)
                except (OSError,ValueError,termios.error,subprocess.SubprocessError):
                    failed.append(path)
        if failed:
            raise ValueError("Some hardware settings were rejected")
