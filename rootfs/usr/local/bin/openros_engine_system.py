# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Live stores of the command engine for the system, port, special-login and disk menus.

A Menu is a Section that also has other words for some values than its backend: read() turns a row of the
backend into the words of the reference, and write() turns those into what the backend takes.
"""
import re

from openros_engine import EngineError, Incomplete, Rendered, WRITE_LOCK, compact, menus, seen
from openros_engine_menus import management
from openros_engine_sections import FOREIGN, Section, plain
from openros_script import nanoseconds

# A reference to an item that is not there.
NOWHERE = "*FFFFFFFF"


def seconds(value):
    return nanoseconds(value) // 10 ** 9


def span(count):
    return compact(int(count) * 10 ** 9)


def yes(value):
    return value in (True, "true", "yes")


def page(base, *keep, add="", without=()):
    """The page of a backend menu with the named fields, or all but some. add holds more of them in the registry's notation."""
    found = management().sections.registry().get(base, {"path": base, "fields": [], "actions": []})
    more = management().sections.fields(add) if add else []
    fields = [field for field in found["fields"] if (field["key"] in keep if keep else field["key"] not in without)
              and field["key"] not in {extra["key"] for extra in more}]
    return {**found, "path": base, "fields": fields + more}


class Menu(Section):
    """name: the menu. at: the page of its backend. read(row): console values that replace the ones joined by name,
    None for one that is not listed. write(attrs, verb): the values for the backend, by the backend's names.
    source(): the rows, when no management menu has them. change(verb, attrs): the same for changes."""

    def __init__(self, name, at=None, read=None, write=None, source=None, change=None, names=None, commands=None, derive=None):
        spec = menus()[name]
        if names:
            spec.setdefault("backend", {})["names"] = {**spec.get("backend", {}).get("names", {}), **names}
        super().__init__(name, spec, at or page(name))
        self.reading, self.writing, self.source, self.changing, self.deriving = read, write, source, change, derive
        self.commands = {command: work if isinstance(work, tuple) else (work, ("numbers",))
                         for command, work in (commands or {}).items() if command in spec["verbs"]}

    def raw(self):
        return self.source() if self.source else management().rows_for(self.base)

    def rows(self):
        props, single, result = self.spec["props"], self.spec["single"], []
        for at, row in enumerate(self.raw()[:1] if single else self.raw()):
            values = {}
            for name, key in self.names.items():
                if name in props and key not in self.secret and key.lstrip("!") in row:
                    values[name] = not yes(row[key[1:]]) if key.startswith("!") else row[key]
            values.update(self.reading(row) if self.reading else {})
            item = {"_key": "" if single else str(row.get(".id", at))}
            for name, value in values.items():
                if name == "_usual":
                    item[name] = {key: plain(props[key], usual) or "" for key, usual in value.items()}
                elif name.startswith("_") or name == ".about" and value:
                    item[name] = value
                elif value is not None and name in props:
                    text = plain(props[name], value) or ""
                    if not props[name].get("own") or value not in ("", False, 0, "0", "no", "false") and text != props[name]["usual"]:
                        item[name] = text
            if "dynamic" in row and "dynamic" in props:
                item.setdefault("dynamic", "true" if yes(row["dynamic"]) else "false")
            number = re.fullmatch(r"\*([0-9A-Fa-f]{1,16})", item["_key"])
            if not single and number and "_id" not in item and (yes(row.get("dynamic")) or "add" not in self.verbs):
                number = int(number[1], 16)
                item["_id"] = f"*{number & (FOREIGN - 1) | (FOREIGN if 'add' in self.verbs or number >= FOREIGN else 0):X}"
            result.append(item)
        return result or ([{"_key": ""}] if single else [])

    def derive(self, row):
        if self.deriving:
            self.deriving(row)

    def call(self, verb, attrs):
        if verb not in self.verbs:
            raise EngineError(f"{verb} is not available on this menu on OpenROS yet")
        if self.writing and verb in ("add", "set"):
            attrs = self.writing(dict(attrs), verb)
            if verb == "set" and not attrs.keys() - {".id"}:
                return None
        return self.changing(verb, attrs) if self.changing else management().change(self.base, verb, attrs)

    def complete(self, values):
        """A new item gets the usual values of the reference, not those of the backend."""
        props = self.spec["props"]
        return super().complete({**{name: props[name]["d"] for name in self.owned if "d" in props[name]}, **values})

    def set(self, key, values, changed):
        ident = {} if self.spec["single"] else {".id": key}
        off = self.switched(changed)
        names = sorted(set(changed) - ({"disabled"} if off else set()))
        if names:
            self.call("set", {**ident, **self.attributes(values, names)})
        if off:
            self.call("disable" if values.get("disabled") == "true" else "enable", ident)
        return key

    def act(self, work, *arguments):
        """Run a command that changes something, in turn with every other change."""
        from openros_safemode import consistent
        with consistent(), WRITE_LOCK:
            if self.engine and self.engine.permit:
                self.engine.permit()
            return work(*arguments)


def refuse(reason):
    def run(values, rows):
        raise EngineError(reason)
    return run


def chosen(rows):
    if not rows:
        raise EngineError("missing value(s) of argument(s) numbers")
    return rows


ONCE = ("once", "as-value", "without-paging")


def sample(read, show=None):
    """A monitor command, one reading at a time. The API and as-value get the values, a console the listing.
    read(): (name, value) pairs. show: {name: function(value)} -> the text of a listing."""
    def run(values, rows):
        found, listing = dict(read()), "as-value" not in values.values() and values.get("once") != ""
        wanted = [name for name in values.get("proplist", "").split(",") if name]
        found = {name: value for name, value in found.items() if not wanted or name in wanted}
        if not listing:
            if "as-value" in values.values():
                return {name: seen(name, value) for name, value in sorted(found.items())}
            return found
        width, lines = max(map(len, found), default=0) + 2, []
        for name, value in found.items():
            first, *more = (show or {}).get(name, str)(value).split("\n")
            lines += [f"{name.rjust(width)}: {first}".rstrip(), *(" " * (width + 2) + line for line in more)]
        return Rendered("\n".join(lines))
    return run, ONCE


def report(work):
    """A command that takes a while and says what it does. work(values, rows, say) runs outside the lock of the changes:
    a disk that is being erased must not hold up the router."""
    def run(values, rows):
        lines = []
        work(values, rows, lines.append)
        if "as-value" in values.values() or values.get("as-value") == "":
            return {"status": lines[-1] if lines else ""}
        return Rendered("\n".join("  " + line for line in lines))
    return run


def words(key, table):
    """(read, write) for a property whose words differ. table: {word of the reference: value of the backend}."""
    back = {value: word for word, value in table.items()}

    def read(row):
        return {key: back.get(row.get(key), row.get(key))}

    def write(attrs, verb):
        if key in attrs:
            if attrs[key] not in table:
                raise EngineError(f"input does not match any value of {key}")
            attrs[key] = table[attrs[key]]
        return attrs
    return read, write


def views():
    import openros_system_views
    return openros_system_views


# ---- the router ----
def resource():
    from openros_facts import resource
    facts = resource()
    return [{"uptime": span(facts["uptime"]), "version": facts["version"].removesuffix(facts["machine"]).strip(), "build-time": facts["build-time"],
             "free-memory": facts["free-memory"] * 1024, "total-memory": facts["memory"] * 1024, "cpu": facts["cpu"], "cpu-count": facts["cpus"],
             "cpu-frequency": facts["frequency"], "cpu-load": facts["load"], "free-hdd-space": facts["free-disk"],
             "total-hdd-space": facts["disk"], "write-sect-since-reboot": facts["sectors"], "write-sect-total": facts["sectors"],
             "architecture-name": facts["machine"], "board-name": facts["board"], "platform": "OpenROS"}]


def load():
    """What the processors do now, and the memory that is left."""
    cores = [str(row["load"]).rstrip("%") for row in management().rows_for("system/resource/cpu")]
    facts = resource()[0]
    return {"cpu-used": str(facts["cpu-load"]), "cpu-used-per-core": cores, "free-memory": str(int(facts["free-memory"]) // 1024)}


def named(row):
    return row


def interrupts():
    import openros_system_resources as resources
    lines = {}
    for line in open("/proc/interrupts", encoding="utf-8", errors="replace"):
        number, colon, rest = line.partition(":")
        if colon and number.strip().isdecimal():
            counts = []
            for word in rest.split():
                if not word.isdecimal():
                    break
                counts.append(word)
            lines[int(number)] = ",".join(counts)
    return [{**row, "_id": row[".id"], "per-cpu-count": lines.get(row["irq"], ""),
             "_usual": {} if row["configured"] else {"cpu": row["cpu"] or "auto"}} for row in resources.interrupts()]


def place(verb, attrs):
    import openros_system_resources as resources
    row = next((row for row in resources.interrupts() if row[".id"] == attrs.get(".id")), None)
    if row is None:
        raise EngineError("no such item")
    return resources.place(verb, {key: value for key, value in attrs.items() if key != ".id"}, row)


def steering():
    import openros_hardware as hardware
    import openros_system_resources as resources
    configured = {row[".id"] for row in hardware.read(hardware.RPS) if row["configured"]}
    return [{**row, "_usual": {} if configured & set(row["keys"]) else {"disabled": "true" if row["disabled"] else "false"}}
            for row in resources.steering()]


def steer(verb, attrs):
    import openros_system_resources as resources
    row = next((row for row in resources.steering() if row[".id"] == attrs.get(".id")), None)
    if row is None:
        raise EngineError("no such item")
    return resources.steer(verb, {key: value for key, value in attrs.items() if key != ".id"}, row)


def hardware_rows():
    import openros_system_resources as resources
    found = resources.inventory()
    places = {row[".id"]: row["location"] for row in found}
    # The owner is who uses a device, which is something else than its driver.
    return [{**row, "parent": places.get(f"*{row['parent']:X}"), "serial-number": row.get("serial-number") or None, "inactive": False, "owner": "", "irq": row.get("irq", 0),
             "device-path": row.get("devices", ""), "_empty": ("owner", "device-path")} for row in found]


def sensors(name):
    """The sensors of the kernel, each as a line of its own. A PC without one lists only the state."""
    props, order = menus()[name]["props"], menus()[name]["order"]

    def read():
        found = management().rows_for(name)
        values = {"state": "enabled" if found else "disabled", "state-after-reboot": "enabled"}
        for row in found:
            key = re.sub(r"[^a-z0-9]+", "-", str(row["name"]).lower()).strip("-") or "sensor"
            key = next(f"{key}{n or ''}" for n in range(1, len(found) + 2) if f"{key}{n or ''}" not in values) if key in values else key
            values[key] = f"{row['value']:g}{ {'C': 'C', 'rpm': 'RPM'}.get(row['type'], row['type'])}"
            if key not in props:
                props[key] = {"k": "str", "raw": True, "ro": True}
                order.append(key)
        return [{"facts": values}]
    return read


def clouds():
    """The backups that wait on another router."""
    from openros_winbox_shell_files import away
    return away()


def usb_settings(verb="", attrs=None):
    import openros_peripherals as peripherals
    if verb:
        return peripherals.change(peripherals.PLUGGED, verb, {"authorization": yes(attrs["authorization"])})
    return peripherals.read(peripherals.PLUGGED)


def features():
    """Nothing on OpenROS waits for a device mode: a feature is there when its menu has a backend."""
    pages = management().sections.registry()
    menu = {"bandwidth-test": "tool/bandwidth-test", "email": "tool/e-mail", "hotspot": "ip/hotspot",
            "ipsec": "ip/ipsec/policy", "l2tp": "interface/l2tp-client", "pptp": "interface/pptp-client", "proxy": "ip/proxy",
            "romon": "tool/romon", "scheduler": "system/scheduler", "smb": "ip/smb", "sniffer": "tool/sniffer", "socks": "ip/socks",
            "traffic-gen": "tool/traffic-generator", "zerotier": "zerotier", "container": "container"}
    return [{**{name: pages.get(path, {}).get("status") in ("managed", "native", "read-only") for name, path in menu.items()},
             "mode": "advanced", "fetch": True, "flagged": False, "flagging-enabled": False, "attempt-count": 0, "partitions": False,
             "routerboard": False, "install-any-version": True}]


# ---- time ----
def ntp_client(row):
    found = {"status": views().ntp_state(row).replace(" ", "-"), "freq-drift": views().direction(row["freq-drift"], 1) or 0,
             "synced-server": row["synced-server"] or None, "synced-stratum": row["synced-stratum"] or None, "system-offset": None}
    if float(found["freq-drift"]):
        found["freq-drift"] = f"{float(found['freq-drift']):.3f} PPM"
    else:
        found["freq-drift"] = "0"
    if row["synchronized"]:
        found["system-offset"] = f"{float(views().direction(row['system-offset'], 1000) or 0):.3f} ms"
    return found


def key_choice(row):
    return {"auth-key": str(row.get("key-id") or "none")}


def key_number(attrs, verb):
    if attrs.get("key-id") in ("none", ""):
        attrs["key-id"] = "0"
    return attrs


def no_detection(attrs, verb):
    if yes(attrs.pop("time-zone-autodetect", "no")):
        raise EngineError("OpenROS asks no outside service for the time zone: set time-zone-name")
    return attrs


# ---- packages ----
def package(row):
    return {"available": not row["installed"], "scheduled": f"scheduled for {row['scheduled']}" if row["scheduled"] else ""}


def package_action(verb):
    def run(values, rows):
        store = STORES["system/package"]
        for row in chosen(rows):
            store.act(management().change, "system/package", verb, {".id": row["_key"]})
    return run


def apply_changes(values, rows):
    if not any(row["scheduled"] for row in management().rows_for("system/package")):
        raise EngineError("no package changes are scheduled")
    STORES["system/package"].act(management().cli, "system", "reboot")


# ---- terminals ----
def console(row):
    from openros_system_resources import serial_name
    screen = row["type"] == "screen"
    return {"port": None if screen else serial_name(row["port"]), "vcno": row["vcno"] if screen else None, "channel": 0,
            "default": True, "used": None, "wedged": None, "term": row["term"] or ("linux" if screen else "vt102")}


def console_name(row):
    row["_head"] = f"[ find vcno={row['vcno']} ]" if row.get("vcno") else f"[ find port={row.get('port', '')} ]"


BLANK = {"never": 0, "1min": 1, "10min": 10, "60min": 60}


def screen(row):
    return {"line-count": row["line-count"] or views().screen_lines({}) or 25,
            "blank-interval": {value: word for word, value in BLANK.items()}.get(row["blank-interval"], f"{row['blank-interval']}min")}


def screen_words(attrs, verb):
    if "blank-interval" in attrs:
        attrs["blank-interval"] = BLANK.get(attrs["blank-interval"], attrs["blank-interval"].removesuffix("min"))
    return attrs


def port(row):
    from openros_system_resources import serial_name
    used, flow = row["used-by"], row.get("flow-control")
    facts = {key: row[key] for key in ("baud-rate", "data-bits", "parity", "stop-bits", "flow-control") if key in row}
    return {"name": serial_name(row["name"]), "used-by": used + "(#0)" if used == "Serial Console" else used, "device": "",
            "inactive": False, "flow-control": "xon-xoff" if flow == "software" else flow, "line-state": lines(row["name"]) if used else None,
            "_usual": {} if row["configured"] else {**facts, "name": serial_name(row["name"]), **(
                {"flow-control": "xon-xoff"} if flow == "software" else {})}}


def lines(name):
    """The control lines of a port that is in use. Opening an idle one would raise some of them."""
    import fcntl
    import os
    import struct
    import termios
    try:
        handle = os.open("/dev/" + name, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK)
        try:
            state = struct.unpack("i", fcntl.ioctl(handle, termios.TIOCMGET, bytes(4)))[0]
        finally:
            os.close(handle)
    except OSError:
        return None
    return ",".join(word for word, bit in (("dtr", termios.TIOCM_DTR), ("rts", termios.TIOCM_RTS), ("cts", termios.TIOCM_CTS),
                                           ("dcd", termios.TIOCM_CAR), ("dsr", termios.TIOCM_DSR), ("ri", termios.TIOCM_RNG)) if state & bit)


def port_words(attrs, verb):
    if attrs.get("flow-control") == "xon-xoff":
        attrs["flow-control"] = "software"
    if attrs.get("baud-rate") == "auto":
        raise EngineError("baud-rate=auto is not supported by OpenROS yet")
    return attrs


def device_of(attrs):
    from openros_system_resources import device
    if attrs.get("port"):
        try:
            attrs["port"] = device(attrs["port"].removeprefix("/dev/"))
        except ValueError:
            pass
    return attrs


def missing(attrs, *names):
    for name in names:
        if attrs.get(name) in (None, "", "0", NOWHERE):
            raise Incomplete(f"missing value(s) of argument(s) {name}")


def mapped(row):
    from openros_system_resources import serial_name
    return {"port": serial_name(row["port"]), "channel": row.get("channel") or 0}


def remote(row):
    return {**mapped(row), "remote-addresses": row["allowed-addresses"], "active-peer": row.get("remote-address") or None,
            "active-peer-port": row.get("remote-port") or None, "log-file": row.get("log-file") or ""}


def remote_words(attrs, verb):
    """Remote access runs inside a WireGuard tunnel. The interface and the peer follow from the local address."""
    if verb == "add":
        missing(attrs, "port", "ip-port", "local-address")
    allowed = attrs.pop("remote-addresses", "")
    if attrs.get("local-address"):
        attrs = views().wireguard_side(attrs, None)
        if allowed and allowed.split("/")[0] != attrs["allowed-addresses"].split("/")[0]:
            raise EngineError("remote-addresses is the address of the peer of that WireGuard interface")
    elif allowed:
        raise EngineError("give local-address together with remote-addresses")
    return device_of(attrs)


def waiting(row):
    """A mapping that lacks a value does nothing yet, and says which one."""
    row.setdefault("inactive", "true")
    if row["inactive"] == "true" and row.get("disabled") != "true":
        about = "ip-port is not set" if row.get("ip-port", "0") == "0" else "port is not set" if row.get("port") == NOWHERE else None
        if about:
            row[".about"] = about
    row.setdefault("log-file", "")


def nobody(row):
    row.setdefault("user", "")


def login_words(attrs, verb):
    if verb == "add":
        missing(attrs, "port", "user")
    return device_of(attrs)


# ---- LEDs ----
def led(row):
    facts = {"type": row["type"], "interface": row["interface"] or "", "leds": row["leds"]}
    return {**facts, "default": True, "_usual": {} if row["configured"] else facts}


def led_change(verb, attrs):
    row = next(row for row in management().rows_for("system/leds") if row[".id"] == attrs[".id"])
    attrs = views().led({key: value for key, value in attrs.items() if key != ".id"}, row)
    return management().change("system/leds", "set", {".id": row[".id"], **attrs}) if attrs else None


LIGHTS = words("all-leds-off", {"never": False, "immediate": True})


# ---- power, position and restarts ----
def ups(row):
    return {"offline-time": span(seconds(row["off-line-time"])), "min-runtime": span(seconds(row["min-run-time"]))
            if row["min-run-time"] not in ("0s", "never") else "never", "alarm-setting": row["alarm-setting"], "serial": row.get("serial-number"),
            "invalid": row.get("status") == "unavailable"}


def ups_words(attrs, verb):
    if not yes(attrs.pop("check-capabilities", "yes")):
        raise EngineError("check-capabilities=no is not supported by OpenROS yet")
    if verb == "add":
        missing(attrs, "port")
    return attrs


def ups_ready(row):
    if row.get("disabled") == "true":
        row["invalid"] = "false"


def gps(row):
    return {"port": row["port"] or "none", "channel": row.get("channel") or 0}


def gps_words(attrs, verb):
    if "port" in attrs:
        attrs["port"] = "" if attrs["port"] == "none" else attrs["port"]
    if yes(attrs.get("enabled")):
        # The reference shows the position. OpenROS keeps it back until it is asked for.
        attrs.setdefault("show-coordinates", "yes")
    return attrs


def position():
    """The reading of the receiver, by the names of the reference."""
    row = management().rows_for("system/gps")[0]
    facts = {name: row.get(key) for name, key in (("latitude", "latitude"), ("longitude", "longitude"), ("altitude", "altitude"),
                                                  ("speed", "speed"), ("destination-bearing", ""), ("true-bearing", "course"),
                                                  ("magnetic-bearing", ""))}
    valid = (row.get("mode") or 0) >= 2
    return {**({"date-and-time": str(row["date-and-time"])} if row.get("date-and-time") else {}),
            **{name: "none" if value in (None, "") else str(value) for name, value in facts.items()},
            "valid": "true" if valid else "false", "satellites": str(row.get("satellites") or 0),
            **({"horizontal-dilution": str(row["hdop"])} if row.get("hdop") else {})}


def watchdog(row):
    return {"ping-timeout": span(row["ping-timeout"]), "watch-address": row["watch-address"] or "none",
            **{key: row[key] or None for key in ("send-email-from", "send-email-to", "send-smtp-server")}}


def watchdog_words(attrs, verb):
    if "ping-timeout" in attrs:
        attrs["ping-timeout"] = str(seconds(attrs["ping-timeout"]))
    if attrs.get("watch-address") == "none":
        attrs["watch-address"] = ""
    return attrs


# ---- key managers ----
def manager(row):
    return {"qkd-address": views().manager_address(row), "port": None, "qkd-certificate": row.get("certificate") or "*0",
            "_empty": ("qkd-address", "qkd-kme-id", "qkd-peer-sae-id"), "qkd-kme-id": row.get("kme-id", ""),
            "qkd-peer-sae-id": row.get("peer-sae-id", "")}


class Managers(Menu):
    """The entry of a new router counts as one that was given its values, so an export writes them."""

    def rows(self):
        found = super().rows()
        self.first = next((row["name"] for row in found if row["_key"] == "*1"), None)
        return found

    def derive(self, row):
        if row.get("name") == self.first:
            row["_explicit"] = sorted({*self.spec["explicit"], *row.get("_explicit", ())})


def manager_change(verb, attrs):
    row = next((row for row in management().rows_for("system/keymat-provider") if row[".id"] == attrs.get(".id")), None)
    if attrs.get("address"):
        views().manager_place(attrs["address"], attrs)
    if attrs.get("certificate") in ("*0", "none"):
        attrs["certificate"] = ""
    if verb in ("add", "set") and attrs.get("certificate") and not (row or {}).get("ca-certificate"):
        from openros_keymat import issuer
        attrs["ca-certificate"] = issuer(attrs["certificate"])
    return management().change("system/keymat-provider", verb, attrs)


# ---- disks ----
TYPES = {"vfat": "fat32", "iso9660": "iso", "nfs4": "nfs", "": "-"}
# What only one type of volume has, and what a disk in an array and one that is exported have. Other rows list none of it.
OF_TYPE = {
    "tmpfs": {"tmpfs-max-size"}, "ramdisk": {"ramdisk-size"}, "file": {"file-path", "file-size", "file-offset"},
    "nfs": {"nfs-address", "nfs-share"}, "partition": {"partition-number", "partition-offset", "partition-size"},
    "smb": {"smb-address", "smb-share", "smb-user", "smb-password", "smb-encryption"},
    "sshfs": {"sshfs-address", "sshfs-port", "sshfs-user", "sshfs-password", "sshfs-path", "sshfs-local-user"},
    "raid": {"raid-type", "raid-device-count", "raid-max-component-size", "raid-chunk-size", "raid-uuid"},
    "crypted": {"crypted-backend", "encryption-key"}, "iscsi": {"iscsi-address", "iscsi-port", "iscsi-iqn"},
    "nvme-tcp": {"nvme-tcp-address", "nvme-tcp-port", "nvme-tcp-nqn", "nvme-tcp-host-name", "nvme-tcp-password", "nvme-tcp-secret"}}
SPECIAL = set().union(*OF_TYPE.values())
WITH = {"raid-master": {"raid-role", "raid-member-failed"}, "nvme-tcp-export": {"nvme-tcp-server-port", "nvme-tcp-server-nqn",
        "nvme-tcp-server-allow-host-name", "nvme-tcp-server-password", "nvme-tcp-server-secret"},
        "iscsi-export": {"iscsi-server-port", "iscsi-server-iqn"}, "smb-sharing": {"smb-server-user", "smb-server-password", "smb-server-encryption"}}
RENAMED = {"compress": "mount-compress", "fs-label": "label", "fs-uuid": "uuid", "slot-default": "default-slot", "unsafe-shutdowns": "unsafe-shutdown",
           "host-read-cmds": "host-read-commands", "host-write-cmds": "host-write-commands"}


def disk_rows():
    import openros_disks
    rows = openros_disks.table()
    slots = {row["name"]: row["slot"] for row in rows}
    return [{**row, "parent-slot": slots.get(row.get("parent"), "") if row["kind"] == "partition" else ""} for row in rows]


def disk(row):
    import openros_disk_types as types
    import openros_system_disks as volumes
    from openros_files import DIRECTORY
    kind, memory, off = row["kind"], row["kind"] in ("tmpfs", "ramdisk"), yes(row["disabled"])
    state = str(row.get("state") or "")
    shown = {
        "type": kind, "slot-default": row["default-slot"] if kind == "hardware" else "", "parent": row["parent-slot"],
        "fs": "nfs" if kind == "nfs" else TYPES.get(row["fs"], row["fs"]), "sector-size": row.get("sector-size") or (512 if row["block-device"] else None),
        "model": "tmpfs" if kind == "tmpfs" else f"nfs://{row['nfs-address']}/{row['nfs-share']}" if kind == "nfs" else row.get("model") or None,
        "interface": "ram" if memory and not off else "network" if kind in volumes.REMOTE else row["type"] if kind == "hardware" else None,
        "mount-point": row["mount-point"].removeprefix(f"{DIRECTORY}/") or None,
        "mount-point-template": row.get("mount-point-template") or None,
        # The states of a disk that works are no news. The rest says what is wrong with it.
        "state": state if kind == "raid" and not off else None if state in ("", "running", "present", "mounted", "not mounted", "disabled", "live") else state,
        "mount-filesystem": row.get("mount-filesystem", False), "mount-read-only": row.get("mount-read-only", False),
        "compress": row.get("mount-compress", False), "swap": row.get("swap", False),
        "partition": kind == "partition",
    }
    if row["mounted"] and shown["mount-point"] and kind not in volumes.SHARES[1:]:
        import os
        try:
            inodes = os.statvfs(row["mount-point"])
            shown.update({"total-inodes": inodes.f_files, "free-inodes": inodes.f_ffree} if inodes.f_files else {})
        except OSError:
            pass
    if row.get("nvme-tcp-export"):
        shown["nvme-tcp-server-nqn"] = types.server_name(row, "nvme")
    if row.get("iscsi-export"):
        shown["iscsi-server-iqn"] = types.server_name(row, "iscsi")
    if kind == "hardware":
        shown["_usual"] = {"type": kind, "slot": row["default-slot"], "mount-filesystem": False, "mount-read-only": False, "compress": False,
                           "swap": False, "disabled": False}
    # What is not set has the usual value of the menu.
    shown.update({name: None for name in SPECIAL | set(WITH).union(*WITH.values()) if name not in shown and row.get(name) in ("", None, 0)})
    return {name: value for name, value in shown.items() if value is not None or name not in ("slot", "type")}


def disk_fields(row):
    """Leave out the usual values of the other types."""
    kind = row.get("type")
    if kind == "hardware":
        row["_head"] = row["slot"]
    away = SPECIAL - OF_TYPE.get(kind, set()) | {name for key, names in WITH.items() if row.get(key, "none") in ("none", "false") for name in names}
    if kind == "raid" and row.get("raid-type") in ("1", "linear"):
        away.add("raid-chunk-size")
    for name in away & row.keys():
        del row[name]
    if row.get("disabled") == "true":
        row.pop("interface", None)
    if row.get("raid-member-failed") == "true" and not row["raid-master"].startswith("*"):
        row[".about"] = "this disk failed in its array"


def disk_words(attrs, verb):
    if verb == "add":
        kind = attrs.get("type", "")
        if not kind:
            raise EngineError("missing value(s) of argument(s) type")
        props = menus()["disk"]["props"]
        with_ = {name: key for key, names in WITH.items() for name in names}
        for name in [name for name in attrs if name in SPECIAL and name not in OF_TYPE.get(kind, ())
                     or name in with_ and attrs.get(with_[name], "none") in ("none", "no", "")]:
            if attrs[name] in ("", "auto", "0", "none", "no", props[name].get("d")):
                del attrs[name]
        if kind in ("hardware", "partition") and attrs.get("parent") in (None, "", NOWHERE):
            raise EngineError("choose the parent of the partition" if kind == "partition" else "the disks of the router are listed already")
    if "parent" in attrs:
        # The backend knows the disk by its device. A slot can have another name.
        if attrs["parent"] in ("", NOWHERE):
            del attrs["parent"]
        else:
            attrs["parent"] = next((row["name"] for row in disk_rows() if row["slot"] == attrs["parent"]), attrs["parent"])
    for name in ("file-size", "file-offset", "partition-size", "partition-offset", "partition-number"):
        if attrs.get(name) in ("auto", ""):
            del attrs[name]
    for name in ("tmpfs-max-size", "ramdisk-size"):
        # The sizes in memory count in thousands. The size of a file counts in 1024s.
        given = re.fullmatch(r"(\d+)([kKMGT])", str(attrs.get(name, "")))
        if given:
            attrs[name] = str(int(given[1]) * 1000 ** ("KMGT".index(given[2].upper()) + 1))
    number = attrs.pop("partition-number", None)
    if number and verb == "set":
        raise EngineError("the number of a partition is fixed")
    return attrs


def disk_named(values, rows, key):
    """The disk a command names by its slot."""
    found = next((row for row in disk_rows() if row["slot"] == values.get(key)), None)
    if found is None:
        raise EngineError(f"missing value(s) of argument(s) {key}" if not values.get(key) else f"input does not match any value of {key}")
    return found


def disk_action(verb):
    def run(values, rows):
        store = STORES["disk"]
        for row in chosen(rows):
            store.act(management().change, "disk", verb, {".id": row["_key"]})
    return run


def disk_job(work):
    def run(values, rows, say):
        store = STORES["disk"]
        if store.engine and store.engine.permit:
            store.engine.permit()
        found = {row[".id"]: row for row in disk_rows()}
        for row in chosen(rows):
            work(found[row["_key"]], values, say)
    return report(run)


def never():
    from threading import Event
    return Event()


def disk_format(row, values, say):
    import openros_system_disks as volumes
    if "file-system" not in values:
        raise EngineError("missing value(s) of argument(s) file-system")
    volumes.format(row, values["file-system"], values.get("label", ""), yes(values.get("mbr-partition-table", "no")), say, never())


def disk_check(repair):
    def work(row, values, say):
        import openros_system_disks as volumes
        volumes.inspect(row, repair, say, never())
    return work


def disk_smart(values, rows):
    lines = []
    for row in chosen(rows):
        lines += management().change("disk/smart-info", "refresh", {".id": row["_key"]})["output"].splitlines()
    return {"output": "\n".join(lines)} if "as-value" in values.values() else Rendered("\n".join(lines))


def disk_copy(values, rows, say):
    import openros_system_disks as volumes
    store = STORES["disk"]
    if store.engine and store.engine.permit:
        store.engine.permit()
    numbers = [volumes.size(values.get(key) or 0) for key in ("src-offset", "dst-offset", "size")]
    volumes.copy(disk_named(values, rows, "src"), disk_named(values, rows, "dst"), numbers[:2], numbers[2], say, never())


def disk_scan(values, rows):
    STORES["disk"].act(management().change, "disk", "scan", {})


def disk_discover(values, rows):
    import openros_system_disks as volumes
    if "address" not in values:
        raise EngineError("missing value(s) of argument(s) address")
    names = volumes.discover(values["address"], values.get("port"), values.get("host-name", ""), never())
    return [{"nqn": name} for name in names] if "as-value" in values.values() else Rendered("\n".join("  nqn: " + name for name in names))


def disk_traffic(values, rows):
    """Bytes and requests of a second, read twice."""
    import time
    before = {row[".id"]: row for row in disk_rows()}
    begin = time.monotonic()
    time.sleep(0.5)
    after = {row[".id"]: row for row in disk_rows()}
    span_ = time.monotonic() - begin
    result = []
    for row in chosen(rows):
        old, new = before.get(row["_key"], {}), after.get(row["_key"], {})
        rate = lambda key, factor=1: str(round(factor * max(0, int(new.get(key) or 0) - int(old.get(key) or 0)) / span_))
        result.append({"slot": row["slot"], "read-rate": rate("read-bytes", 8), "write-rate": rate("write-bytes", 8),
                       "read-ops-per-second": rate("read-ops"), "write-ops-per-second": rate("write-ops")})
    if "as-value" in values.values() or values.get("once") == "":
        return result
    return Rendered("\n\n".join("\n".join(f"{key.rjust(22)}: {value}" for key, value in row.items()) for row in result))


# ---- btrfs ----
def btrfs():
    import openros_btrfs
    return openros_btrfs


def volume(row):
    many = lambda value: ",".join(map(str, value)) if isinstance(value, (list, tuple)) else value
    return {**{key: many(row.get(key)) for key in ("devs", "spaces", "write-errors", "read-errors", "flush-errors", "corruption-errors",
                                                    "generation-errors")},
            "total-devs": len(row["devs"]), "missing-devs": row["devs"].count("missing") or None,
            **{key: row.get(key) or None for key in ("balancing", "replacing", "scrubbing", "balance-status", "replace-status", "scrub-status")}}


def volume_change(verb, attrs):
    row = next((row for row in btrfs().volumes() if row[".id"] == attrs.get(".id")), None)
    if row is None:
        raise EngineError("no such item")
    return btrfs().change_volume(verb, {key: value for key, value in attrs.items() if key != ".id"}, row)


def on_volume(work):
    def run(values, rows):
        import openros_btrfs as btrfs
        store = STORES["disk/btrfs/filesystem"]
        found = {row[".id"]: row for row in store.raw()}
        for row in chosen(rows):
            store.act(work, btrfs, found[row["_key"]]["uuid"], values)
    return run


def device(values, key):
    if key + "-id" in values:
        raise EngineError(f"name the disk with {key}")
    return disk_named(values, None, key)["name"]


def balance(btrfs, uuid, values):
    if any(key.endswith("-usage") for key in values):
        raise EngineError("the usage filters are not supported by OpenROS yet")
    btrfs.balance(uuid, **{key.removesuffix("-profile"): value for key, value in values.items()})


def moment(value):
    import datetime
    return datetime.datetime.fromtimestamp(int(value)).strftime("%Y-%m-%d %H:%M:%S") if value else None


def subvolume(row):
    item = lambda key: (row.get(key) or {}).get("name")
    return {"name": row["leaf"], "parent": item("parent-row"), "top-level": item("top-row"), "mounted": row.get("mount"), "mount": None,
            "subvolume-id": row["subvolume"], "creation-time": moment(row.get("creation-date")), "send-time": moment(row.get("send-time")),
            "recv-time": moment(row.get("receive-time")), "recv-trans-id": row.get("receive-trans-id"),
            "snapshots": ",".join(other["name"] for other in row["snapshots"]) or None, "path": row["path"]}


def subvolume_change(verb, attrs):
    ident = attrs.pop(".id", None)
    row = next((row for row in btrfs().subvolumes() if row[".id"] == ident), None)
    if verb != "add" and row is None:
        raise EngineError("no such item")
    attrs = {key: {"yes": "true", "no": "false"}.get(value, value) for key, value in attrs.items() if value != ""}
    return btrfs().change_tree(verb, attrs, row)


def transfer_change(verb, attrs):
    ident = attrs.pop(".id", None)
    row = next((row for row in btrfs().streams() if row[".id"] == ident), None)
    return btrfs().change_stream(verb, {key: value for key, value in attrs.items() if value != ""}, row)


class Stores(dict):
    """Each store is made when it is first asked for: a listing of one menu reads no other backend."""

    def __init__(self, makers):
        super().__init__(makers)
        self.made = {}

    def __getitem__(self, name):
        if name not in self.made:
            self.made[name] = super().__getitem__(name)(name)
        return self.made[name]


STORES = Stores({
    "system/resource": lambda name: Menu(name, page(name), source=resource, read=named, commands={
        "monitor": sample(load, {"cpu-used": "{}%".format, "cpu-used-per-core": lambda value: "%\n".join(value) + "%",
                                 "free-memory": "{}KiB".format})}),
    "system/resource/irq": lambda name: Menu(name, source=interrupts, read=named, change=place),
    "system/resource/irq/rps": lambda name: Menu(name, page(name, add="?disabled !name"), source=steering, read=named, change=steer),
    "system/resource/hardware": lambda name: Menu(name, source=hardware_rows, read=named),
    "system/health": lambda name: Menu(name, source=sensors(name), read=lambda row: row["facts"]),
    "system/device-mode": lambda name: Menu(name, source=features, read=named, commands={
        "update": refuse("OpenROS has no device mode: every feature is available")}),
    "system/clock": lambda name: Menu(name, page(name, "time", "date", "time-zone-name", "gmt-offset", "dst-active", add="?time-zone-autodetect"),
                                      read=lambda row: {"time-zone-autodetect": False}, write=no_detection),
    "system/clock/manual": lambda name: Menu(name, page("system/clock", "time-zone", "dst-delta", "dst-start", "dst-end")),
    "system/ntp/client": lambda name: Menu(name, names={"servers": "ntp-servers"}, read=ntp_client, commands={
        "reset-freq-drift": lambda values, rows: STORES[name].act(management().change, name, "reset-drift", {}) and None}),
    "system/ntp/client/servers": lambda name: Menu(name, names={"auth-key": "key-id"}, read=lambda row: {**key_choice(row), "dynamic": False},
                                                   write=key_number),
    "system/ntp/key": lambda name: Menu(name, page("system/ntp/server/key"), names={"key-val": "key-value"}, read=lambda row: {
        # The kind of key says which algorithm it gets. Another one was chosen.
        "algorithm": None if row["algorithm"] in ("MD5", "SHA256") else row["algorithm"]}),
    "system/ntp/server": lambda name: Menu(name, names={"auth-key": "key-id"}, read=key_choice, write=key_number),
    "system/package": lambda name: packages(name),
    "system/package/update": lambda name: Menu(name, read=lambda row: {"channel": None}, commands=dict.fromkeys(
        ("check-for-updates", "download", "install", "cancel"), refuse("No update server is set up. Upgrade with an OpenROS image"))),
    "system/regulatory": lambda name: Menu(name, source=lambda: views().regulatory(), read=lambda row: {
        "fcc": "\n       ".join(line for line in row["text"].split("\r\n") if line)}),
    "system/console": lambda name: consoles(name),
    "system/console/screen": lambda name: Menu(name, read=screen, write=screen_words),
    "port": lambda name: Menu(name, read=port, write=port_words, names={"name": "name"}),
    "port/remote-access": lambda name: Menu(name, page(name, "port", "disabled", "active", "busy", "channel", "local-address", "ip-port",
                                                       "protocol", "log-file", "logging-active", "inactive", "comment", add="remote-addresses"),
                                            read=remote, write=remote_words, derive=waiting),
    "special-login": lambda name: Menu(name, page(name, "user", "port", "disabled", add="#channel"), read=mapped, write=login_words, derive=nobody),
    "system/leds": lambda name: Menu(name, read=led, change=led_change),
    "system/leds/settings": lambda name: Menu(name, read=LIGHTS[0], write=LIGHTS[1]),
    "system/ups": lambda name: Menu(name, page(name, add="?check-capabilities", without=("dynamic",)), names={
        "offline-time": "off-line-time", "min-runtime": "min-run-time", "serial": "serial-number"}, read=ups, write=ups_words, derive=ups_ready,
        source=lambda: [row for row in management().rows_for(name) if not row.get("dynamic")]),
    "system/gps": lambda name: Menu(name, read=gps, write=gps_words, commands={
        "monitor": sample(position, {"valid": lambda value: "yes" if value == "true" else "no"})}),
    "system/watchdog": lambda name: Menu(name, read=watchdog, write=watchdog_words),
    "disk": lambda name: Menu(name, names=RENAMED, source=disk_rows, read=disk, write=disk_words, derive=disk_fields, commands={
        **{command: disk_action(verb) for command, verb in (("eject", "eject-drive"), ("trim", "trim"), ("reset-counters", "reset-counters"),
                                                             ("raid-scrub", "scrub"), ("raid-scrub-cancel", "scrub-cancel"))},
        "scan": (disk_scan, ("as-value",)), "format": disk_job(disk_format), "check": disk_job(disk_check(False)),
        "repair": disk_job(disk_check(True)), "smart-info": (disk_smart, ("numbers", "as-value")), "copy": report(disk_copy),
        "nvme-discover": (disk_discover, ("as-value",)), "monitor-traffic": (disk_traffic, ("numbers", *ONCE)),
        "blink": refuse("the kernel has no driver for the lights of this disk"), "test": refuse("disk tests are not supported by OpenROS yet")}),
    "disk/btrfs/filesystem": lambda name: Menu(name, {**page("disk/btrfs", add="label default-subvolume"), "actions": ["set"]},
                                               source=lambda: btrfs().volumes(), read=volume, change=volume_change, commands={
        "add-device": on_volume(lambda btrfs, uuid, values: btrfs.add_device(uuid, device(values, "device"))),
        "remove-device": on_volume(lambda btrfs, uuid, values: btrfs.remove_device(uuid, device(values, "device"))),
        "replace-device": on_volume(lambda btrfs, uuid, values: btrfs.replace_device(
            uuid, device(values, "device-to-remove"), device(values, "device-to-add"))),
        "replace-cancel": on_volume(lambda btrfs, uuid, values: btrfs.control(uuid, "replace", "cancel")),
        "balance-start": on_volume(balance), "balance-cancel": on_volume(lambda btrfs, uuid, values: btrfs.control(uuid, "balance", "cancel")),
        "scrub-start": on_volume(lambda btrfs, uuid, values: btrfs.control(uuid, "scrub", "start")),
        "scrub-cancel": on_volume(lambda btrfs, uuid, values: btrfs.control(uuid, "scrub", "cancel")),
        "reset-counters": on_volume(lambda btrfs, uuid, values: btrfs.reset_counters(uuid))}),
    "disk/btrfs/subvolume": lambda name: Menu(name, {**page(name, add="*name *fs parent ?read-only", without=("subvolume",)), "actions": ["add", "set", "remove"]},
                                              source=lambda: btrfs().subvolumes(), read=subvolume, change=subvolume_change),
    "disk/btrfs/transfer": lambda name: Menu(name, source=lambda: btrfs().streams(), change=transfer_change),
    # No trace can be started, so none runs.
    "system/rtrace": lambda name: Menu(name, page(name), source=lambda: [{"state": "stopped"}], read=named),
    "system/backup/cloud": lambda name: Menu(name, source=clouds),
    "system/resource/hardware/usb-settings": lambda name: Menu(name, {**page(name, add="?authorization"), "single": True, "actions": ["set"]},
                                                               source=usb_settings, change=usb_settings),
    "system/keymat-provider": lambda name: Managers(name, names={"qkd-address": "address", **{"qkd-" + key: key for key in (
        "kme-id", "peer-sae-id", "cache-size", "certificate", "cache-state", "total-keys-received")}}, read=manager, change=manager_change),
})


def packages(name):
    menu = Menu(name, read=package, commands={"uninstall": package_action("uninstall"), "unschedule": package_action("unschedule"),
                                              "downgrade": refuse("Install an older OpenROS image to go back to it"),
                                              "apply-changes": (apply_changes, ())})
    # Enable and disable are commands of this menu though it has no set.
    menu.spec["add"], menu.spec["set"] = ["disabled"], ["disabled"]
    return menu


def consoles(name):
    menu = Menu(name, read=console, derive=console_name)
    menu.spec["heads"] = "_head"
    return menu


def stores():
    return STORES


def __getattr__(name):
    # The other commands are read when one of these menus is asked for them.
    if name == "COMMANDS":
        from openros_system_commands import COMMANDS
        return COMMANDS
    raise AttributeError(name)
