# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Stores of the command engine for files, containers, apps, the Dude, IoT and LTE."""
from contextlib import contextmanager
import contextvars

import datetime
import re
import signal

from openros_engine import EngineError, Incomplete, Rendered, compact, menus
from openros_engine_menus import Live, management
from openros_engine_sections import FOREIGN, Section, plain
from openros_tools_commands import missing

# What print path=, recursive and relative of /file ask for: (directory, with what is below it, names without it).
PLACE = contextvars.ContextVar("openros_file_place", default=None)


class Mapped(Section):
    """A section with values that need more than another name. read: {property: function(row of the backend)}, whose
    None leaves the property out. write: {property: function(value)} -> the attributes for the backend."""

    def __init__(self, name, read=None, write=None, fresh=None, clear=None, words=None, own=None, factory=None):
        """fresh: what a new item of the reference has and one of the backend has not. clear: the command of the backend
        behind /.../clear, as a menu and its command. words: {property: {word of the console: word of the backend}}.
        own: what a new item has in properties of OpenROS, which are listed when they differ. factory: the settings a new
        OpenROS router has other than the reference does, which an export leaves out."""
        spec = menus()[name]
        page = management().sections.registry()[spec.get("backend", {}).get("menu", name)]
        super().__init__(name, spec, page)
        self.read, self.write, self.fresh, self.factory = read or {}, write or {}, fresh or {}, factory
        for prop, pairs in (words or {}).items():
            key, back = self.names.get(prop, prop), {value: word for word, value in pairs.items()}
            self.read[prop] = lambda row, key=key, back=back: back.get(str(row[key]), str(row[key])) if row.get(key) is not None else None
            self.write[prop] = lambda value, key=key, pairs=pairs: {key: pairs.get(value, value)}
        if clear:
            menu, verb = clear
            self.commands = {"clear": (lambda values, rows: management().change(menu, verb, {}) and None, ())}
        self.owned |= self.write.keys() if {"add", "set"} & self.verbs else set()
        for key, value in (own or {}).items():
            spec["props"][key]["usual"] = value

    def source(self):
        return management().rows_for(self.base)

    def rows(self):
        props, single = self.spec["props"], self.spec["single"]
        source, result = self.source()[:1 if single else None], []
        for at, row in enumerate(source):
            item = {"_key": "" if single else str(row.get(".id", at))}
            for name, key in self.names.items():
                if name in self.read or key in self.secret or name not in props:
                    continue
                value = row.get(key.lstrip("!"))
                if key.startswith("!") and value is not None:
                    value = value not in (True, "true", "yes")
                given = plain(props[name], value)
                if given is not None and not (props[name].get("own") and (
                        value in (False, 0, "0", "no", "false") or given == props[name]["usual"])):
                    item[name] = given
                elif name in self.owned and key in row and not props[name].get("own"):
                    item[name] = ""
            for name, value in self.read.items():
                value = value(row)
                if value is not None:
                    item[name] = value if isinstance(value, str) else plain(props[name], value) or ""
            number = re.fullmatch(r"\*([0-9A-Fa-f]{1,16})", item["_key"])
            if not single and number and (row.get("dynamic") in (True, "true") or "add" not in self.verbs):
                number = int(number[1], 16)
                item["_id"] = f"*{number & (FOREIGN - 1) | (FOREIGN if 'add' in self.verbs or number >= FOREIGN else 0):X}"
            if self.factory:
                item["_usual"] = self.factory
            result.append(item)
        return result or ([{"_key": ""}] if single else [])

    def attributes(self, values, names):
        attrs = super().attributes(values, [name for name in names if name not in self.write])
        for name in names:
            if name in self.write:
                usual = self.spec["props"][name].get("d", "")
                attrs.update(self.write[name](values.get(name, usual)))
        return attrs

    def complete(self, values):
        try:
            return super().complete({**self.fresh, **values})
        except Incomplete:
            raise
        except EngineError as exc:
            # Only OpenROS asks for this one. The reference takes the item, so it waits for the value.
            raise Incomplete(str(exc)) from None


def nothing(key):
    """How a reference to another item is written: the console says none, the backend has an empty value."""
    return lambda value: {key: "" if value == "none" else value}


def or_none(key):
    return lambda row: str(row.get(key) or "none")


def listed(value):
    """A yes/no value of a backend as the engine keeps it."""
    return "true" if value in (True, "true", "yes", 1, "1") else "false"


def stamp(value):
    """A time the backend writes in the ISO form, on the clock of the router."""
    try:
        moment = datetime.datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", str(value)))
    except ValueError:
        return str(value or "") or None
    return f"{moment.astimezone().replace(tzinfo=None) if moment.tzinfo else moment:%Y-%m-%d %H:%M:%S}"


UNITS = {"": 1, "k": 1 << 10, "kib": 1 << 10, "m": 1 << 20, "mib": 1 << 20, "g": 1 << 30, "gib": 1 << 30}


def octets(text, key):
    """A number of bytes from 64M, 64.0MiB or 67108864."""
    match = re.fullmatch(r"(\d{1,15}(?:\.\d{1,6})?)\s*([A-Za-z]{0,3})", text)
    if not match or match[2].lower() not in UNITS:
        raise EngineError(f"invalid value for argument {key}")
    return int(float(match[1]) * UNITS[match[2].lower()])


# ---- files ----

class Files(Live):
    """Private files, the directories they are in and the backups, as one tree."""
    owned = frozenset({"name", "type", "contents"})

    def __init__(self):
        super().__init__()
        self.commands = {"copy": (self.copy, ("number", "name")), "read": (read_file, ("as-value",)),
                         "head": (lines_of(False), ("number", "as-value", "numbered")),
                         "tail": (lines_of(True), ("number", "as-value", "numbered"))}

    def copy(self, values, rows):
        import openros_winbox_shell_files as shelf
        name = one(rows)
        if not values.get("name"):
            raise missing("name")
        if name.lower().endswith(".backup"):
            raise EngineError("a backup cannot be copied, make another one with /system/backup/save")
        shelf.check(values["name"])
        allowed(self)
        shelf.store.change("file", "copy", {"name": name, "new-name": values["name"]})

    def rows(self):
        import openros_winbox_shell_files as shelf
        place, result = PLACE.get(), []
        for row in shelf.tree():
            name = row["name"]
            if place:
                above, deep, short = place
                if above and not name.startswith(above + "/") or not deep and "/" in name[len(above) + 1 if above else 0:]:
                    continue
                name = name[len(above) + 1:] if above and short else name
            item = {"_key": row["name"], "_id": row[".id"], "name": name, "type": row["type"],
                    "last-modified": row["last-modified"]}
            if row["type"] != "directory":
                item["size"] = str(row["size"])
                self.contents(shelf, row, item)
            result.append(item)
        return result

    @staticmethod
    def contents(shelf, row, item):
        if shelf.private(row["name"]):
            item["_hidden"] = {"contents": "a listing does not show a file with keys or a backup"}
        elif 0 < row["size"] <= shelf.store.MAX_FILE:
            try:
                item["contents"] = shelf.load(row["name"]).decode()
            except (UnicodeDecodeError, ValueError):
                # Not text, or a file that went away since the listing began.
                pass

    @staticmethod
    def apply(verb, values, row=None):
        import openros_winbox_shell_files as shelf
        return shelf.change(verb, values, row)

    def add(self, values):
        kind = values.get("type") or "file"
        if kind not in ("file", "directory"):
            raise EngineError("unknown file type")
        import openros_winbox_shell_files as shelf
        name = shelf.store.sanitized(values.get("name", "").removeprefix("/"))
        if not name:
            raise missing("name")
        if kind == "directory" and values.get("contents"):
            raise EngineError("cannot set contents to a directory")
        if kind == "directory":
            shelf.make(name)
        else:
            self.apply("add", {"name": name, "contents": values.get("contents", "")})
        return name

    def set(self, key, values, changed):
        row = next((row for row in self.rows() if row["_key"] == key), None)
        if values.get("type") and values["type"] != (row or {}).get("type"):
            raise EngineError("the name of a file tells its type, it cannot be set")
        import openros_winbox_shell_files as shelf
        new = shelf.store.sanitized(values.get("name", "").removeprefix("/")) if "name" in changed else ""
        if "name" in changed and not new:
            raise missing("name")
        given = {name: values.get(name, "") for name in ("name", "contents") if name in changed}
        if given.get("name") == key:
            del given["name"]
        if given:
            self.apply("set", given, {"name": key})
        return new if "name" in given else key

    def remove(self, key):
        # The files in a directory go with it, so one that was selected too may be gone already.
        if any(row["_key"] == key for row in self.rows()):
            self.apply("remove", {}, {"name": key})


@contextmanager
def placed(verb, args):
    """Take path=, recursive, relative and show-hidden out of the words of a print. The listing keeps to them."""
    words, deep, short, above, rest = list(args), False, False, None, []
    while verb == "print" and words and words[0] != "where":
        word = words.pop(0)
        if word.startswith("path="):
            above = word[5:].strip("/")
        elif word == "recursive":
            deep = True
        elif word == "relative":
            short = True
        elif word != "show-hidden":
            # A file whose name starts with a dot is one no command can make, so there is none to show.
            rest.append(word)
    token = PLACE.set((above or "", deep or above is None, short) if verb == "print" else None)
    try:
        yield rest + words
    finally:
        PLACE.reset(token)


def allowed(store):
    """The right to change the router, for a command that does not go through the management backend."""
    if store.engine is not None and store.engine.permit is not None:
        store.engine.permit()


def one(rows):
    if rows is None:
        raise missing("number")
    if len(rows) != 1:
        raise EngineError("this command takes one item")
    return rows[0]["_key"]


def text_of(name):
    import openros_winbox_shell_files as shelf
    if next((row["type"] for row in shelf.tree() if row["name"] == name), None) == "directory":
        raise EngineError(f'"{name}" is a directory')
    return shelf.load(name)


def words_of(values, *names):
    """The words of a command that stand without a value, in any order."""
    found = {values.pop(name) for name in names if name in values}
    if found - set(names):
        raise EngineError(f"unexpected argument {sorted(found - set(names))[0]}")
    return found


def lines_of(tail):
    """/file head and /file tail."""
    def function(values, rows):
        words = words_of(values, "as-value", "numbered")
        try:
            lines = text_of(one(rows)).decode().splitlines()
        except UnicodeDecodeError:
            raise EngineError("the file is not text") from None
        count = number(values.get("n", "10"), "n", 1, 1000)
        first = max(0, len(lines) - count) if tail else 0
        lines = [f"{first + at + 1}: {line}" if "numbered" in words else line
                 for at, line in enumerate(lines[first:first + count])]
        return {"lines": lines} if "as-value" in words else Rendered("\n".join(" " + line for line in lines))
    return function


def number(value, key, low, high):
    if not value.isdecimal() or not low <= int(value) <= high:
        raise EngineError(f"value of {key} out of range ({low}..{high})")
    return int(value)


def read_file(values, rows):
    """Some bytes of a file. The script language holds text, so bytes that are none are refused, not changed."""
    words = words_of(values, "as-value")
    if not values.get("file"):
        raise EngineError("no such file")
    if "chunk-size" not in values:
        raise EngineError("provide valid chunk size")
    size = number(values["chunk-size"], "chunk-size", 1, 32768)
    offset = number(values.get("offset", "0"), "offset", 0, 1 << 32)
    data = text_of(values["file"].removeprefix("/"))
    if offset and offset >= len(data):
        raise EngineError("chunk out of file bounds")
    part = data[offset:offset + size].decode(errors="surrogateescape")
    if any("\udc80" <= char <= "\udcff" for char in part):
        raise EngineError("the file is not text at this place")
    return {"data": part} if "as-value" in words else Rendered("  data: " + part)


# ---- containers ----

SIGNALS = {str(int(number)): number.name for number in signal.Signals if int(number) < 32}
LIMITS = ("memory-high", "memory-max", "swap-max", "shm-size")


def limit(key):
    """How a memory limit is given: in whole MiB, and unlimited takes one away that need not be there."""
    def write(value):
        if value in ("", "unlimited"):
            if key == "memory-max":
                raise EngineError("OpenROS gives every container a memory limit of 32M to 256M")
            return {key: ""}
        # The backend counts whole MiB. A value that 286.1MiB stands for is rounded to the nearest one.
        return {key: str((octets(value, key) + (1 << 19)) >> 20)}
    return write


def signal_number(value):
    """15, SIGTERM or 15-SIGTERM."""
    if not value:
        return {"stop-signal": ""}
    number = next((number for number, name in SIGNALS.items() if value.upper() in (number, name, f"{number}-{name}")), None)
    if number is None:
        raise EngineError("input does not match any value of stop-signal")
    return {"stop-signal": number}


def seconds(key):
    def write(value):
        from openros_script import nanoseconds
        try:
            return {key: str(nanoseconds(value) // 10**9) if value else ""}
        except ValueError:
            raise EngineError(f"invalid value for argument {key}") from None
    return write


def variables(value):
    """A=b,C=d and one pair on each line are both taken."""
    return {"env": "\n".join(re.split(r",(?=[A-Za-z_][A-Za-z0-9_]*=)|\n", value))}


def temporary(value):
    """Temporary folders as path:size:mode, with the size in MiB or with a unit."""
    result = []
    for part in filter(None, value.split(",")):
        path, *more = part.split(":")
        if more and re.fullmatch(r"\d+(\.\d+)?[A-Za-z]+", more[0]):
            more[0] = str(max(1, octets(more[0], "tmpfs") >> 20))
        result.append(":".join([path, *more]))
    return {"tmpfs": ",".join(result)}


def megabytes(key):
    return lambda row: str(int(row[key]) << 20) if str(row.get(key, "")).isdecimal() else None


def state(*names):
    return lambda row: listed(row.get("state") in names)


PERIODS = ("stop-time", "restart-interval", "healthcheck-interval", "healthcheck-timeout", "healthcheck-start-period",
           "healthcheck-start-interval")


class Containers(Mapped):
    def __init__(self):
        super().__init__("container", {
            "image": lambda row: None, "remote-image": lambda row: row.get("tag") or row.get("image"),
            "image-id": lambda row: row.get("image"), "running": state("running"), "stopping": state("stopping"),
            "stopped": state("stopped", "exited", "created", "configured"),
            "healthy": lambda row: str(row.get("healthcheck-status") == "healthy").lower(),
            "unhealthy": lambda row: str(row.get("healthcheck-status") == "unhealthy").lower(),
            "stop-signal": lambda row: f"{row['stop-signal']}-{SIGNALS[row['stop-signal']]}" if row.get("stop-signal") in SIGNALS else None,
            **{key: lambda row, key=key: compact(int(row[key]) * 10**9) if key in row else None for key in PERIODS},
            "cpu-list": lambda row: ",".join("cpu" + part for part in row["cpu-list"].split(",")) if row.get("cpu-list") else None,
            "env": lambda row: ",".join(row["env"].split("\n")) if row.get("env") else None,
            "container-size": lambda row: row.get("data-size"),
            **{key: megabytes(key) for key in LIMITS},
        }, {
            **{key: limit(key) for key in LIMITS}, "stop-signal": signal_number, **{key: seconds(key) for key in PERIODS},
            "cpu-list": lambda value: {"cpu-list": value.replace("cpu", "")}, "env": variables, "tmpfs": temporary,
        })
        self.commands = {**{verb: self.action(verb, "numbers") for verb in ("start", "stop")},
                         **{verb: self.action(verb, "number") for verb in ("restart", "kill", "repull")},
                         "shell": (self.shell, ("number", "no-sh"))}

    def shell(self, values, rows):
        import openros_containers as containers
        key, words = one(rows), words_of(values, "no-sh")
        if not values.get("cmd"):
            raise EngineError("OpenROS has no terminal in a container. Give the command to run as cmd=")
        if values.keys() - {"cmd", "workdir", "timeout"}:
            raise EngineError(f"{sorted(values.keys() - {'cmd', 'workdir', 'timeout'})[0]} is not supported by OpenROS yet")
        allowed(self)
        timeout = int(seconds("timeout")(values.get("timeout", "10s"))["timeout"])
        if not 1 <= timeout <= 60:
            raise EngineError("value of timeout out of range (1..60)")
        return Rendered(containers.shell(key, values["cmd"], bool(words), values.get("workdir", ""), timeout).rstrip("\n"))


def total(key):
    """A limit for all containers together. Without one the reference shows unlimited."""
    return lambda row: str(int(row[key]) << 20) if row.get(key, "") != "" else "unlimited"


def shared(key):
    def write(value):
        return {key: "" if value in ("", "unlimited") or not octets(value, key) and key != "total-swap-max"
                else str((octets(value, key) + (1 << 19)) >> 20)}
    return write


TOTALS = {"memory-high": "total-memory-high", "memory-max": "total-memory-max", "swap-max": "total-swap-max"}


class Variables(Mapped):
    def rows(self):
        return [{**row, "_hidden": {"value": "the value of a variable is kept private"}} for row in super().rows()]


# ---- synchronised folders ----

class Sync(Mapped):
    def __init__(self):
        super().__init__("file/sync", words={"mode": {"upload": "push", "download": "pull"}})

    def complete(self, values):
        values = super().complete(values)
        if values.get("remote-address") and not values.get("connection"):
            # OpenROS copies over the encrypted link to another router it was paired with.
            raise Incomplete("missing value(s) of argument(s) connection")
        return values


# ---- IoT ----

PARTS = {"complete-local-name": "name", "short-local-name": "short-name", "service-data": "service16", "manufacturer-data": "manufacturer"}


def windows():
    """The windows of the IoT menu know how OpenROS keeps what the reference has."""
    import openros_winbox_extra_iot as iot
    return iot


class Adapters(Mapped):
    """A menu with an item for each Bluetooth adapter. The backend has one once something is set."""

    def source(self):
        return windows()._adapters(self.base.rpartition("/")[2])()

    def call(self, verb, attrs):
        ident = attrs.pop(".id")
        row = next((row for row in self.source() if row[".id"] == ident), None)
        if row is None:
            raise EngineError("no such item")
        return windows()._adapter(self.base.rpartition("/")[2])(verb, attrs, row)


def beacon(kind, key, change=str):
    """A value that only one kind of beacon tells."""
    def read(row):
        kinds = [part.strip().lower() for part in str(row.get("beacon-types") or "").split(",")]
        return change(row[key]) if kind in kinds and row.get(key) is not None else None
    return read


def peripherals():
    eddy = {name: ("eddystone-uid", key) for name, key in (("eddy-namespace", "namespace"), ("eddy-instance", "instance"))}
    eddy.update({"eddy-" + key: ("eddystone-tlm", key) for key in ("battery-voltage", "temperature", "uptime", "version")},
                **{"eddy-packet-count": ("eddystone-tlm", "advertisements")})
    apple = {"ibeacon-" + key: ("ibeacon", key) for key in ("uuid", "major", "minor", "rssi-at-1m")}
    own = {"mtik-" + key: ("mikrotik", key) for key in ("acc-x", "acc-y", "acc-z", "battery", "encrypted", "flags", "temperature", "uptime",
                                                        "version")}
    return Mapped("iot/bluetooth/peripheral-devices", {
        **{name: beacon(kind, key, listed if key == "encrypted" else str) for name, (kind, key) in {**eddy, **apple, **own}.items()},
        "last-seen": lambda row: stamp(row.get("last-update")) if row.get("last-update") else None})


class Bluetooth(Mapped):
    def __init__(self):
        super().__init__("iot/bluetooth")
        self.commands = {"reset-counters": self.action("reset-counters", "numbers")}


PLANS = {"custom": "custom", "eu-868": "EU868", "us-9": "US915", "au-915-1": "AU915"}


class Lora(Mapped):
    """The gateways. The reference has one for each card, OpenROS one for each packet forwarder that sends to it."""

    def __init__(self):
        super().__init__("iot/lora", {"forward": lambda row: "crc-validation,dev-addr-validation" if row["forward"] == "uplink" else ""},
                         {"servers": lambda value: {"network-servers": value, "forward": "uplink" if value else "none"},
                          "forward": self.forward}, words={"channel-plan": PLANS})
        self.commands = {"reset-devices": (lambda values, rows: windows()._reset_devices(None, None, None), ())}

    @staticmethod
    def forward(value):
        if value not in ("", "crc-validation,dev-addr-validation"):
            raise EngineError("OpenROS forwards packets with a valid checksum of the devices that were added")
        return {}


def bandwidth(value):
    if value.partition("_")[0] not in ("125", "250", "500"):
        raise EngineError("choose a bandwidth of 125, 250 or 500 kHz")
    return {"bandwidth": value.partition("_")[0]}


class LoraServers(Mapped):
    def __init__(self):
        super().__init__("iot/lora/servers", {"protocol": lambda row: str(row["protocol"]).upper(),
                                              "down-port": lambda row: str(row.get("port", row["up-port"]))},
                         {"protocol": lambda value: {"protocol": value.lower()}}, fresh={"disabled": "false"})
        self.commands = {"reset-servers": (lambda values, rows: windows()._reset_servers(None, None, None), ())}

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if ("port" in attrs) != ("up-port" in attrs):
            # One port serves both ways on OpenROS.
            attrs["port"] = attrs["up-port"] = attrs.get("port", attrs.get("up-port"))
        return attrs


def subscribe(values, rows):
    values.pop("force", None)
    management().change("iot/mqtt/subscriptions", "add", {**values, "qos": values.get("qos", "0")})


def unsubscribe(values, rows):
    menu = "iot/mqtt/subscriptions"
    if not {"broker", "topic"} <= values.keys():
        raise missing(*(key for key in ("broker", "topic") if key not in values))
    found = [row for row in management().rows_for(menu) if all(str(row.get(key)) == value for key, value in values.items())]
    if not found:
        raise EngineError("there is no such subscription")
    for row in found:
        management().change(menu, "remove", {".id": row[".id"]})


def broker(verb):
    def function(values, rows):
        menu, name = "iot/mqtt/brokers", values.pop("broker", None)
        row = next((row for row in management().rows_for(menu) if row["name"] == name), None)
        if row is None:
            raise missing("broker") if not name else EngineError("input does not match any value of broker")
        leave = values.pop("disconnect-after", "no") in ("yes", "true")
        values.pop("force", None)
        management().change(menu, verb, {".id": row[".id"], **values})
        if leave:
            management().change(menu, "disconnect", {".id": row[".id"]})
    return function


class Mqtt(Live):
    """/iot/mqtt has commands only."""

    def __init__(self):
        super().__init__()
        self.commands = {"connect": (broker("connect"), ("broker",)), "disconnect": (broker("disconnect"), ("broker",)),
                         "publish": (broker("publish"), ("broker",)), "subscribe": (subscribe, ("broker",)),
                         "unsubscribe": (unsubscribe, ("broker",))}

    def rows(self):
        return [{"_key": ""}]


class Wiliot(Mapped):
    def __init__(self):
        names = {"server": "mqtt-server", "scanner": "scanner", "advertiser": "advertiser", "wi-fi": "wifi"}
        super().__init__("iot/wiliot", {**{name: or_none(key) for name, key in names.items()}, "features": lambda row: "gateway",
                                        "owner": lambda row: row.get("owner") or ""},
                         {name: nothing(key) for name, key in names.items()}, clear=("iot/wiliot", "clear"))


def packets(value):
    return {"bluetooth-traffic-log-packet-limit": value, "mqtt-traffic-log-packet-limit": value}


class WiliotServers(Mapped):
    def __init__(self):
        super().__init__("iot/wiliot/servers", {"certificate": or_none("certificate")}, {"certificate": nothing("certificate")})
        self.commands = {"defaults": (lambda values, rows: windows()._reset_brokers(None, None, None), ())}


# ---- LTE ----

class Apn(Mapped):
    def __init__(self):
        super().__init__("interface/lte/apn", words={"ip-type": {"auto": "ipv4v6"}},
                         fresh={"add-default-route": "true", "default-route-distance": "2", "ip-type": "auto", "use-peer-dns": "true"})


class Esim(Mapped):
    def __init__(self):
        super().__init__("interface/lte/esim")
        self.commands = {"activate": self.action("activate", "number"), "deactivate": self.action("deactivate", "number"),
                         "delete": (self.delete, ("number",)), "set-nickname": self.action("set", "number"),
                         "refresh-profile-list": (lambda values, rows: self.call("refresh", {}) and None, ("interface",))}

    def delete(self, values, rows):
        self.call("remove", {".id": one(rows)})


# ---- apps ----

class Apps(Mapped):
    def __init__(self):
        super().__init__("app", {"app-store-url": lambda row: ""})
        self.commands = {verb: self.action(verb, "numbers") for verb in ("cleanup", "restart", "update")}
        self.owned |= {"network-outgoing-access"}

    def set(self, key, values, changed):
        changed = set(changed)
        if "network-outgoing-access" in changed:
            # The network of an app has a menu of its own, which asks for an encrypted session.
            management().change("app/network", "set", {".id": key, "allow-outgoing-access": values.get("network-outgoing-access", "false")})
        return super().set(key, values, changed - {"network-outgoing-access"})

    def add(self, values):
        values = dict(values)
        outgoing = values.pop("network-outgoing-access", None)
        key = super().add(values)
        if outgoing == "true":
            self.set(key, {"network-outgoing-access": outgoing}, {"network-outgoing-access"})
        return key


# ---- the menus ----

MENUS = {
    "file": Files, "container": Containers,
    "container/config": lambda: Mapped("container/config", {name: total(key) for name, key in TOTALS.items()},
                                       {name: shared(key) for name, key in TOTALS.items()}),
    "container/envs": lambda: Variables("container/envs"),
    "container/log": lambda: Mapped("container/log", {"time": lambda row: stamp(row.get("time"))}),
    "file/sync": Sync, "interface/lte/apn": Apn, "interface/lte/esim": Esim,
    "iot/bluetooth": Bluetooth, "iot/bluetooth/advertisers": lambda: Adapters("iot/bluetooth/advertisers"),
    "iot/bluetooth/scanners": lambda: Adapters("iot/bluetooth/scanners"), "iot/bluetooth/peripheral-devices": peripherals,
    "iot/bluetooth/whitelist": lambda: Mapped("iot/bluetooth/whitelist"),
    "iot/bluetooth/advertisers/ad-structures": lambda: Mapped("iot/bluetooth/advertisers/ad-structures", words={"type": PARTS}),
    "iot/bluetooth/scanners/advertisements": lambda: Mapped(
        "iot/bluetooth/scanners/advertisements", {"time": lambda row: stamp(row.get("time"))}, clear=("iot/bluetooth/advertising-reports", "clear")),
    "iot/lora": Lora, "iot/lora/servers": LoraServers,
    "iot/lora/channels": lambda: Mapped("iot/lora/channels", {"bandwidth": lambda row: f"{row['bandwidth']}_kHz"}, {"bandwidth": bandwidth}),
    "iot/lora/joineui": lambda: Mapped("iot/lora/joineui"), "iot/lora/netid": lambda: Mapped("iot/lora/netid"),
    "iot/lora/traffic": lambda: Mapped("iot/lora/traffic", {"time": lambda row: stamp(row.get("time"))}, clear=("iot/lora/traffic", "clear")),
    "iot/mqtt": Mqtt, "iot/mqtt/brokers": lambda: Mapped(
        "iot/mqtt/brokers", {key: lambda row, key=key: row.get(key) or None for key in ("certificate", "client-id", "username")},
        {"certificate": nothing("certificate")}),
    "iot/mqtt/subscriptions": lambda: Mapped("iot/mqtt/subscriptions"),
    "iot/modbus/security-rules": lambda: Mapped("iot/modbus/security-rules", fresh={"disabled": "false"}, own={"last-address": "65535"}),
    "container/mounts": lambda: Mapped("container/mounts", own={"size": "8"}),
    "app": Apps,
    "interface/lte/settings": lambda: Mapped("interface/lte/settings", own={"apn-profile": "default"}, factory={"mode": "off"}),
    "iot/modbus": lambda: Mapped("iot/modbus", factory={"disable-security-rules": "false", "hardware-port": ""}),
    "app/settings": lambda: Mapped("app/settings", {"app-store-urls": lambda row: ""}, own={"memory-max": "64"}),
    "iot/mqtt/subscriptions/recv": lambda: Mapped(
        "iot/mqtt/subscriptions/recv", {"time": lambda row: stamp(row.get("time"))}, clear=("iot/mqtt/subscriptions/data", "clear")),
    "iot/wiliot": Wiliot, "iot/wiliot/servers": WiliotServers,
    "iot/wiliot/options": lambda: Mapped("iot/wiliot/options", {
        "pckt-limit": lambda row: str(row["bluetooth-traffic-log-packet-limit"]),
        "mqtt-traffic-log-packet-limit": lambda row: None if row["mqtt-traffic-log-packet-limit"] == row["bluetooth-traffic-log-packet-limit"]
        else str(row["mqtt-traffic-log-packet-limit"])},
                                         {"pckt-limit": packets}),
    **{"iot/wiliot/" + name: lambda name=name: Mapped("iot/wiliot/" + name, {"time": lambda row: stamp(row.get("time"))},
                                                      clear=("iot/wiliot/" + name, "clear"))
       for name in ("bluetooth-traffic", "mqtt-traffic")},
    "dude": lambda: Mapped("dude", {"status": lambda row: "stopped" if row["status"] == "disabled" else str(row["status"])},
                           factory={"data-directory": "/run"}),
    **{name: lambda name=name: Mapped(name) for name in ("dude/device", "dude/device-type", "dude/notification", "dude/probe", "dude/service")},
}


class Stores(dict):
    """The stores above, each made when its menu is first asked for."""

    def __contains__(self, name):
        return name in MENUS

    def __missing__(self, name):
        self[name] = MENUS[name]()
        return self[name]


def stores():
    return Stores()


def __getattr__(name):
    # The other commands are read when one of these menus is asked for them.
    if name == "COMMANDS":
        from openros_extra_commands import COMMANDS
        return COMMANDS
    raise AttributeError(name)
