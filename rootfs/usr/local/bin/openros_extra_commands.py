# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The commands of the container, file, app, Dude, IoT and LTE menus besides the usual verbs, for the console, scripts, REST and the API."""
import ipaddress
import re
import time

from openros_engine import EngineError, unsupported
from openros_engine_extra import allowed, one, stamp
from openros_engine_menus import management
from openros_interfaces_monitor import monitor
from openros_tools_commands import Block, Tool, failed, missing, period, truth, whole

# What a command takes besides its own arguments when it goes on until it is stopped.
GOING = ("append", "as-value", "do", "duration", "file", "freeze-frame-interval", "interval", "once", "proplist", "without-paging")


def refuse(text, item=False):
    """A command OpenROS has not. item: it is for one item, which is looked for first."""
    def function(values, rows):
        if item:
            one(rows)
        raise failed(text)
    return function


def known(values, *names):
    """Refuse an argument the reference has and OpenROS does nothing with."""
    for key in values:
        if key not in names:
            raise unsupported(key, values[key])


def shown(values):
    """Refuse to hand on what a command shows, other than to the console and the interfaces."""
    for key in ("append", "do", "file"):
        if key in values:
            raise EngineError(f"{key} is not supported by OpenROS here yet")


def watched(facts, unnamed="numbers"):
    """A command that tells its values again and again."""
    def read(values, rows):
        shown(values)
        return facts(values, rows)
    return monitor(read, unnamed=unnamed)[0], (unnamed,)


def alone(values, *names):
    """Which of these words were given. They stand without a value, in any order, or have yes or no as one."""
    found = set()
    for name in names:
        value = values.pop(name, "no")
        if value in names or truth({name: value}, name):
            found.add(value if value in names else name)
    return found


def paced(command, alive):
    """Once for every interval, until the command is stopped or its time is over. The first comes at once."""
    pace = (period(command.values, "interval", 10, 3600 * 1000) or 10**9) / 10**9
    until = None if command.lasts is None else time.monotonic() + command.lasts / 10**9
    while alive():
        due = time.monotonic() + pace
        yield
        if "once" in command.values:
            return
        while time.monotonic() < due:
            if not alive() or until is not None and time.monotonic() >= until:
                return
            time.sleep(0.05)


class Answer(Block):
    """A set of values that a command tells when it is done."""

    def __init__(self, values, columns, row):
        shown(values)
        known(values, *GOING)
        self.columns, self.told = columns, {key: str(value) for key, value in row.items()}
        super().__init__(values)

    def start(self, values):
        return {}

    def found(self, alive):
        yield [self.told]


class Listing(Tool):
    """A table that is read again for every interval."""

    def __init__(self, values, columns, read):
        shown(values)
        known(values, *GOING)
        self.columns, self.read = columns, read
        super().__init__(values)

    def start(self, values):
        return {}

    def found(self, alive):
        for _ in paced(self, alive):
            yield [{key: str(value) for key, value in row.items() if key in self.columns and value not in (None, "")} for row in self.read()]


# ---- containers ----

def run(values, rows):
    key = one(rows)
    if alone(values, "detach", "interactive", "tty") != {"detach"}:
        raise failed("OpenROS has no terminal in a container. Give the word detach alone to start it in the background")
    known(values, "cmd", "entrypoint", "user", "workdir", "as-value")
    management().change("container", "run", {".id": key, **{name: values[name] for name in ("cmd", "entrypoint", "user", "workdir") if values.get(name)}})


def save(values, rows):
    key = one(rows)
    if alone(values, "commit"):
        raise failed("OpenROS saves the image of a container, not what the container changed")
    if not values.get("file"):
        raise missing("file")
    known(values, "file")
    management().change("container", "save", {".id": key, "file": values["file"]})


# ---- files ----

def sync_monitor(values, rows):
    found = {str(row[".id"]): row for row in management().rows_for("file/sync")}
    return [{".id": row[".id"], "comment": row.get("comment") if "as-value" in values else None,
             "status": "disabled" if row.get("disabled") == "true" else str(found.get(row["_key"], {}).get("status") or "invalid")} for row in rows]


# ---- the Dude ----

def dude_file(values):
    name = values.pop("backup-file", "") or "dude.conf"
    # The file has the passwords of devices. Only a name like this is kept from those who may not read secrets.
    if not name.lower().endswith(".conf"):
        raise failed("give the file a name that ends in .conf, which OpenROS keeps private")
    return name


def dude_export(values, rows):
    import openros_dude as dude
    import openros_winbox_shell_files as shelf
    name = dude_file(values)
    allowed(management_owner())
    shelf.save(name, dude.dump())
    return Answer(values, ("status",), {"status": "export done"})


def dude_import(values, rows):
    import openros_dude as dude
    import openros_winbox_shell_files as shelf
    from openros_safemode import consistent
    data = shelf.load(dude_file(values))
    with consistent():
        allowed(management_owner())
        dude.restore(data)
    return Answer(values, ("status",), {"status": "import done"})


def management_owner():
    """The store whose engine tells who may change the router."""
    from openros_engine import live
    return live().stores["dude"]


# ---- LTE ----

LTE = {"current-cellid": "current-cell-id", "phy-cellid": "phy-cell-id", "ecio": "ec-io"}
STATUS = ("pin-status", "registration-status", "functionality", "manufacturer", "model", "revision", "current-operator", "data-class", "roaming",
          "lac", "current-cellid", "enb-id", "sector-id", "phy-cellid", "primary-band", "earfcn", "psc", "session-uptime", "rssi", "rsrp",
          "rsrq", "sinr", "rscp", "ecio", "nr-rsrp", "nr-rsrq", "nr-sinr", "frame-error-rate", "status")


def lte_monitor(values, rows):
    for row in rows:
        management().change("interface/lte", "set", {".id": row["_key"], "refresh": "yes"})
    found = {str(row[".id"]): row for row in management().rows_for("interface/lte")}
    return [{".id": row[".id"], **{name: str(found[row["_key"]][LTE.get(name, name)]) for name in STATUS
                                   if found.get(row["_key"], {}).get(LTE.get(name, name)) not in (None, "")}} for row in rows]


def cells(values, rows):
    one(rows)
    if "max-age" in values:
        raise unsupported("max-age", values["max-age"])

    def read():
        management().change("interface/lte-cell-monitor", "refresh", {})
        return [{**row, "phy-cellid": row.get("phy-cell-id")} for row in management().rows_for("interface/lte-cell-monitor")]
    return Listing(values, ("phy-cellid", "band", "psc", "earfcn", "rsrp", "rsrq", "rssi", "sinr", "rscp", "age"), read)


def scan(values, rows):
    one(rows)

    def read():
        # The modem answers with every network at once, which takes it up to some minutes.
        management().change("interface/lte-scanner", "refresh", {})
        return management().rows_for("interface/lte-scanner")
    return Listing({**values, "once": "yes"}, ("operator", "mcc-mnc", "access-technology", "rssi", "rsrp", "rsrq"), read)


def modem(values):
    if not values.get("interface"):
        raise missing("interface")
    name = values.pop("interface")
    if name not in {row["name"] for row in management().rows_for("interface/lte")}:
        raise EngineError("input does not match any value of interface")


def esim_id(values, rows):
    modem(values)
    return Answer(values, ("eid",), {"eid": str(management().change("interface/lte/esim", "refresh", {})["eid"])})


def notifications(values, rows):
    modem(values)
    raise failed("OpenROS does not send the notifications of an eSIM yet")


def provision(values, rows):
    modem(values)
    code = values.pop("activation-code", "")
    server, matching = values.pop("sm-dp-plus", ""), values.pop("matching-id", "")
    if not code and not server:
        raise missing("activation-code")
    if code and (server or matching):
        raise failed("give an activation code, or the server and the matching ID")
    card = management().change("interface/lte/esim", "refresh", {})
    made = management().change("interface/lte/esim", "provision", {
        "expected-eid": card["eid"], "activation-code": code or f"LPA:1${server}${matching}", "accept-charges": "yes"})
    return Answer(values, ("iccid", "name", "spn", "status"), {
        "iccid": str(made.get("iccid") or ""), "name": str(made.get("profile-name") or ""), "spn": str(made.get("spn") or ""), "status": "installed"})


# ---- Bluetooth ----

def thousandths(value):
    """A value in thousandths as the reference writes it: 2.828, 3, -13.058."""
    sign, value = "-" if value < 0 else "", abs(value)
    return f"{sign}{value // 1000}" + (f".{value % 1000:03}".rstrip("0") if value % 1000 else "")


def thousands(value):
    """The number a script gets for it."""
    whole_part, _, rest = value.lstrip("-").partition(".")
    number = int(whole_part) * 1000 + int(f"{rest:0<3}")
    return -number if value.startswith("-") else number


UNITS = {"rssi-at-1m": "dBm", "battery-voltage": "V", "temperature": "C", "acc-x": "g", "acc-y": "g", "acc-z": "g", "uptime": "s", "battery": "%"}
PRECISE = ("battery-voltage", "temperature", "acc-x", "acc-y", "acc-z")


def beacon(data):
    """What the first beacon in an advertisement tells, as REST and the API give it."""
    import openros_iot_bluetooth as bluetooth
    details = bluetooth._details({"rssi-dbm": "", "pdu-type": "", "time": "", "advertisement-hex": data.hex()})
    kinds = [kind.lower() for kind in details["beacon-types"].split(",") if kind not in ("", "battery")]
    if not kinds:
        if any(kind == 0x16 and part[:3] == b"\xaa\xfe\x10" for kind, part in bluetooth._fields(data)):
            return {"type": "eddystone-url"}
        raise failed("no known beacon in this data")
    kind = kinds[0]
    if kind == "ibeacon":
        return {"type": kind, **{key: details[key] for key in ("uuid", "major", "minor", "rssi-at-1m")}}
    if kind == "eddystone-uid":
        return {"type": kind, "rssi-at-1m": details["rssi-at-0m"], "namespace": details["namespace"], "instance": details["instance"]}
    warmth = {"temperature": thousandths(int(details["temperature"] * 1000))} if "temperature" in details else {}
    if kind == "eddystone-tlm":
        return {"type": kind, "version": details["version"], "battery-voltage": thousandths(details.get("battery-voltage", 0)), **warmth,
                "packet-count": details["advertisements"], "uptime": thousandths(round(details["uptime"] * 1000))}
    found = {"type": kind, "version": details["version"], "encrypted": "true" if details["encrypted"] else "false"}
    if details["encrypted"] or "uptime" not in details:
        return found
    # A tag sends its acceleration in m/s2, in steps of 1/256. The reference tells it in g, in steps of the same size.
    return {**found, **{key: thousandths(int(int(details[key] * 256 / 9.8) * 1000 / 256)) for key in ("acc-x", "acc-y", "acc-z") if key in details}, **warmth,
            "uptime": details["uptime"], "flags": details["trigger"], **({"battery": details["battery"]} if "battery" in details else {})}


class Beacon(Answer):
    def __init__(self, values, row):
        super().__init__(values, tuple(row), row)

    def written(self, key, value):
        if key == "flags":
            return value.replace(",", "\n")
        if key == "encrypted":
            return "yes" if value == "true" else "no"
        return value + UNITS.get(key, "")

    def value(self, rows):
        found, row = super().value(rows), self.told
        for key in found.keys() & {*PRECISE}:
            found[key] = thousands(row[key])
        if "uptime" in found and row["type"] == "eddystone-tlm":
            # This kind of beacon counts tenths of a second.
            found["uptime"] = thousands(row["uptime"]) // 100
        if "flags" in found:
            found["flags"] = row["flags"].split(",") if row["flags"] else ""
        if "encrypted" in found:
            found["encrypted"] = row["encrypted"] == "true"
        return found


def decode(values, rows):
    data = values.pop("data", "")
    if not data:
        raise failed("give the data of an advertisement")
    if "key" in values:
        raise unsupported("key", values["key"])
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}){1,255}", data):
        raise failed("the data is not hexadecimal")
    return Beacon(values, beacon(bytes.fromhex(data)))


def connect(values, rows):
    if not any(row.get("disabled") is not True for row in management().rows_for("iot/bluetooth/scanners")):
        raise failed("no scanner is active")
    raise failed("OpenROS listens to Bluetooth devices, it does not connect to them yet")


UNCONNECTED = refuse("there is no connection")


# ---- Modbus ----

def registers(values, rows):
    """Registers of another gateway or device on the network."""
    import openros_iot_modbus as modbus
    if not values.get("ip"):
        raise missing("ip")
    try:
        address = str(ipaddress.IPv4Address(values["ip"]))
    except ValueError:
        raise EngineError("invalid value for argument ip") from None
    given = {key: whole(values, key, low, high) for key, (low, high) in {
        "port": (1, 65535), "slave-id": (0, 255), "reg-addr": (0, 65535), "num-regs": (1, 125)}.items()}
    wait = period(values, "timeout", 10, 10000) or 10**9
    try:
        found = modbus.query(address, int(given["port"] or 502), int(given["slave-id"] or 1), int(given["reg-addr"] or 0),
                             int(given["num-regs"] or 1), wait / 10**9)
    except TimeoutError:
        raise failed("Timeout") from None
    except (OSError, EOFError):
        raise failed("could not connect") from None
    except ValueError as exc:
        raise failed(str(exc)) from None
    return [{"values": ",".join(map(str, found))}]


def transceive(values, rows):
    import openros_iot as iot
    unit, function = whole(values, "address", 1, 247), whole(values, "function", 1, 127)
    data, numbers = values.get("data", ""), values.get("values", "")
    known(values, "address", "function", "data", "values", "as-value")
    if bool(data) == bool(numbers):
        raise failed("give data or values")
    if numbers:
        words = numbers.split(",")
        if not all(re.fullmatch(r"[0-9]{1,5}", word) and int(word) < 65536 for word in words):
            raise EngineError("invalid value for argument values")
        data = "".join(f"{int(word):04x}" for word in words)
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}){1,252}", data):
        raise EngineError("invalid value for argument data")
    allowed(management_owner())
    try:
        reply = iot.transceive(int(unit or 1), int(function or 3), bytes.fromhex(data))
    except TimeoutError:
        raise failed("Timeout") from None
    except (OSError, ValueError) as exc:
        raise failed(str(exc)) from None
    row = {"address": unit or "1", "function": function or "3", "data": reply.hex()}
    return Answer({key: value for key, value in values.items() if key == "as-value"}, ("address", "function", "data"), row)


# ---- MQTT ----

class Messages(Listing):
    """The messages that came, and each new one as it comes."""

    def __init__(self, values):
        self.held, self.sent = [], 0
        super().__init__(values, ("time", "broker", "topic", "data"), self.news)

    def news(self):
        seen = {ident for ident, _ in self.held}
        for row in management().rows_for("iot/mqtt/subscriptions/data"):
            if row[".id"] not in seen:
                self.held.append((row[".id"], {**row, "time": stamp(row.get("time"))}))
        del self.held[:-256]
        return [row for _, row in self.held]

    def rows(self, alive):
        # An interface gets a message once, and not again with every listing.
        sent, names = set(), self.names()
        for found in self.found(alive):
            for (ident, _), row in zip(self.held, found):
                if ident not in sent:
                    sent.add(ident)
                    yield {key: value for key, value in row.items() if key in names}


GOING_ON = tuple(sorted(GOING))
COMMANDS = {
    "app": {"setup": (refuse("OpenROS asks nothing for an app. Its settings are in /app settings"), (), ())},
    "container": {"run": (run, ("number", "detach", "interactive", "tty")), "save": (save, ("number", "commit")),
                  "update": (refuse("OpenROS does not download images. Load an archive with repull file=", True), ("number",))},
    "file/sync": {"monitor": watched(sync_monitor)},
    "dude": {"export-db": (dude_export, ("backup-file",), (*GOING_ON, "backup-file")),
             "import-db": (dude_import, ("backup-file",), (*GOING_ON, "backup-file")),
             "vacuum-db": (refuse("OpenROS keeps the Dude in a file of settings, which needs no vacuum"), (), GOING_ON)},
    "interface/lte": {
        "monitor": watched(lte_monitor), "cell-monitor": (cells, ("number",)), "scan": (scan, ("number",)),
        "at-chat": (refuse("OpenROS talks to a modem over MBIM, which has no AT commands", True), ("number", "input")),
        "firmware-upgrade": (refuse("OpenROS takes no firmware from the maker of a modem", True), ("number",)),
        "show-capabilities": (refuse("OpenROS lists what a modem reports in /interface lte monitor", True), ("number",))},
    "interface/lte/esim": {"esim-id": (esim_id, ("interface",)), "provision": (provision, ("interface",)),
                           "send-notifications": (notifications, ("interface",))},
    "iot/bluetooth": {"decode-ad": (decode, ())},
    "iot/bluetooth/connections": {"connect": (connect, ("pdev",)), **{
        verb: (UNCONNECTED, ("pdev",)) for verb in ("disconnect", "read", "subscribe", "unsubscribe", "write", "write-no-resp")}},
    "iot/bluetooth/connections/async-data": {"clear": (lambda values, rows: None, ())},
    "iot/lora": {"send": (refuse("OpenROS passes on what gateways send. It has no radio of its own to send with"), ())},
    "iot/modbus": {"read-holding-registers": watched(registers, "ip"), "transceive": (transceive, ())},
    "iot/mqtt/subscriptions": {"monitor-data": (lambda values, rows: Messages(values), (), GOING_ON)},
}
