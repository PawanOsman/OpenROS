# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The commands of the Tools menu on the console and for REST and the API: ping, traceroute, torch and the like.

The windows of the same tools do the work, each in a thread of its own. What stands here reads the arguments, and
lays out what the work found the way the reference does."""
import re
import sys
import time

from openros_engine import SESSION_DEVICE, EngineError, bitrate, clock, compact, live as engine, named, screen, session_names, typed
from openros_script import ItemId, Running, nanoseconds

# Rows a console shows before it repeats the head of the table.
PAGE = 20
TRUE, FALSE = ("yes", "true"), ("no", "false")


# ---- arguments ----
def missing(*names):
    return EngineError(f"missing value(s) of argument(s) {' '.join(names)}")


def failed(text):
    return EngineError("failure: " + text)


def whole(values, key, low, high):
    """An argument that is a whole number, as text for the work. None without it."""
    value = values.get(key)
    if value is None:
        return None
    if not re.fullmatch(r"[0-9]{1,19}", value):
        raise EngineError(f"invalid value {value} for {key}, an integer required")
    if not low <= int(value) <= high:
        raise EngineError(f"value of {key} out of range ({low}..{high})")
    return str(int(value))


def period(values, key, low, high):
    """An argument that is a time, in nanoseconds. low and high in milliseconds."""
    value = values.get(key)
    if value is None:
        return None
    try:
        found = nanoseconds(value)
    except ValueError:
        raise EngineError(f"invalid time value for argument {key}") from None
    if not low * 10**6 <= found <= high * 10**6:
        raise EngineError(f"value of {key} is out of range ({clock(low * 10**6)} .. {clock(high * 10**6)})")
    return found


def truth(values, key):
    """An argument that is yes or no, or a word that stands alone."""
    value = values.get(key, "no")
    if value not in TRUE + FALSE + ("",):
        raise EngineError(f"invalid value of {key}, must be yes or no")
    return value not in FALSE


def choice(values, key, words, default=None):
    if key not in values:
        return default
    found = named(values[key], words)
    if found is None:
        raise EngineError(f"input does not match any value of {key}")
    return found


def link(values, key="interface"):
    """An interface that exists."""
    from openros_ppp_names import Unusable
    from openros_tools_live import device
    if key not in values:
        return ""
    try:
        return device(values[key])[0]
    except Unusable as exc:
        raise failed(str(exc)) from None
    except ValueError:
        raise EngineError(f"input does not match any value of {key}") from None


def target(values, names=True):
    """The address a command goes to, with its interface or VRF, the way the work takes it."""
    from openros_tools_live import target as find
    if not values.get("address"):
        raise missing("address")
    through = link(values)
    vrf = values.get("vrf", "main")
    if vrf not in ("", "main"):
        try:
            through = link({"vrf": vrf}, "vrf")
        except EngineError:
            raise EngineError("input does not match any value of vrf") from None
    try:
        address, inside = find(values["address"], names=names)
    except ValueError as exc:
        raise failed("resolve failed" if "resolved" in str(exc) else str(exc)) from None
    through = through or inside
    return address, f"{address}%{through}" if through else str(address)


def source(values, address):
    """The address a probe starts from. The reference passes over one of the other family."""
    import ipaddress
    try:
        found = ipaddress.ip_address(values.get("src-address") or "0.0.0.0")
    except ValueError:
        raise EngineError("invalid value for argument src-address") from None
    return "" if found.is_unspecified or found.version != address.version else str(found)


def chosen(values, columns):
    """The columns proplist asks for, or all of them."""
    if "proplist" not in values:
        return columns
    asked = [named(name, columns) for name in values["proplist"].split(",")]
    if None in asked:
        raise EngineError("input does not match any value of value-name")
    return [name for name in columns if name in asked]


# ---- text ----
def tenth(value):
    """Milliseconds with one decimal, which a whole number leaves out."""
    value = round(value, 1)
    return str(int(value)) if value == int(value) else str(value)


def tenths(value):
    """A share or a time for a script, which reads whole tenths."""
    return round(float(value) * 10)


def table(rows, columns, numbered=False, flags=()):
    """A table of texts, laid out like a listing of the engine. Every line is as long as the longest."""
    spec = {"props": {key: {"k": "str"} for key in columns}, "flags": [{"f": [list(flag)]} for flag in flags], "gap": 2}
    rows = [{**row, "_n": at if numbered else None} for at, row in enumerate(rows)]
    lines = engine().brief(spec, rows, columns, False).split("\n")
    head = next((at for at in range(len(lines) - 1, -1, -1) if lines[at].startswith(("Columns:", "        "))), -1) + 1
    width = max(map(len, lines[head:]), default=0)
    return "\n".join(lines[:head] + [line.ljust(width) for line in lines[head:]])


class Tool(Running):
    """A command that the work of a window does. start() turns the arguments into those of the work."""
    columns, numbered, single = (), False, False
    # What a script gets where it is no number and not the text of a listing: {name: function(text)}.
    KINDS = {}
    # The work puts what it has in its rows once more when it is stopped, for a run shorter than a second.
    closes = False

    def __init__(self, values):
        self.values, self.section = values, 0
        self.attrs = {key: value for key, value in self.start(values).items() if value is not None}
        self.lasts = period(values, "duration", 0, 3600 * 24 * 365 * 1000)

    def start(self, values):
        raise NotImplementedError

    def work(self, task):
        raise NotImplementedError

    def updates(self, alive, pause=0.05):
        """Do the work, and yield what it has every now and then until it ends or its time is over."""
        # Loading this takes a while the first time, which is not to count.
        import openros_winbox_tools_windows as _
        from openros_winbox_forms import Task
        until = None if self.lasts is None else time.monotonic() + self.lasts / 10**9
        task = Task({}, self.attrs, self.work)
        try:
            while alive() and (until is None or time.monotonic() < until):
                done = task.done
                yield task
                if done:
                    if task.error:
                        raise failed(task.error)
                    return
                task.stopped.wait(pause)
            if self.closes and alive():
                task.stop()
                task.thread.join(1)
                yield task
        finally:
            task.stop()

    def found(self, alive):
        """Yield the rows of the interfaces, a list of them for every time the work has something new."""
        raise NotImplementedError

    def rows(self, alive):
        names = self.names()
        for found in self.found(alive):
            for row in found:
                yield {key: value for key, value in row.items() if key in names or "proplist" not in self.values}

    def names(self):
        return {*chosen(self.values, self.columns), ".section"}

    def text(self, rows, columns):
        """What a console shows of one update."""
        return table(rows, columns, self.numbered)

    def show(self, put, alive):
        columns, last, height, late = chosen(self.values, self.columns), [], 0, None
        silent, pause = "as-value" in self.values, period(self.values, "freeze-frame-interval", 10, 3600 * 1000) or 0
        due = 0
        # A terminal gets each table in the place of the one before.
        again = put is print and sys.stdout.isatty()
        try:
            for last in self.found(alive):
                if silent:
                    continue
                late = self.text(last, columns) + "\n"
                if time.monotonic() >= due:
                    due = time.monotonic() + pause / 10**9
                    put((f"\x1b[{height}A\x1b[J" if again and height else "") + late)
                    height, late = late.count("\n") + 1, None
        except KeyboardInterrupt:
            pass
        finally:
            if late:
                put((f"\x1b[{height}A\x1b[J" if again and height else "") + late)
        return self.value(last) if silent else None

    def value(self, rows):
        """What as-value answers."""
        names = [*chosen(self.values, self.columns), *(key for key in self.KINDS if key in self.names() and key not in self.columns)]
        return self.alone([{".id": ItemId(f"*{self.number(at, row):X}"), **{key: self.typed(key, row[key]) for key in sorted(names) if key in row}}
                           for at, row in enumerate(rows, 1)])

    @staticmethod
    def alone(rows):
        """One row is the answer itself, not a list with a row in it."""
        return rows[0] if len(rows) == 1 else rows

    def number(self, at, row):
        return at

    def typed(self, key, value):
        if key in self.KINDS:
            return self.KINDS[key](value)
        return typed({"k": "num"}, value) if re.fullmatch(r"-?[0-9]{1,18}", value) else value


# ---- ping ----
TOO_LARGE = "packet too large and cannot be fragmented"


class Ping(Tool):
    columns = ("seq", "host", "size", "ttl", "time", "status")
    KINDS = {"time": lambda value: clock(nanoseconds(value))}
    WIDTHS = {"seq": -5, "host": 39, "size": -5, "ttl": -3, "time": 10, "status": 12}
    UNKNOWN = ("no route to host", "could not make socket")

    def start(self, values):
        near = {key: truth(values, key) for key in ("arp-ping", "nd-ping")}
        for key, title in (("arp-ping", "arp"), ("nd-ping", "ND")):
            if near[key] and not values.get("interface"):
                raise failed(f"interface needs to be specified for {title} ping")
        limit, size = whole(values, "count", 0, 2**32 - 1), whole(values, "size", 28, 65535)
        pause = period(values, "interval", 10, 5000)
        rest = {key: whole(values, key, *span) for key, span in (("ttl", (1, 255)), ("dscp", (0, 63)))}
        self.address, where = target(values)
        self.source = source(values, self.address)
        return {"address": where, "count": None if limit == "0" else limit, "size": size,
                "interval": pause and str(pause // 10**6), "src-address": self.source or None, **rest,
                **{key: "true" for key, on in near.items() if on},
                "do-not-fragment": "true" if truth(values, "do-not-fragment") else None}

    def work(self, task):
        from openros_winbox_tools_windows import _ping
        _ping(task)

    def found(self, alive):
        """One row for every answer, with the sums so far."""
        times, sent, shown = [], 0, 0
        try:
            for task in self.updates(alive):
                for number in sorted(key for key in list(task.rows) if key >= shown):
                    shown, sent, found = number + 1, sent + 1, task.rows[number]
                    row = {"seq": str(found["seq"])}
                    status = found.get("status") or ""
                    if status not in (*self.UNKNOWN, TOO_LARGE):
                        row["host"] = found.get("mac") or found["host"]
                    if found.get("size"):
                        row.update(size=str(found["size"]), ttl=str(found["ttl"]))
                    if not status:
                        times.append(round(found["time"] * 1000))
                        row["time"] = compact(times[-1] * 1000)
                        if self.address.version == 6:
                            status = "echo reply"
                    if status:
                        row["status"] = status
                    yield [{**row, **self.sums(sent, times)}]
        except EngineError as exc:
            if "is not an address of this router" not in str(exc):
                raise
            # The reference counts this as a request that got lost.
            for number in range(int(self.attrs.get("count", 1))):
                yield [{"seq": str(number), "status": self.UNKNOWN[1], **self.sums(number + 1, [])}]

    @staticmethod
    def sums(sent, times):
        row = {"sent": str(sent), "received": str(len(times)), "packet-loss": str(100 - 100 * len(times) // sent)}
        if times:
            row.update({"min-rtt": min(times), "avg-rtt": sum(times) // len(times), "max-rtt": max(times)})
        return {key: value if isinstance(value, str) else compact(value * 1000) for key, value in row.items()}

    def names(self):
        columns = chosen(self.values, self.columns)
        return set(columns)

    def line(self, columns, cells):
        """One line with a fixed place for every column. The last one has the rest of the line."""
        parts, used = [], 0
        for key in columns:
            width, value = self.WIDTHS[key], cells.get(key, "")
            if key == "status":
                if not value:
                    break
                width = max(12, 79 - used) if value == "STATUS" or len(columns) < len(self.columns) else 12
                value = value if len(value) <= width else value[:width - 3] + "..."
            parts.append(value.rjust(-width) if width < 0 else value.ljust(width))
            used += abs(width) + 1
        return " ".join(parts)

    def summary(self, row):
        words = [f"{key}={row[key]}" + ("%" if key == "packet-loss" else "")
                 for key in ("sent", "received", "packet-loss", "min-rtt", "avg-rtt", "max-rtt") if key in row]
        lines, line = [], "   "
        for word in words:
            if len(line) + len(word) + 2 > screen() - 2 and line.strip():
                lines.append(line + " ")
                line = "  "
            line += " " + word
        return "\n".join([*lines, line + " "])

    def show(self, put, alive):
        columns, count, last, kept = chosen(self.values, self.columns), 0, None, []
        silent, whole_table = "as-value" in self.values, "proplist" not in self.values
        try:
            for (row,) in self.found(alive):
                if silent:
                    kept = [*kept[-999:], row]
                else:
                    if count % PAGE == 0:
                        if last and whole_table:
                            put(self.summary(last))
                        put(self.line(columns, {key: key.upper() for key in columns}))
                    put(self.line(columns, row))
                count, last = count + 1, row
        except KeyboardInterrupt:
            pass
        if silent:
            return self.alone([{".id": ItemId(f"*{at:X}"), **{key: self.typed(key, row[key]) for key in sorted(columns) if key in row}}
                               for at, row in enumerate(kept)])
        if last:
            put((self.summary(last) if whole_table else "") + "\n" * whole_table)
        return int(last["received"]) if last else 0


# ---- traceroute ----
class Traceroute(Tool):
    columns, numbered = ("address", "loss", "sent", "last", "avg", "best", "worst", "std-dev", "status"), True
    # A probe without an answer has the largest number there is.
    KINDS = {**dict.fromkeys(("loss", "avg", "best", "worst", "std-dev"), tenths),
             "last": lambda value: 2**32 - 1 if value == "timeout" else tenths(value),
             "address": lambda value: value.split(",") if value else []}

    def start(self, values):
        rest = {key: whole(values, key, *span) for key, span in (
            ("count", (0, 2**32 - 1)), ("size", (28, 65535)), ("max-hops", (1, 255)), ("port", (0, 65535)), ("dscp", (0, 63)))}
        wait = period(values, "timeout", 20, 3000)
        protocol, self.names_wanted = choice(values, "protocol", ("icmp", "udp"), "icmp"), truth(values, "use-dns")
        self.address, where = target(values)
        self.limit = int(rest["max-hops"] or 255)
        return {**rest, "address": where, "count": None if rest["count"] == "0" else rest["count"], "protocol": protocol,
                "timeout": wait and str(wait // 10**6), "src-address": source(values, self.address) or None,
                "max-hops": str(self.limit), "use-dns": "true" if self.names_wanted else None}

    def work(self, task):
        from openros_winbox_tools_windows import _traceroute
        _traceroute(task)

    def found(self, alive):
        before, calm = None, 0
        for task in self.updates(alive):
            rows = [self.row(ttl, task.rows[ttl]) for ttl in sorted(dict(task.rows))]
            # Answers come one by one. The table follows when nothing changed for a moment, or a second has passed.
            if rows != before:
                before, calm = rows, time.monotonic()
                fresh = True
            elif rows and fresh and (task.done or time.monotonic() - calm > 0.25):
                fresh = False
                yield self.numbered_rows(rows)
        if before and fresh:
            yield self.numbered_rows(before)

    def numbered_rows(self, rows):
        self.section += 1
        return [{**row, ".section": str(self.section - 1)} for row in rows]

    def row(self, ttl, found):
        hosts = ",".join(host.removeprefix("::ffff:") for host in found["host"].split(","))
        last = found["last"]
        row = {"address": hosts, "loss": str(round(found["loss"])), "sent": str(found["sent"]),
               "last": last if last == "timeout" else tenth(last or 0)}
        if "avg" in found:
            row.update(avg=tenth(found["avg"]), best=tenth(found["best"]), worst=tenth(found["worst"]))
            row["std-dev"] = tenth(found["deviation"])
        # A probe that could not leave is a lost one like any other.
        row["status"] = "" if found.get("status") == "no route to host" else found.get("status") or ""
        if ttl == self.limit and str(self.address) not in hosts:
            row["error"] = "Too many hops"
        return row

    def text(self, rows, columns):
        return table([{**row, "loss": row["loss"] + "%", "last": row["last"] + "ms" * (row["last"] != "timeout")} for row in rows],
                     columns, True)


class Turns(Tool):
    """A tool whose work puts a new table in the place of the old one now and then. Where waits is set the first table is
    there at once, and is empty. pace: the least number of seconds between two tables."""
    waits, pace = True, 0

    def found(self, alive):
        seen, due = None, time.monotonic() + self.pace
        if self.waits:
            yield self.lined(self.listed({}))
        for task in self.updates(alive):
            rows = task.rows
            if seen is None and not rows:
                seen = rows
            if rows is not seen and time.monotonic() >= due:
                seen, due = rows, due + self.pace
                yield self.lined(self.listed(dict(rows)))

    def lined(self, rows):
        self.section += 1
        return [{**row, ".section": str(self.section - 1)} for row in rows]

    def listed(self, rows):
        raise NotImplementedError


# ---- torch ----
ETHERTYPES = {"802.2": 4, "arp": 0x806, "capsman": 0x88BB, "dot1x": 0x888E, "homeplug-av": 0x88E1, "ip": 0x800, "ipv6": 0x86DD,
              "ipx": 0x8137, "lacp": 0x8809, "lldp": 0x88CC, "loop-protect": 0x9003, "macsec": 0x88E5, "mpls-multicast": 0x8848,
              "mpls-unicast": 0x8847, "mvrp": 0x88F5, "packing-compr": 0x9001, "packing-simple": 0x9000, "pppoe": 0x8864,
              "pppoe-discovery": 0x8863, "rarp": 0x8035, "romon": 0x88BF, "service-vlan": 0x88A8, "vlan": 0x8100}


def protocols():
    from openros_firewall_rules import PROTOCOLS, PROTOCOLS6
    return {**PROTOCOLS, **PROTOCOLS6}


def service(number):
    """A port with its name, where it has one: 161 (snmp)."""
    from openros_tools_sniffer import SERVICES
    name = next((name for name, port in SERVICES.items() if port == number and name not in UNNAMED), None)
    return f"{number} ({name})" if name else str(number)


# Ports of this system that the reference lists without a name.
UNNAMED = ("api", "api-ssl")


def word_of(names, number):
    return next((name for name, value in names.items() if value == number), None)


def entry(key, value, names, highest):
    """One entry of a filter as a number, for the sniffer. It may be inverted."""
    from openros_tools_sniffer import SERVICES
    inverted, text = value.startswith("!"), value.removeprefix("!")
    found = named(text, names) if names else None
    number = names[found] if found else int(text, 0) if re.fullmatch(r"[0-9]{1,10}|0x[0-9A-Fa-f]{1,4}", text) else None
    if number is None and names is SERVICES:
        import socket
        try:
            number = socket.getservbyname(text)
        except OSError:
            pass
    if number is None:
        raise EngineError(f"input does not match any value of {key}")
    if number > highest:
        raise EngineError(f"value of {key} out of range (0..{highest})")
    return "!" * inverted + str(number)


def network(key, value, version):
    """An address with its mask. It may be inverted."""
    import ipaddress
    try:
        net = ipaddress.ip_network(value.removeprefix("!"), strict=False)
        if net.version != version:
            raise ValueError
    except ValueError:
        raise EngineError(f"invalid value for argument {key}") from None
    return "!" * value.startswith("!") + str(net)


class Torch(Turns):
    columns = ("cpu", "mac-protocol", "vlan-id", "ip-protocol", "dscp", "src-address", "src-port", "dst-address", "dst-port",
               "tx", "rx", "tx-packets", "rx-packets")
    ASKED = ("cpu", "vlan-id")
    KINDS = {"src-port": str, "dst-port": str}

    def start(self, values):
        from openros_tools_sniffer import SERVICES
        if "interface" not in values:
            raise missing("interface")
        attrs, self.link = {}, link(values)
        for key, names, highest in (("mac-protocol", ETHERTYPES, 65535), ("ip-protocol", protocols(), 255),
                                    ("port", SERVICES, 65535), ("vlan-id", {}, 4095), ("dscp", {}, 63), ("cpu", {}, 1023)):
            if values.get(key, "any") != "any":
                attrs[{"vlan-id": "vlan"}.get(key, key)] = entry(key, values[key], names, highest)
        for side in ("src", "dst"):
            for key, version, base in ((f"{side}-address", 4, f"{side}-ip-address"),
                                       (f"{side}-address6", 6, f"{side}-ipv6-address")):
                value = values.get(key)
                if value is None:
                    continue
                if "/" not in value:
                    raise EngineError(f"value of {key} must contain '/'")
                value = network(key, value, version)
                if not value.endswith("/0") or value.startswith("!"):
                    attrs[base] = value
        self.columns = tuple(key for key in self.columns if key not in self.ASKED or key in values)
        return attrs

    def work(self, task):
        from openros_tools_sniffer import torch
        for rows in torch(self.link, dict(task.attrs), task.stopped, by_cpu="cpu" in self.values):
            task.rows = dict(rows)

    def listed(self, rows):
        names, inner = {number: name for name, number in ETHERTYPES.items()}, {}
        for name, number in protocols().items():
            inner.setdefault(number, name)
        order, result = ("cpu", "protocol", "vlan", "ip-protocol", "dscp", "src-address", "src-port", "dst-address", "dst-port"), []
        for row in sorted(rows.values(), key=lambda row: [rank(row.get(key)) for key in order]):
            kind = row.get("protocol") or 0
            shown = {"cpu": row.get("cpu"), "mac-protocol": names.get(kind) or f"0x{kind:04x}", "vlan-id": row.get("vlan"),
                     "ip-protocol": inner.get(row.get("ip-protocol"), row.get("ip-protocol")), "dscp": row.get("dscp"),
                     **{key: row.get(key) for key in ("src-address", "dst-address", "tx", "rx", "tx-packets", "rx-packets")},
                     **{key: service(row[key]) for key in ("src-port", "dst-port") if row.get(key) is not None}}
            result.append({key: str(shown[key]) for key in self.columns if shown.get(key) is not None})
        return result

    def text(self, rows, columns):
        return table([{**row, **{key: bitrate(int(row[key])) for key in ("tx", "rx")}} for row in rows], columns)


def rank(value):
    """What a column sorts by: numbers and addresses by their value, nothing first."""
    import ipaddress
    if value is None:
        return (0, 0)
    if isinstance(value, int):
        return (1, value)
    address = ipaddress.ip_address(value)
    return (address.version, int(address))


# ---- profile ----
class Profile(Turns):
    columns, waits = ("name", "cpu", "usage"), False
    KINDS = {"usage": tenths}

    def start(self, values):
        from openros_tools_live import processors
        cpu = values.get("cpu", "total")
        cpu = named(cpu, ("total", "all")) or cpu
        if cpu not in ("total", "all") and (not cpu.isdecimal() or int(cpu) not in processors()):
            raise EngineError("input does not match any value of cpu")
        if cpu == "total":
            self.columns = ("name", "usage")
        return {"cpu": cpu}

    def work(self, task):
        from openros_winbox_tools_windows import _profile
        _profile(task)

    def listed(self, rows):
        """Every program with its share, and the sum of a processor after its programs."""
        each = "cpu" in self.columns
        order = sorted(rows.items(), key=lambda item: (item[1].get("cpu", item[0]) if each else 0, "cpu" not in item[1],
                                                       -item[1]["usage"]))
        return [{"name": row["name"], **({"cpu": str(row["cpu"])} if "cpu" in row and "cpu" in self.columns else {}),
                 "usage": tenth(round(2 * row["usage"]) / 2)} for _, row in order]

    def found(self, alive):
        rows = None
        for rows in super().found(alive):
            yield rows
        if rows is None and self.columns == ("name", "usage"):
            # It ended before the first second was over.
            yield self.lined([{"name": "total", "usage": "0"}])

    def number(self, at, row):
        return 2**32 - 2 if row["name"] == "total" else at

    def text(self, rows, columns):
        return table([{**row, "usage": row["usage"] + "%"} for row in rows], columns)


# ---- scans ----
def broadcast(values):
    """The interface of a scan, which has to be one with hardware addresses."""
    from openros_tools_live import hardware
    name = link(values)
    if name:
        try:
            hardware(name)
        except ValueError:
            raise EngineError("input does not match any value of interface") from None
    return name


class AddressScan(Turns):
    columns, waits, pace = ("address", "mac-address", "time", "dns", "snmp", "netbios"), False, 1
    KINDS = {"address": lambda value: typed({"k": "ip"}, value), "dhcp": lambda value: value == "true"}

    def start(self, values):
        import socket
        from openros_tools_live import addresses, route
        from openros_winbox_forms import bounds
        name, wanted = broadcast(values), values.get("address-range")
        if wanted:
            try:
                first, last = bounds(wanted)
            except ValueError:
                raise EngineError("value of address-range expects range of ip addresses") from None
            if not 0 <= int(last) - int(first) < 65536:
                raise failed("a scan covers at most 65536 addresses")
        else:
            name = name or next((own for _, own in socket.if_nameindex() if own != "lo" and addresses(own)), "")
            if not name or not addresses(name):
                raise failed("address-range or an interface with an address is needed")
        if wanted and not name:
            try:
                name = route(bounds(wanted)[0])
            except ValueError as exc:
                raise failed(str(exc)) from None
        return {"interface": name, "address-range": wanted}

    def work(self, task):
        from openros_winbox_tools_windows import _scan
        _scan(task)

    def listed(self, rows):
        found = []
        for _, row in sorted(rows.items()):
            shown = {"address": row["address"], "mac-address": (row.get("mac-address") or "").upper() or None,
                     "time": str(row["time"]), **{key: row.get(key) or "" for key in ("dns", "snmp", "netbios")}}
            shown["dhcp"] = "true" if row.get("dhcp") else None
            found.append({key: value for key, value in shown.items() if value is not None})
        return found

    def names(self):
        return super().names() | {"dhcp"}

    def value(self, rows):
        return super().value([{"dhcp": "false", **row} for row in rows])

    def text(self, rows, columns):
        return table([{**{key: value for key, value in row.items() if value}, "time": row["time"] + "ms"} for row in rows],
                     columns, flags=(("D", "dhcp"),))


class MacScan(Turns):
    """The devices that sent something on an interface while the scan runs."""
    columns, waits, closes = ("mac-address", "address", "age"), True, True
    KINDS = {"address": lambda value: typed({"k": "ip"}, value)}

    def start(self, values):
        if "interface" not in values:
            raise missing("interface")
        self.link = "" if values["interface"] == "all" else broadcast(values)
        return {}

    def work(self, task):
        import ipaddress
        from openros_tools_sniffer import capture, fields
        seen, due = {}, time.monotonic() + 1

        def tell():
            now = time.monotonic()
            task.rows = {mac: {"address": row["address"], "age": int(now - row["at"])} for mac, row in seen.items()}

        with capture([self.link] if self.link else [], 128) as frames:
            while not task.stopped.is_set():
                for frame in frames(0.2):
                    row, mac = fields(frame), frame.data[6:12]
                    if frame.sent or len(mac) < 6 or not any(mac) or mac[0] & 1 or len(seen) >= 4096 and mac not in seen:
                        continue
                    address = row.get("src-address")
                    if row.get("protocol") == 0x806 and len(frame.data) >= 32:
                        address = str(ipaddress.IPv4Address(bytes(frame.data[28:32])))
                    known = seen.get(mac, {}).get("address")
                    seen[mac] = {"address": known or (address if address not in ("0.0.0.0", "::") else None), "at": time.monotonic()}
                if time.monotonic() >= due:
                    due += 1
                    tell()
        tell()

    def listed(self, rows):
        return [{"mac-address": mac.hex(":").upper(), **({"address": row["address"]} if row["address"] else {}),
                 "age": str(row["age"])} for mac, row in sorted(rows.items())]


# ---- tools that answer in a block ----
class Block(Tool):
    """A command that shows one set of values again and again."""

    def lined(self, row):
        self.section += 1
        return [{**{key: value for key, value in row.items() if value is not None}, ".section": str(self.section - 1)}]

    def found(self, alive):
        """A set for every second or interval, and the last one."""
        pace = (period(self.values, "interval", 10, 3600 * 1000) or 10**9) / 10**9
        due, last, shown = 0, None, None
        for task in self.updates(alive):
            row, last, now = self.row(task), task, time.monotonic()
            if row and now >= due:
                due, shown = (due if now - due < pace else now) + pace, row
                yield self.lined(row)
                if "once" in self.values:
                    return
        row = self.last(last) if last else None
        if row and row != shown:
            yield self.lined(row)

    def last(self, task):
        return self.row(task)

    def row(self, task):
        raise NotImplementedError

    def written(self, key, value):
        """A value the way the console shows it."""
        return value

    def text(self, rows, columns):
        lines = [("" if at else key, part) for row in rows for key in columns if key in row
                 for at, part in enumerate(self.written(key, row[key]).split("\n"))]
        head, width = max((len(key) for key, _ in lines), default=0), max((len(part) for _, part in lines), default=0)
        return "\n".join(f"  {key:>{head}}{':' if key else ' '} {part:<{width}}" for key, part in lines)

    def value(self, rows):
        row = rows[-1] if rows else {}
        return {key: clock(nanoseconds(row[key])) if key == "duration" else self.typed(key, row[key])
                for key in sorted(chosen(self.values, self.columns)) if key in row}


def quality(values, key):
    """A size of packets, or a range of them."""
    value = values.get(key)
    if value is None:
        return None
    first, _, last = value.partition("-")
    if not first.isdecimal() or last and not last.isdecimal():
        raise EngineError(f"invalid value for argument {key}")
    if not 28 <= int(first) <= int(last or first) <= 64000:
        raise EngineError(f"value of {key} out of range (28..64000)")
    return value


class BandwidthTest(Block):
    columns = ("status", "duration", "tx-current", "tx-10-second-average", "tx-total-average", "rx-current", "rx-10-second-average",
               "rx-total-average", "lost-packets", "random-data", "direction", "tx-size", "rx-size", "connection-count",
               "local-cpu-load", "remote-cpu-load")
    KINDS = {"random-data": lambda value: value == "true", "tx-size": str, "rx-size": str}
    STATUS = ("connecting", "can not connect", "can not connect", "can not connect", "can not connect", "running", "done testing",
              "authentication failed", "done testing")

    def start(self, values):
        from openros_winbox_tools_windows import SIGN_IN
        if values.get("password"):
            raise failed(SIGN_IN)
        address, where = target(values)
        inside = where.partition("%")[2]
        self.direction = choice(values, "direction", ("both", "receive", "transmit"), "receive")
        udp, streams = choice(values, "protocol", ("udp", "tcp"), "udp") == "udp", whole(values, "connection-count", 1, 255) or "20"
        sizes = {key: quality(values, key) for key in ("local-udp-tx-size", "remote-udp-tx-size")}
        self.random = truth(values, "random-data")
        if udp:
            # As large as the packets of the way there can be, like the reference.
            from pathlib import Path
            from openros_tools_live import route
            try:
                size = min(65535, int(Path("/sys/class/net", route(address, inside), "mtu").read_text()))
                sizes = {key: value or str(size) for key, value in sizes.items()}
            except (OSError, ValueError):
                pass
        self.shown = {"tx-size": sizes["local-udp-tx-size"], "rx-size": sizes["remote-udp-tx-size"], "connection-count": streams}
        self.udp = udp
        return {"address": where, "protocol": "udp" if udp else "tcp",
                "direction": "send" if self.direction == "transmit" else self.direction,
                "connection-count": streams, "random-data": "true" if self.random else None, **sizes,
                **{key: whole(values, key, 0, 2**64 - 1) for key in ("local-tx-speed", "remote-tx-speed")}}

    def work(self, task):
        from openros_winbox_tools_windows import _bandwidth
        self.began = None
        _bandwidth(task)

    def row(self, task, over=False):
        answer, ways = task.answer or {"state": 0}, {"both": ("tx", "rx"), "receive": ("rx",), "transmit": ("tx",)}[self.direction]
        running = answer["state"] in (5, 6)
        if running and self.began is None:
            self.began = time.monotonic()
        row = {"status": "done testing" if over and running else self.STATUS[answer["state"]],
               "duration": f"{round(time.monotonic() - self.began)}s" if running else None}
        for way in ways:
            now = answer.get(way) or [0]
            row.update({f"{way}-current": str(now[-1]), f"{way}-10-second-average": str(answer.get(f"{way}-10") or 0),
                        f"{way}-total-average": str(answer.get(f"{way}-total") or 0)})
        row.update({"lost-packets": str(answer.get("lost", 0)), "random-data": "true" if self.random else "false",
                    "direction": self.direction,
                    **{f"{way}-size": self.shown[f"{way}-size"] for way in ways if self.udp and self.shown[f"{way}-size"]},
                    "connection-count": self.shown["connection-count"]})
        if over and "cpu" in answer:
            row["local-cpu-load"] = str(answer["cpu"])
        return row

    def last(self, task):
        return self.row(task, True)

    def written(self, key, value):
        if key.endswith(("-current", "-average")):
            return bitrate(int(value))
        return {"true": "yes", "false": "no"}.get(value, value + "%" * key.endswith("-load"))


class SpeedTest(Block):
    columns = ("status", "time-remaining", "ping-min-avg-max", "jitter-min-avg-max", "loss", "tcp-download", "tcp-upload",
               "udp-download", "udp-upload")
    KEYS = {"stage": "status", "remaining": "time-remaining", "ping": "ping-min-avg-max", "jitter": "jitter-min-avg-max"}

    def start(self, values):
        from openros_winbox_tools_windows import SIGN_IN
        if values.get("password"):
            raise failed(SIGN_IN)
        _, where = target(values)
        lasts = period(values, "test-duration", 5000, 3600 * 1000)
        return {"address": where, "connection-count": whole(values, "connection-count", 1, 255) or "20",
                "test-duration": f"{(lasts or 10 * 10**9) // 10**9}s"}

    def work(self, task):
        from openros_winbox_tools_windows import _speed
        _speed(task)

    def row(self, task):
        return {self.KEYS.get(key, key): value for key, value in (task.answer or {}).items()}


class FloodPing(Block):
    columns = ("sent", "received", "min-rtt", "avg-rtt", "max-rtt")
    KINDS = dict.fromkeys(("min-rtt", "avg-rtt", "max-rtt"), lambda value: clock(nanoseconds(value)))

    def start(self, values):
        _, where = target(values, names=False)
        wait = period(values, "timeout", 10, 60000)
        return {"address": where, "count": whole(values, "count", 0, 1000) or "1000",
                "size": whole(values, "size", 28, 1500) or "1500", "timeout": wait and str(wait // 10**6)}

    def work(self, task):
        from openros_winbox_tools_windows import _flood
        if task.attrs["count"] != "0":
            _flood(task)

    def row(self, task):
        answer = task.answer or {}
        return {**{key: str(answer[key]) for key in ("sent", "received") if key in answer},
                **{f"{key}-rtt": compact(round(answer[key] * 1000) * 1000) for key in ("min", "avg", "max") if key in answer}}


class PingSpeed(Block):
    columns = ("current", "average")

    def start(self, values):
        _, where = target(values, names=False)
        pause = period(values, "time-between-pings", 0, 1000)
        small, big = whole(values, "first-ping-size", 32, 64000) or "32", whole(values, "second-ping-size", 32, 64000) or "1500"
        if max(int(small), int(big)) > 4096:
            raise failed("the largest packet of this test has 4096 bytes")
        return {"address": where, "small": min(small, big, key=int), "big": max(small, big, key=int),
                "interval": pause and str(pause // 10**6)}

    def work(self, task):
        from openros_winbox_tools_windows import _pingspeed
        _pingspeed(task)

    def row(self, task):
        return {key: str(round(value)) for key, value in (task.answer or {}).items()}

    def written(self, key, value):
        return bitrate(int(value))


# ---- fetch ----
class Fetch(Block):
    columns = ("status", "code", "downloaded", "uploaded", "total", "duration", "data", "http-headers")
    WORDS = {"mode": ("ftp", "http", "https", "sftp", "tftp"), "check-certificate": ("no", "yes", "yes-without-crl"),
             "http-method": ("delete", "get", "head", "patch", "post", "put"), "http-auth-scheme": ("basic", "digest"),
             "http-content-encoding": ("deflate", "gzip"), "http-version": ("http1_1", "http2", "http2-forced"),
             "ip-type": ("any", "ipv4", "ipv6"), "output": ("file", "none", "user", "user-with-headers")}

    def start(self, values):
        import openros_fetch as fetch
        attrs = {key: values[key] for key in ("url", "address", "host", "src-path", "dst-path", "user", "password", "http-data",
                                              "http-header-field", "certificate") if values.get(key)}
        attrs.update({key: found for key, words in self.WORDS.items() if (found := choice(values, key, words)) is not None})
        attrs.update({key: "true" for key in ("upload", "ascii", "http-percent-encoding") if truth(values, key)})
        attrs.update({key: found for key, high in (("port", 65535), ("http-max-redirect-count", 100))
                      if (found := whole(values, key, 0, high)) is not None})
        idle = period(values, "idle-timeout", 1000, 3600 * 1000)
        if values.get("src-address"):
            import ipaddress
            try:
                attrs["src-address"] = str(ipaddress.ip_address(values["src-address"]))
            except ValueError:
                raise EngineError("invalid value for argument src-address") from None
        kept = truth({"keep-result": "yes", **values}, "keep-result")
        self.output = attrs.pop("output", "file" if kept else "none")
        try:
            *_, name = fetch.place(attrs)
            if attrs.get("upload") and attrs.get("url", attrs.get("mode", "")).partition(":")[0] not in fetch.UPLOADS:
                raise ValueError("only [s]ftp modes support upload")
        except ValueError as exc:
            raise failed(str(exc)) from None
        self.file = None if self.output != "file" or attrs.get("upload") else attrs.get("dst-path") or name or "index.html"
        if self.file:
            from openros_files import _path
            try:
                self.file = "/".join(_path(self.file))
            except ValueError as exc:
                raise failed(str(exc)) from None
        self.answer, self.told = None, False
        return {**attrs, "idle": str(max(1, (idle or 10 * 10**9) // 10**9))}

    def work(self, task):
        import openros_fetch as fetch
        from openros_files import MAX_UPLOAD, save
        shown = self.output.startswith("user")
        limit = fetch.VALUE if shown else MAX_UPLOAD if self.file else 0
        try:
            for found in fetch.run(task.attrs, task.stopped, limit > 0, limit):
                if found["status"] == "finished":
                    if self.file:
                        save(self.file, found["raw"])
                    if not shown:
                        del found["raw"]
                self.answer = found
        except fetch.Failure as exc:
            self.answer = {"status": "failed", **exc.row}
            raise

    def row(self, task):
        found = self.answer
        if not found:
            return None
        row = {"status": found["status"], "code": found.get("code"),
               **{key: -(-found[key] // 1024) for key in ("downloaded", "uploaded", "total") if found.get(key) is not None}}
        if "duration" in found:
            row["duration"] = f"{int(found['duration'])}s"
        if "raw" in found:
            row["data"] = found["raw"].decode("utf-8", "surrogateescape").encode("utf-8", "replace").decode()
        if self.output == "user-with-headers" and found.get("headers"):
            row["http-headers"] = ",".join(found["headers"])
        return {key: str(value) for key, value in row.items() if value is not None}

    def found(self, alive):
        """What a transfer has come to every second. A failed one tells how far it came before the error."""
        try:
            yield from super().found(alive)
        except EngineError:
            row = self.row(None)
            if row and row["status"] == "failed" and not self.told:
                yield self.lined(row)
            raise

    def lined(self, row):
        self.told = row["status"] == "failed"
        return super().lined(row)

    def written(self, key, value):
        if key == "http-headers":
            return "\n".join(self.answer["headers"])
        if key == "data":
            return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", ".", value).replace("\n", "\\n").replace("\t", "\\t")
        return value + "KiB" * (key in ("downloaded", "uploaded", "total"))

    def value(self, rows):
        answer = super().value(rows)
        if "http-headers" in answer:
            answer["http-headers"] = list(self.answer["headers"])
        if "data" in answer:
            answer["data"] = rows[-1]["data"]
        return answer


# ---- sniffer quick ----
FILTERED = {"mac-protocol": "mac-protocol", "ip-protocol": "ip-protocol", "port": "port", "src-port": "port", "dst-port": "port",
            "vlan-id": "vlan", "cpu": "cpu", "size": "size"}


def filters(values):
    """What a sniffer filter was given, for the sniffer: numbers for names, and networks for addresses."""
    from openros_tools_sniffer import SERVICES
    ranges, attrs = {"mac-protocol": (ETHERTYPES, 65535), "ip-protocol": (protocols(), 255), "port": (SERVICES, 65535), "vlan": ({}, 4095),
                     "cpu": ({}, 1023)}, {}
    for key, kind in FILTERED.items():
        if not values.get(key):
            continue
        parts = values[key].split(",")
        if kind != "size":
            parts = [entry(key, part, *ranges[kind]) for part in parts]
        elif not all(re.fullmatch(r"!?[0-9]{1,5}(-[0-9]{1,5})?", part) for part in parts):
            raise EngineError("invalid value for argument size")
        attrs[key.replace("vlan-id", "vlan")] = ",".join(parts)
    for key in ("mac-address", "src-mac-address", "dst-mac-address"):
        if values.get(key):
            attrs[key] = values[key].lower()
    for side in ("", "src-", "dst-"):
        for key, version in ((f"{side}ip-address", 4), (f"{side}ipv6-address", 6)):
            if values.get(key):
                attrs[key] = ",".join(network(key, part, version) for part in values[key].split(","))
    return attrs


def interfaces(values):
    return [link({"interface": name}) for name in (values.get("interface") or "all").split(",") if name != "all"]


TCP = ("fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr")


def protocol_name(number, inner=False):
    names = protocols() if inner else ETHERTYPES
    return word_of(names, number) or (str(number) if inner else f"0x{number:04x}")


def described(rows):
    """Packets of the sniffer in the words of the console."""
    import socket
    links = dict(socket.if_nameindex())
    if any(SESSION_DEVICE.fullmatch(name) for name in links.values()):
        others = session_names()
        links = {number: others.get(name, name) for number, name in links.items()}
    for row in rows:
        shown = {"interface": links.get(row["interface"], ""), "time": f"{row['time']:.3f}".rstrip("0").rstrip("."), "num": row["num"],
                 "direction": row["direction"], "vlan": row.get("vlan"), "protocol": protocol_name(row.get("protocol", 0)),
                 **{f"{side}-mac": (row.get(f"{side}-mac-address") or "00:00:00:00:00:00").upper() for side in ("src", "dst")},
                 **{key: row.get(key) for key in ("size", "cpu", "dscp", "ecn", "fragment-offset", "identification",
                                                  "ip-header-size", "ip-packet-size", "ttl")}}
        if "ip-protocol" in row:
            shown["ip-protocol"] = protocol_name(row["ip-protocol"], True)
        for side in ("src", "dst"):
            address, port = row.get(f"{side}-address"), row.get(f"{side}-port")
            if address:
                text = f"[{address}]" if ":" in address and port is not None else address
                shown[f"{side}-address"] = text if port is None else f"{text}:{service(port)}"
        if "tcp-flags" in row:
            shown["tcp-flags"] = ",".join(name for bit, name in enumerate(TCP) if row["tcp-flags"] >> bit & 1)
        yield {key: str(value) for key, value in shown.items() if value is not None}


class Quick(Turns):
    columns = ("interface", "time", "num", "dir", "src-mac", "dst-mac", "vlan", "src-address", "dst-address", "protocol", "size", "cpu",
               "dscp", "ecn", "fragment-offset", "identification", "ip-header-size", "ip-packet-size", "tcp-flags", "ttl", "raw")
    waits = closes = True
    KINDS = {"time": lambda value: round(float(value) * 1000)}
    # A script gets these when it asks for them.
    MORE = {"dscp", "ecn", "fragment-offset", "identification", "ip-header-size", "ip-packet-size", "tcp-flags", "ttl"}

    def value(self, rows):
        more = set() if "proplist" in self.values else self.MORE
        return super().value([{key: value for key, value in row.items() if key not in more} for row in rows])

    def number(self, at, row):
        return int(row.get("num") or at)

    def start(self, values):
        self.links = interfaces(values)
        attrs = {"direction": choice(values, "direction", ("any", "rx", "tx"), "any"),
                 "filter-operation": choice(values, "operator-between-entries", ("and", "or"), "or"), **filters(values)}
        from openros_traces import DB, TOOL
        settings = DB.read(TOOL)[0]
        self.count = min(int(whole(values, "rows", 1, 2**32 - 1) or settings.get("quick-rows") or 20), 1000)
        self.raw = truth(values, "show-frame") if "show-frame" in values else settings.get("quick-show-frame", False)
        try:
            from openros_tools_sniffer import matcher
            matcher(attrs)
        except ValueError as exc:
            raise failed(str(exc)) from None
        return attrs

    def work(self, task):
        import openros_tools_sniffer as sniffer
        passes, count, start, due, rows = sniffer.matcher(dict(task.attrs)), 0, time.time(), time.monotonic() + 1, {}
        with sniffer.capture(self.links) as frames:
            while not task.stopped.is_set():
                for frame in frames(0.1):
                    count += 1
                    if passes(sniffer.fields(frame)):
                        rows[count] = sniffer.packet(count, frame, start)
                        if len(rows) > self.count:
                            del rows[next(iter(rows))]
                if time.monotonic() >= due:
                    due += 1
                    task.rows = dict(rows)
        task.rows = dict(rows)

    def listed(self, rows):
        result = []
        for shown, row in zip(described(rows.values()), rows.values()):
            shown["dir"] = "->" if shown["direction"] == "tx" else "<-"
            if "ip-protocol" in shown:
                shown["protocol"] += ":" + shown["ip-protocol"]
            if self.raw:
                shown["raw"] = row["raw"].hex()
            result.append({key: shown[key] for key in self.columns if key in shown})
        return result


# ---- commands that answer once ----
def wake(values, rows):
    import openros_site as site
    if "mac" not in values:
        raise missing("mac")
    found = re.fullmatch(r"([0-9A-Fa-f]{2})" + r"[:.-]?([0-9A-Fa-f]{2})" * 5, values["mac"])
    if not found:
        raise EngineError("invalid value of mac, mac address required")
    attrs = {"mac-address": ":".join(found.groups()), **({"interface": link(values)} if "interface" in values else {})}
    links = [attrs]
    if "interface" not in attrs:
        # Every network that is there gets the packet.
        import socket
        links = [{**attrs, "interface": name} for _, name in socket.if_nameindex() if name != "lo" and wired(name)]
    try:
        for one in links:
            site.change(site.WOL, "wake-on-lan", one)
    except (OSError, ValueError) as exc:
        raise failed(str(exc)) from None
    return None


def wired(name):
    """Whether an interface is an Ethernet one that is up and no part of a bridge or bond."""
    from pathlib import Path
    folder = Path("/sys/class/net", name)
    try:
        return ((folder / "type").read_text().strip() == "1" and (folder / "operstate").read_text().strip() == "up"
                and not (folder / "master").exists())
    except OSError:
        return False


ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C"}


def update_name(values, rows):
    """Tell a name server about an address, signed when a key is given."""
    import base64
    import ipaddress
    import subprocess
    if "address" not in values:
        raise missing("address")
    server, zone, name = (values.get(key, "") for key in ("dns-server", "zone", "name"))
    if not server or not zone:
        raise failed("parameter missing")
    try:
        address, server = ipaddress.ip_address(values["address"]), ipaddress.ip_address(server)
    except ValueError:
        raise EngineError("invalid value for argument address") from None
    label = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    host = name if name.endswith(zone) else f"{name}.{zone}" if name else zone
    for key, text in (("zone", zone), ("name", host), ("key-name", values.get("key-name") or "key")):
        if len(text) > 253 or not re.fullmatch(rf"{label}(?:\.{label})*\.?", text):
            raise EngineError(f"invalid value for argument {key}")
    lines = [f"server {server}", f"zone {zone}"]
    if values.get("key"):
        # Standard input keeps the key away from the list of programs.
        try:
            secret = base64.b64encode(base64.b64decode(values["key"], validate=True)).decode()
        except ValueError:
            raise EngineError("invalid value for argument key") from None
        lines.append(f"key hmac-md5:{values.get('key-name') or 'key'} {secret}")
    kind = "A" if address.version == 4 else "AAAA"
    ttl = whole(values, "ttl", 0, 2**32 - 1) or 600
    lines += [f"update delete {host} {kind}", f"update add {host} {ttl} {kind} {address}", "send", ""]
    try:
        done = subprocess.run(["nsupdate", "-t", "5", "-r", "1"], input="\n".join(lines), text=True, capture_output=True,
                              timeout=15, env=ENV)
    except subprocess.TimeoutExpired:
        raise failed("update send failed") from None
    if done.returncode:
        raise failed("update send failed" if "refused" in done.stderr or "timed out" in done.stderr or "no servers" in done.stderr
                     else (done.stderr.strip().splitlines() or ["update send failed"])[-1][:120])
    return None


# How the reading programs name a kind of value, and the name the console has for it.
KINDS = {"INTEGER": "integer", "STRING": "octet-string", "Hex-STRING": "octet-string", "OID": "object-id", "Timeticks": "time-ticks",
         "Counter32": "counter32", "Counter64": "counter64", "Gauge32": "gauge32", "Unsigned32": "gauge32", "IpAddress": "ip-address",
         "Network Address": "ip-address", "BITS": "bits", "Opaque": "opaque", "NULL": "null"}


class Snmp(Tool):
    columns = ("oid", "type", "value")
    WIDTHS = (30, 16, 31)

    def __init__(self, values, walk=False):
        self.walk = walk
        super().__init__(values)

    def start(self, values):
        import ipaddress
        absent = [key for key in ("address", "oid") if not values.get(key)]
        if absent:
            raise missing(*absent)
        try:
            address = ipaddress.ip_address(values["address"])
        except ValueError:
            raise EngineError("invalid value for argument address") from None
        self.oids = [oid.strip().lstrip(".") for oid in values["oid"].split(",")]
        if len(self.oids) > 16 or not all(re.fullmatch(r"[0-2](?:\.[0-9]{1,10}){1,127}", oid) for oid in self.oids):
            raise failed("invalid oid")
        port, wait = whole(values, "port", 1, 65535) or "161", period(values, "try-timeout", 1000, 60000)
        self.server = f"udp6:[{address}]:{port}" if address.version == 6 else f"udp:{address}:{port}"
        self.tries, self.wait = min(int(whole(values, "tries", 1, 2**32 - 1) or 3), 10), (wait or 2 * 10**9) // 10**9
        self.version = choice(values, "version", ("1", "2c", "3"), "2c")
        self.config = self.credentials(values)
        self.next = truth(values, "next")
        return {}

    def credentials(self, values):
        level = choice(values, "security", ("none", "authorized", "private"), "none")
        secrets = [values.get(key, "") for key in ("community", "authentication-password", "encryption-password")]
        if any(not re.fullmatch(r"[\x21-\x7e]{0,64}", text) or set(text) & set("#\"'\\") for text in secrets):
            raise failed("a name or password has characters that SNMP settings cannot hold")
        community, *_ = secrets
        if self.version != "3":
            return ["defCommunity " + (community or "public")]
        words = {"none": "noAuthNoPriv", "authorized": "authNoPriv", "private": "authPriv"}
        lines = ["defSecurityName " + (community or "public"), "defSecurityLevel " + words[level]]
        if level != "none":
            kind = choice(values, "authentication-protocol", ("MD5", "SHA1"), "MD5")
            lines += ["defAuthType " + ("SHA" if kind == "SHA1" else kind), "defAuthPassphrase " + secrets[1]]
        if level == "private":
            lines += ["defPrivType " + choice(values, "encryption-protocol", ("DES", "AES"), "DES"),
                      "defPrivPassphrase " + secrets[2]]
        return lines

    def ask(self, alive):
        import subprocess
        import openros_storage as storage
        from pathlib import Path
        from tempfile import TemporaryDirectory
        program = "snmpwalk" if self.walk else "snmpgetnext" if self.next else "snmpget"
        with TemporaryDirectory(prefix="openros-snmp-", dir="/run") as folder:
            storage._write(Path(folder) / "snmp.conf", ("\n".join(self.config) + "\n").encode())
            args = [program, "-v", self.version, "-r", str(self.tries - 1), "-t", str(self.wait), "-OnUet",
                    *(["-Cc"] if self.walk else []), self.server]
            env = {**ENV, "HOME": folder, "MIBS": "", "SNMPCONFPATH": folder, "SNMP_PERSISTENT_DIR": folder}
            names = ["." + oid for oid in self.oids]
            for asked in [[name] for name in names] if self.walk else [names]:
                with subprocess.Popen([*args, *asked], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                      env=env) as proc:
                    try:
                        yield from self.read(proc, alive)
                        # The console shows an empty table when nothing answers. The interfaces get an error.
                        if self.interface and alive() and proc.wait(5):
                            raise failed("timeout")
                    finally:
                        if proc.poll() is None:
                            proc.kill()

    interface = False

    def read(self, proc, alive):
        import select
        buffer = b""
        while alive():
            if not select.select([proc.stdout], [], [], 0.2)[0]:
                continue
            part = proc.stdout.read1(65536)
            buffer += part
            # A value may go over several lines. The next name ends it.
            *entries, buffer = [*re.split(rb"\n(?=\.[0-9.]+ = )", buffer), *([] if part else [b""])]
            for text in entries:
                row = self.parse(text.decode("utf-8", "replace").rstrip("\n"))
                if row:
                    yield row
            if not part:
                return

    @staticmethod
    def parse(text):
        found = re.fullmatch(r"\.([0-9.]+) = (?:([A-Za-z][A-Za-z0-9 -]*): ?)?(.*)", text, re.S)
        if not found or found[3].startswith("No ") and not found[2]:
            return None
        oid, kind, value = found.groups()
        if kind == "STRING" or not kind:
            value = value[1:-1].replace('\\"', '"') if value[:1] == '"' else value
            kind = "STRING"
        elif kind == "Timeticks":
            value = clock(int(value) * 10**7) if value.isdecimal() else value
        elif kind == "Hex-STRING":
            value = value.replace("\n", "").strip().replace(" ", ":")
        return {"oid": oid, "type": KINDS.get(kind, kind.lower()), "value": value.lstrip(".") if kind == "OID" else value}

    def found(self, alive):
        for row in self.ask(alive):
            yield [row]

    def rows(self, alive):
        self.interface = True
        yield from super().rows(alive)

    def line(self, cells):
        return " ".join(cell.ljust(width) for cell, width in zip(cells, self.WIDTHS))

    def show(self, put, alive):
        silent, kept = "as-value" in self.values, []
        if not silent:
            put(self.line(("OID", "TYPE", "VALUE")))
        try:
            for (row,) in self.found(alive):
                kept = [*kept[-9999:], row]
                if not silent:
                    put(self.line([re.sub(r"[\x00-\x1f\x7f]", ".", row[key]) for key in self.columns]))
        except KeyboardInterrupt:
            pass
        if silent:
            return self.value(kept)
        put("")
        return None


def told(menu, verb, attrs):
    """A command of the management backend. What it refuses is a failure in the words of the console."""
    from openros_engine_menus import management
    try:
        return management().change(menu, verb, attrs)
    except EngineError:
        raise
    except (ValueError, OSError, RuntimeError) as exc:
        raise failed(str(exc)[:1].lower() + str(exc)[1:]) from None


def sniff(values, rows):
    from openros_tools_sniffer import matcher, status
    if status()["running"]:
        raise failed("already running")
    attrs = filters(values)
    for key, name, words in (("direction", "direction", ("any", "rx", "tx")), ("operator-between-entries", "filter-operation", ("and", "or"))):
        if key in values:
            attrs[name] = choice(values, key, words)
    if "interface" in values:
        attrs["filter-interface"] = ",".join(interfaces(values))
    try:
        matcher(attrs)
    except ValueError as exc:
        raise failed(str(exc)) from None
    told("tool/sniffer", "start", attrs)


def unsniff(values, rows):
    told("tool/sniffer", "stop", {})


def keep_packets(values, rows):
    """Write the captured packets to a file of the router."""
    from openros_files import save
    from openros_tools_sniffer import pcap
    if "file-name" not in values:
        raise missing("file-name")
    if not values["file-name"]:
        return
    try:
        save(values["file-name"], pcap())
    except (ValueError, OSError) as exc:
        raise failed(str(exc)) from None


def send_mail(values, rows):
    """Send one message and wait for the answer of the mail server."""
    from openros_engine_menus import management
    if not values.get("to") and not values.get("cc"):
        raise failed("recipient address required")
    words = {"tls": {"starttls": "start-tls"}, "certificate-verification": {"yes-without-crl": "yes without crl"}}
    attrs = {key: value for key, value in values.items() if key in (
        "to", "cc", "subject", "body", "file", "server", "port", "tls", "from", "user", "password", "certificate-verification") and value != ""}
    choice(values, "tls", ("no", "starttls", "yes"))
    choice(values, "certificate-verification", ("no", "yes", "yes-without-crl"))
    whole(values, "port", 0, 65535)
    for key, names in words.items():
        if key in attrs:
            attrs[key] = names.get(attrs[key], attrs[key])
    attrs = {"subject": "", "body": "", **attrs}
    told("tool/e-mail", "send-email", attrs)
    deadline = time.monotonic() + 40
    while time.monotonic() < deadline:
        state = management().rows_for("tool/e-mail")[0]["last-status"]
        if state not in ("queued", "sending"):
            break
        time.sleep(0.2)
    if state != "accepted by SMTP server":
        raise failed(state)


def send_text(values, rows):
    from openros_engine_menus import management
    if not values.get("phone-number"):
        raise missing("phone-number")
    now = management().rows_for("tool/sms")[0]
    if not now.get("interface") or values.get("port") not in (None, now.get("port"), now["interface"]):
        raise failed("Port, channel or interface missing" if "port" not in values else "Couldn't initialize SMS handling")
    for key in ("smsc", "status-report-request", "type", "channel"):
        if values.get(key) not in (None, "", "no", "0", "class-1"):
            raise failed(f"{key} is not available for SMS on this router")
    if not truth(values, "accept-charges"):
        raise failed("the provider may charge for the message, add accept-charges=yes to send it")
    told("tool/sms", "send", {"phone": values["phone-number"], "message": values.get("message", ""), "accept-charges": "yes"})


# ---- traffic generator ----
def generate(values, rows=None):
    for key in ("cpu-core", "id", "interface", "mbps", "measure-out-of-order", "packet-count", "port", "tx-template"):
        if values.get(key) not in (None, ""):
            raise failed(f"{key} is not available here, set it on the stream")
    attrs = {key: values[key] for key in ("test-id", "stream", "packet-size", "pps") if values.get(key)}
    told("tool/traffic-generator", "start", attrs)


def generated(values, rows):
    told("tool/traffic-generator", "stop", {})


class Generate(Turns):
    """The streams of the traffic generator while they run, one row for each."""
    columns = ("seq", "id", "tx-packet", "tx-rate", "rx-packet", "rx-rate", "rx-ooo", "lost-packet", "lost-rate", "lost-ratio", "lat-min",
               "lat-avg", "lat-max", "jitter")
    KEYS = {"tx-packet": "tx-packets", "rx-packet": "rx-packets", "rx-ooo": "rx-out-of-order-packets", "lost-packet": "lost-packets"}
    waits = False

    def start(self, values):
        generate(values)
        return {}

    def work(self, task):
        import openros_lab as lab
        try:
            while not task.stopped.wait(1):
                state = lab.read(lab.BASE)[0]
                task.rows = {row["id"]: row for row in lab.read(lab.STATS)}
                if not state["running"]:
                    if state["state"] == "failed":
                        raise ValueError(state.get("error", "the traffic generator stopped"))
                    break
        finally:
            lab.change(lab.BASE, "stop", {})

    def listed(self, rows):
        def cell(row, name):
            value = row.get(self.KEYS.get(name, name), "")
            return bitrate(int(value)) if name.endswith("-rate") and value != "" else f"{value}us" if name[:3] in ("lat", "jit") and value != "" else str(value)
        return [{name: cell(row, name) for name in self.columns} for row in rows.values()]


def refuses(text):
    def run(values, rows):
        raise failed(text)
    return run


def runs(tool):
    """The command that starts a tool."""
    def run(values, rows):
        return tool(values)
    run.WORDS = getattr(tool, "WORDS", {})
    return run


TABLE = ("as-value", "duration", "freeze-frame-interval", "without-paging")
BLOCK = ("as-value", "duration", "freeze-frame-interval", "interval", "once", "proplist", "without-paging")
SNMP = ("address", "as-value", "authentication-password", "authentication-protocol", "community", "encryption-password",
        "encryption-protocol", "oid", "port", "security", "tries", "try-timeout", "version", "without-paging")
COMMANDS = {
    "ping": (runs(Ping), ("address",), (
        "address", "arp-ping", "as-value", "count", "do-not-fragment", "dscp", "interface", "interval", "nd-ping", "proplist",
        "size", "src-address", "ttl", "vrf", "without-paging")),
    "traceroute": (runs(Traceroute), ("address",), (
        "address", "as-value", "count", "do-not-fragment", "dscp", "duration", "freeze-frame-interval", "interface", "max-hops",
        "port", "proplist", "protocol", "size", "src-address", "timeout", "use-dns", "vrf", "without-paging")),
    "torch": (runs(Torch), ("interface",), (
        *TABLE, "cpu", "dscp", "dst-address", "dst-address6", "interface", "ip-protocol", "mac-protocol", "port", "proplist",
        "src-address", "src-address6", "vlan-id")),
    "profile": (runs(Profile), ("cpu",), (*TABLE, "cpu")),
    "ip-scan": (runs(AddressScan), (), (*TABLE, "address-range", "interface", "proplist")),
    "mac-scan": (runs(MacScan), ("interface",), (*TABLE, "interface", "proplist")),
    "bandwidth-test": (runs(BandwidthTest), ("address",), (
        *BLOCK, "address", "connection-count", "direction", "local-tx-speed", "local-udp-tx-size", "password", "protocol",
        "random-data", "remote-tx-speed", "remote-udp-tx-size", "user")),
    "speed-test": (runs(SpeedTest), ("address",), (*BLOCK, "address", "connection-count", "password", "test-duration", "user")),
    "flood-ping": (runs(FloodPing), ("address",), (*BLOCK, "address", "count", "size", "timeout")),
    "ping-speed": (runs(PingSpeed), ("address",), (*BLOCK, "address", "first-ping-size", "second-ping-size", "time-between-pings")),
    "fetch": (runs(Fetch), ("url",), (
        "address", "as-value", "ascii", "certificate", "check-certificate", "dst-path", "duration", "freeze-frame-interval", "host",
        "http-auth-scheme", "http-content-encoding", "http-data", "http-header-field", "http-max-redirect-count", "http-method",
        "http-percent-encoding", "http-version", "idle-timeout", "ip-type", "keep-result", "mode", "once", "output", "password", "port",
        "proplist", "src-address", "src-path", "upload", "url", "user", "without-paging")),
    "snmp-get": (runs(Snmp), ("address",), (*SNMP, "next")),
    "snmp-walk": (lambda values, rows: Snmp(values, True), ("address",), SNMP),
    "wol": (wake, ("mac",), ("as-value", "interface", "mac")),
    "dns-update": (update_name, (), ("address", "dns-server", "key", "key-name", "name", "ttl", "zone")),
    "mac-telnet": (refuses("this router has no MAC telnet"), ("host",), ("host", "interface")),
}
FILTER = ("cpu", "direction", "dst-ip-address", "dst-ipv6-address", "dst-mac-address", "dst-port", "interface", "ip-address",
          "ip-protocol", "ipv6-address", "mac-address", "mac-protocol", "operator-between-entries", "port", "size", "src-ip-address",
          "src-ipv6-address", "src-mac-address", "src-port", "vlan-id")
SNIFFER = {"quick": (runs(Quick), (), (*TABLE, *FILTER, "proplist", "rows", "show-frame")), "start": (sniff, (), FILTER),
           "stop": (unsniff, (), ()), "save": (keep_packets, ("file-name",), ("file-name",))}
MAIL = {"send": (send_mail, ("to",), (
    "as-value", "body", "cc", "certificate-verification", "file", "from", "password", "port", "server", "subject", "tls", "to", "user"))}
TEXTS = {"send": (send_text, ("port", "phone-number"), (
    "accept-charges", "as-value", "channel", "message", "phone-number", "port", "smsc", "status-report-request", "type"))}
STREAMS = ("cpu-core", "id", "interface", "mbps", "measure-out-of-order", "packet-count", "packet-size", "port", "pps", "stream", "test-id",
           "tx-template")
LOOPBACK = refuses("this router sends generated traffic only on its own loopback interface")
GENERATOR = {"start": (generate, (), STREAMS), "stop": (generated, (), ()),
             "quick": (runs(Generate), (), (*TABLE, *STREAMS, "entries-to-show", "proplist")),
             "inject": (LOOPBACK, (), ("data", "interface", "priority")),
             "inject-pcap": (LOOPBACK, (), (*BLOCK, "append", "do", "file", "interface", "loop", "pcap-file", "speed-multiplier"))}
SILENT = refuses("RoMON not running")
ROMON = {"discover": (SILENT, (), (*TABLE, "proplist")), "ping": (SILENT, ("id",), (
    "as-value", "count", "id", "interval", "proplist", "size", "without-paging")),
    "ssh": (SILENT, ("address",), ("address", "command", "output-to-file", "user"))}
