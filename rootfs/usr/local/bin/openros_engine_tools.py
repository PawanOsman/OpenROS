# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The Tools menus of the command engine whose names or values differ from those of the backend, and their commands."""
import ipaddress
import os
import re
import time

import openros_journal
from openros_engine import EngineError, bitrate, compact, menus
from openros_engine_extra import Mapped, listed, stamp
from openros_engine_menus import Live, Unset, management
from openros_engine_sections import FOREIGN
from openros_firewall_rules import count
from openros_script import nanoseconds
from openros_tools_commands import (COMMANDS as TOOLS, ETHERTYPES, GENERATOR, MAIL, ROMON, SNIFFER, TEXTS, UNNAMED, described, filters,
                                    protocol_name, protocols, service, word_of)

COMMANDS = {"": {"ping": TOOLS["ping"], "undo": (openros_journal.undo, (), ()), "redo": (openros_journal.redo, (), ())}, "tool": TOOLS, "tool/sniffer": SNIFFER, "tool/e-mail": MAIL, "tool/sms": TEXTS,
            "tool/traffic-generator": GENERATOR, "tool/romon": ROMON}


def without(store, *names):
    """Take values of the backend off a menu that lists them inside another property."""
    spec = store.spec
    for name in names:
        for listing in ("order", "set", "add"):
            if name in spec.get(listing, ()):
                spec[listing].remove(name)
        spec["props"].pop(name, None)
        store.names.pop(name, None)
    store.owned -= set(names)


class Given(Mapped):
    """Lists what was set on an item. usual: what the reference does where nobody set a value. A new item gets these
    values, and one that has them does not list them unless somebody gave them."""

    def __init__(self, name, usual, **rest):
        super().__init__(name, fresh=usual, **rest)
        self.usual = usual
        self.spec["explicit"] = sorted(usual)
        self.spec.setdefault("export", {})["given"] = sorted(usual)

    def derive(self, row):
        for key, value in self.usual.items():
            if row.get(key) == value and key not in row.get("_explicit", ()):
                del row[key]

    def attributes(self, values, names):
        return super().attributes({**self.usual, **{key: value for key, value in values.items() if value is not None}}, names)


# ---- netwatch ----
WATCHED = {"interval": "10s", "timeout": "3s", "start-delay": "3s", "startup-delay": "5m", "packet-interval": "50ms", "packet-count": "10",
           "packet-size": "54", "ttl": "255", "thr-max": "1s", "thr-avg": "100ms", "thr-stdev": "250ms", "thr-jitter": "1s",
           "thr-loss-percent": "85", "thr-loss-count": "4294967295", "thr-http-time": "10s", "thr-tcp-conn-time": "1s",
           "ignore-initial-up": "false", "ignore-initial-down": "false", "accept-icmp-time-exceeded": "false",
           "early-success-detection": "false", "early-failure-detection": "false", "disabled": "false"}
COUNTS = ("sent-count", "response-count", "loss-count", "loss-percent")
TIMES = {"tcp-connect-time": "tcp-connect-time", "http-resp-time": "http-response-time",
         **{f"rtt-{key}": f"rtt-{key}" for key in ("min", "max", "avg", "jitter", "stdev")}}


def lasting(value):
    """A time the reference counts in milliseconds or less."""
    try:
        return compact(nanoseconds(str(value))).replace("0s", "0ms") if value not in (None, "") and nanoseconds(str(value)) == 0 else compact(
            nanoseconds(str(value)))
    except ValueError:
        return None


class Netwatch(Given):
    def __init__(self):
        read = {"status": lambda row: row.get("status") if row.get("status") in ("up", "down") else "unknown",
                "since": lambda row: stamp(row["since"]) if row.get("since") else None,
                "http-status-code": lambda row: str(row["http-status"]) if row.get("http-status") else None,
                "start-delay": lambda row: lasting(row.get("start-delay")),
                ".about": self.waiting,
                **{name: (lambda row, key=key: lasting(row[key]) if row.get(key) and row["type"] != "simple" else None) for name, key in TIMES.items()},
                **{name: (lambda row, name=name: str(round(row[name])) if name in row and row["type"] == "icmp" else None) for name in COUNTS}}
        super().__init__("tool/netwatch", WATCHED, read=read)

    @staticmethod
    def waiting(row):
        """A probe that starts a while after the router did tells how long that is."""
        try:
            left = nanoseconds(str(row["startup-delay"])) - time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        except (ValueError, KeyError):
            return None
        if row.get("status") != "waiting" or left < 10**9:
            return None
        return f"waits for startup-delay={compact(nanoseconds(str(row['startup-delay'])))}, {compact(left // 10**9 * 10**9)} left"


# ---- settings ----
EVERY = {"5min": "5m", "hour": "1h", "24hours": "1d"}
FILTERS = ("port", "src-port", "dst-port", "mac-protocol", "ip-protocol", "vlan", "cpu", "size", "mac-address", "src-mac-address",
           "dst-mac-address", *(f"{side}{family}-address" for side in ("", "src-", "dst-") for family in ("ip", "ipv6")))


def seconds(value):
    """A time as a number of seconds, or a word such as never."""
    try:
        return str(nanoseconds(str(value)) // 10**9)
    except ValueError:
        return str(value)


def refused(name, allowed, reason):
    def write(value):
        if value != allowed:
            raise EngineError(f"{name}={'yes' if value == 'true' else value} is not available, {reason}")
        return {}
    return write


def spelled(key, value):
    """A filter of the sniffer as the reference lists it: names for the numbers that have one."""
    from openros_tools_sniffer import SERVICES
    names = SERVICES if key.endswith("port") else {"mac-protocol": ETHERTYPES, "ip-protocol": protocols()}.get(key, {})
    parts = []
    for part in filter(None, (part.strip() for part in str(value or "").split(","))):
        inverted, text = "!" * part.startswith("!"), part.removeprefix("!")
        if key.endswith("mac-address"):
            text = text.upper() if "/" in text else text.upper() + "/FF:FF:FF:FF:FF:FF"
        elif text.isdecimal() and names:
            found = word_of(names, int(text))
            text = found if found and found not in UNNAMED else text
        parts.append(inverted + text)
    return ",".join(parts)


class Sniffer(Mapped):
    def __init__(self):
        read = {f"filter-{'vlan' if key == 'vlan' else key}": (lambda row, key=key: spelled(key, row.get(key))) for key in FILTERS}
        write = {f"filter-{key}": (lambda value, key=key: {key: filters({key.replace("vlan", "vlan-id"): value}).get(key, "")}) for key in FILTERS}
        read.update({"streaming-server": lambda row: f"{row.get('streaming-server') or '0.0.0.0'}:{row.get('streaming-port') or 37008}",
                     "filter-interface": lambda row: str(row.get("filter-interface") or ""),
                     "filter-direction": lambda row: row.get("direction") or "any",
                     "filter-operator-between-entries": lambda row: row.get("filter-operation") or "or",
                     "running": lambda row: listed(row.get("running"))})
        write.update({"streaming-server": self.server, "filter-direction": lambda value: {"direction": value},
                      "filter-operator-between-entries": lambda value: {"filter-operation": value}})
        super().__init__("tool/sniffer", read=read, write=write)
        without(self, "streaming-port")

    @staticmethod
    def server(value):
        address, _, port = value.partition(":")
        if port and not port.isdecimal():
            raise EngineError("invalid value for argument streaming-server")
        return {"streaming-server": address or "0.0.0.0", "streaming-port": port or "37008"}

    def attributes(self, values, names):
        # The reference has no other source than the interfaces, so a file name is where the packets go.
        return {**({} if "source" in names else {"source": "interface"}), **super().attributes(values, names)}


class Captured(Live):
    """What the packets of the last capture show. summary: the rows, from those of the sniffer."""

    def __init__(self, summary):
        super().__init__()
        self.summary = summary

    def rows(self):
        from openros_tools_sniffer import packets, status
        return [{"_key": str(at), "_id": f"*{at:X}", **row} for at, row in enumerate(self.summary(packets(), status()["running"]), 1)]


def dump(data):
    """Bytes in hexadecimal and as characters, two groups of eight in a line."""
    lines = []
    for at in range(0, len(data), 16):
        halves = data[at:at + 8], data[at + 8:at + 16]
        digits = "  ".join(f"{half.hex(' '):<23}" for half in halves)
        text = " ".join("".join(chr(byte) if 32 <= byte < 127 else "." for byte in half) for half in halves if half)
        lines.append(f"{at:04x}: {digits}  {text}")
    return "\n".join(lines)


def packet_rows(packets, running):
    return [{**shown, "data": dump(row["raw"])} for row, shown in zip(packets, described(packets))]


def connection_rows(packets, running):
    from openros_tools_sniffer import connections

    def end(text):
        address, _, port = text.rpartition(":")
        return f"{address}:{service(int(port))}"
    return [{"active": listed(row["active"]), **{key: end(row[key]) for key in ("src-address", "dst-address")},
             **{key: "%d/%d" % tuple(row[key]) for key in ("bytes", "resends", "mss")}} for row in connections(packets)]


def host_rows(packets, running):
    from openros_tools_sniffer import hosts
    return [{"_id": f"*{int(ipaddress.IPv4Address(row['address'])):X}", "address": row["address"], "total": "%d/%d" % tuple(row["total"]),
             "rate": "/".join(bitrate(value if running else 0) for value in row["rate"]), "peak-rate": "/".join(map(bitrate, row["peak"]))}
            for row in hosts(packets)]


def protocol_rows(packets, running):
    from openros_tools_sniffer import protocols as summary
    return [{"protocol": protocol_name(row["protocol"]), "packets": str(row["packets"]), "bytes": str(row["bytes"]),
             "share": f"{row['share']:.2f}".rstrip("0").rstrip(".") + "%",
             **({"ip-protocol": protocol_name(row["ip-protocol"], True)} if "ip-protocol" in row else {}),
             **({"port": service(row["port"])} if "port" in row else {})} for row in summary(packets)]


# ---- the servers below IP ----
class Kept(Unset):
    """The MAC servers do not run here. Who may use them is kept, so that a configuration of the reference can be read and
    written again. Nobody can use what is not there, so no list lets in more than it says."""
    owned = frozenset()


# ---- RoMON ----
class RomonPorts(Mapped):
    """RoMON is not running here. Its rule for all ports is listed as a new router has it. The others are those of boards."""

    def rows(self):
        return [{"_key": "default", "_id": "*0", "interface": "all", "forbid": "false", "cost": "100", "disabled": "false", "default": "true",
                 "dynamic": "false", "secrets": ""}, *super().rows()]

    def set(self, key, values, changed):
        if key == "default":
            raise EngineError("RoMON is not available on this router")
        return super().set(key, values, changed)

    def remove(self, key):
        if key == "default":
            raise EngineError("can not remove default entry")
        super().remove(key)


# ---- traffic generator ----
LAB = "tool/traffic-generator"
BINS = 64
CONTENT = {"zero": "specific-byte", "increment": "incrementing"}


class Lab(Mapped):
    """An item of the traffic generator. The settings are complete. What of them the router sends is asked at the start."""

    def source(self):
        import openros_lab
        return openros_lab.DB.read(self.base)


def places():
    """{template: (port, interface)} the packets of each template leave through."""
    import openros_lab as lab
    import openros_tools_live as live
    ports, found, dynamic = {row["name"]: row["interface"] for row in lab.DB.read(lab.PORT)}, {}, {}
    for row in lab.DB.read(lab.TEMPLATE):
        name, link = row.get("port") or "", row.get("interface") or ""
        if name:
            link = ports.get(name, "")
        elif not link and "ip" in row["header-stack"].split(","):
            goal = row.get("ip-gateway") or re.split("[/-]", row.get("ip-dst") or "0.0.0.0")[0]
            try:
                link = "lo" if goal == "0.0.0.0" else live.route(ipaddress.ip_address(goal))
            except (ValueError, OSError):
                link = ""
        if not name:
            name = dynamic.setdefault(link, f"dynamic{len(dynamic)}") if link else "none"
        found[row["name"]] = name, link
    return found


def identity(link):
    """(IPv4 address, MAC address) of an interface, as far as it has them."""
    import openros_tools_live as live
    try:
        addresses = live.addresses(link) if link else []
    except (OSError, ValueError):
        addresses = []
    try:
        mac = live.hardware(link).hex(":").upper() if link and link != "lo" else ""
    except ValueError:
        mac = ""
    return str(addresses[0].ip) if addresses else "", mac


class Templates(Lab):
    def __init__(self):
        from openros_lab_frames import FIELDS, field
        def write(key):
            def run(value):
                try:
                    return {key: field(key, value) if value else ""}
                except ValueError as exc:
                    raise EngineError(str(exc)) from None
            return run
        super().__init__(f"{LAB}/packet-template", write={key: write(key) for key in FIELDS}, read={
            **{key: (lambda row, key=key: row.get(key, "")) for key in ("random-byte-offsets-and-masks", "random-ranges")},
            "data": lambda row: CONTENT.get(row["data"], row["data"]), "header-stack": lambda row: row["header-stack"]},
            fresh={"header-stack": "mac,ip,udp", "data": "uninitialized", "special-footer": "true", "disabled": "false"}, own={"disabled": "false"})

    def rows(self):
        from openros_lab_frames import FIELDS, LAYERS, assumed, stack
        rows, where, source = super().rows(), places(), {str(row[".id"]): row for row in self.source()}
        for row in rows:
            raw = source[row["_key"]]
            used = {key for layer in stack(raw) for key in LAYERS[layer]}
            # Only the fields of the headers in use are listed.
            for key in FIELDS:
                if key not in used or not raw.get(key):
                    row.pop(key, None)
            for key in ("port", "interface"):
                if not raw.get(key):
                    row.pop(key, None)
            port, link = where[raw["name"]]
            if not raw.get("port") and not raw.get("interface"):
                row["assumed-port"] = port
                if link:
                    row["assumed-interface"] = link
            row.update({f"assumed-{key}": value for key, value in assumed(raw, *identity(link)).items()})
        return rows


class RawTemplates(Lab):
    HEADERS = ("ip", "ipv6", "udp", "tcp")

    def __init__(self):
        def write(value):
            from openros_lab_frames import field
            try:
                return {"header": value if value in ("udp4", "udp6") else field("raw-header", value)}
            except ValueError as exc:
                raise EngineError(str(exc)) from None
        super().__init__(f"{LAB}/raw-packet-template", write={"header": write}, read={
            **{key: (lambda row, key=key: row.get(key, "")) for key in ("random-byte-offsets-and-masks", "random-ranges")},
            "data": lambda row: CONTENT.get(row["data"], row["data"]), "dynamic": lambda row: "false",
            "udp-compute-checksum": lambda row: "yes" if row.get("udp-compute-checksum") else "", "header": lambda row: row["header"], "header-length": lambda row: str({"udp4": 28, "udp6": 48}.get(row["header"], len(row["header"]) // 2))},
            fresh={"header": "", "data": "uninitialized", "special-footer": "true", "disabled": "false"}, own={"disabled": "false"})

    def rows(self):
        """The router makes a raw template of every packet template. Those come first."""
        import openros_lab as lab
        from openros_lab_frames import header
        made, where = [], places()
        for at, row in enumerate(lab.DB.read(lab.TEMPLATE), 1):
            port, link = where[row["name"]]
            groups, offsets = header(row, *identity(link))
            item = {"_key": "template" + row[".id"], "_id": f"*{FOREIGN | at:X}", "dynamic": "true",
                    "name": row["name"], "header": " ".join(groups), "header-length": str(sum(map(len, groups)) // 2),
                    "data": CONTENT.get(row["data"], row["data"]), "data-byte": str(row.get("data-byte", 0)),
                    "special-footer": "true" if row.get("special-footer", True) else "false",
                    **{key: str(row.get(key, "")) for key in ("random-byte-offsets-and-masks", "random-ranges")},
                    "compute-checksum-from-offset": row.get("compute-checksum-from-offset", "no-checksum"),
                    **{f"{name}-header-offset": str(offsets.get(name, "")) for name in self.HEADERS},
                    "udp-compute-checksum": ("yes" if row.get("udp-checksum") not in (None, "", "0") else "no") if "udp" in offsets else ""}
            if port != "none":
                item["port"] = port
            made.append(item)
        rows = super().rows()
        for row in rows:
            if not row.get("port"):
                row.pop("port", None)
            for key in (*(f"{name}-header-offset" for name in self.HEADERS), "udp-compute-checksum"):
                row.setdefault(key, "")
        return made + rows


class LabPorts(Lab):
    def __init__(self):
        super().__init__(f"{LAB}/port", fresh={"disabled": "false"}, read={
            "first-header": lambda row: "mac", "dynamic": lambda row: "false", "invalid": lambda row: "false" if os.path.exists(
                "/sys/class/net/" + row["interface"]) else "true"})

    def rows(self):
        made = {}
        for port, link in places().values():
            if port.startswith("dynamic") and link:
                made[port] = {"_key": port, "_id": f"*{FOREIGN | int(port[7:]):X}", "name": port, "interface": link, "first-header": "mac",
                              "dynamic": "true", "invalid": "false", "disabled": "false"}
        return [*made.values(), *super().rows()]


class Streams(Lab):
    def __init__(self):
        cores = os.cpu_count() or 1
        menus()[f"{LAB}/stream"]["props"]["cpu-core"]["d"] = f"0-{cores - 1}" if cores > 1 else "0"
        super().__init__(f"{LAB}/stream", read={
            "packet-size": lambda row: row.get("packet-sizes") or str(row["packet-size"]),
            "packet-count": lambda row: str(row["packet-count"] or "unlimited"), "mbps": lambda row: str(row.get("mbps", 0)),
            "cpu-core": lambda row: row.get("cpu-core") or None, "invalid": lambda row: "false"},
            write={"packet-size": self.size, "packet-count": lambda value: {"packet-count": "0" if value == "unlimited" else value}},
            fresh={"id": "0", "packet-size": "65550", "packet-count": "unlimited", "pps": "0", "mbps": "0", "disabled": "false"})
        without(self, "packet-sizes")

    @staticmethod
    def size(value):
        found = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", value)
        if not found:
            raise EngineError("invalid value for argument packet-size")
        return {"packet-size": found[2] or found[1], "packet-sizes": value if found[2] else ""}

    def rows(self):
        where, rows, source = places(), super().rows(), {str(row[".id"]): row for row in self.source()}
        import openros_lab as lab
        raw = {row["name"]: row.get("port") or "none" for row in lab.DB.read(lab.RAW)}
        for row in rows:
            template = source[row["_key"]]["tx-template"]
            row["default-port"] = where[template][0] if template in where else raw.get(template, "none")
            if not row.get("port"):
                row.pop("port", None)
        return rows


class Generator(Mapped):
    def __init__(self):
        super().__init__(LAB, read={
            "latency-distribution-max": lambda row: compact(row["latency-distribution-max"] * 1000),
            "latency-distribution-measure-interval": lambda row: "0-" + latency(row["latency-distribution-max"] / BINS), "running": lambda row: listed(row["running"])},
            write={"latency-distribution-max": self.longest})

    @staticmethod
    def longest(value):
        whole, rest = divmod(nanoseconds(value), 1000)
        if rest or not whole:
            raise EngineError("latency-distribution-max takes whole microseconds")
        return {"latency-distribution-max": str(whole)}


def latency(value):
    """Microseconds as the generator writes a latency: 64.0ns, 1.56us."""
    from openros_winbox_tools_windows import digits
    unit, scale = next(((unit, scale) for unit, scale in (("ms", 1000), ("us", 1)) if value >= scale), ("ns", 0.001))
    return digits(value / scale) + unit if value else "0"


class Latencies(Mapped):
    """How the latencies of the last run are spread. Without a run every range is empty."""

    def rows(self):
        import openros_lab as lab
        upper, result = lab.DB.read(lab.BASE)[0]["latency-distribution-max"], []
        for at, row in enumerate(lab.distribution()):
            low = latency(upper * at / lab.BINS)
            result.append({"_key": str(at), "_id": f"*{at + 1:X}", "count": str(row["count"]), "share": str(round(row["share"])),
                           "latency": f"{low}-{latency(upper * (at + 1) / lab.BINS)}" if at < lab.BINS else low + "-max"})
        return result


def stores():
    page = management().sections.registry()
    def graph(kind):
        return Mapped(f"tool/graphing/{kind}", fresh={"store-on-disk": "true"})
    made = {
        "tool/netwatch": lambda name: Netwatch(),
        "tool/graphing": lambda name: Mapped(name, read={"page-refresh": lambda row: seconds(row["page-refresh"])}, words={"store-every": EVERY}),
        **{f"tool/graphing/{kind}": lambda name, kind=kind: graph(kind) for kind in ("interface", "queue", "resource")},
        "tool/traffic-monitor": lambda name: Mapped(name, read={"on-event": lambda row: row.get("on-event", ""), "invalid": lambda row: "false"},
                                                    write={"threshold": lambda value: {"threshold": str(count(value))}}, fresh={
            "traffic": "transmitted", "trigger": "above", "threshold": "1000000", "on-event": "", "disabled": "false"}),
        "tool/bandwidth-server": lambda name: Mapped(name, factory={
            "enabled": "false", "authenticate": "false", "max-sessions": "1", "allocate-udp-ports-from": "5201"}, write={
            "authenticate": refused("authenticate", "false", "tests run without a password from the networks in allowed-addresses4 and allowed-addresses6")},
            read={"authenticate": lambda row: listed(row.get("authenticate"))}),
        "tool/bandwidth-server/session": lambda name: Mapped(name, read={
            "client": lambda row: row["address"] if ":" in row["address"] else "::ffff:" + row["address"],
            "user": lambda row: str(row.get("user", "")),
            "tcp-connection-count": lambda row: str(row["connections"]) if row.get("protocol") == "tcp" and "connections" in row else None,
            **{f"{way}-size": lambda row, way=way: str(row["packet-size"]) if "packet-size" in row and f"{way}-current" in row else None
               for way in ("tx", "rx")},
            ".about": lambda row: "the processor of this router makes or takes this traffic, so forwarding may be faster than it"}),
        "tool/e-mail": lambda name: Mapped(name, factory={"port": "465", "tls": "yes", "certificate-verification": "yes-without-crl"}, words={
            "tls": {"starttls": "start-tls"}, "certificate-verification": {"yes-without-crl": "yes without crl"},
            "server": {"0.0.0.0": ""}, "from": {"<>": ""}}),
        "tool/sms": lambda name: Mapped(name, words={"port": {"none": ""}}, read={
            "status": lambda row: "off" if row.get("status") in (None, "", "disabled") else str(row["status"]), "last-ussd": lambda row: ""}),
        "tool/sniffer": lambda name: Sniffer(),
        **{f"tool/sniffer/{name}": lambda name, summary=summary: Captured(summary) for name, summary in (
            ("packet", packet_rows), ("connection", connection_rows), ("host", host_rows), ("protocol", protocol_rows))},
        "tool/romon/port": RomonPorts,
        **{f"tool/mac-server{part}": lambda name: Kept() for part in ("", "/mac-winbox", "/ping")},
        LAB: lambda name: Generator(), f"{LAB}/packet-template": lambda name: Templates(), f"{LAB}/raw-packet-template": lambda name: RawTemplates(),
        f"{LAB}/port": lambda name: LabPorts(), f"{LAB}/stream": lambda name: Streams(), f"{LAB}/stats/latency-distribution": Latencies,
    }
    return {name: make(name) for name, make in made.items() if name in menus() and menus()[name].get("backend", {}).get("menu", name) in page}
