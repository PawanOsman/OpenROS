# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The RouterOS Info window of the Dude: what the router knows about itself and the devices around it."""
import socket

import openros_sections as sections
from openros_winbox_extra_dude import DEVICES, live, window
from openros_winbox_extra_fields import NONE, G, button, chosen, field_is, graph, group, label, split, when
from openros_winbox_forms import AUTOMATIC, BROKEN, ENABLE, F, LINE, REMARK, T, default, dynamic, optional, pair, static, tab, text

INFO = "dude/routeros-info/"
RADIOS = "interface/wireless/registration-table"
LINKS, POOLS, SERVERS, OPTIONS, SETS, QUEUES, KINDS = (
    dynamic(103, 79, *spot) for spot in ((20, 0), (84, 2), (23, 0), (23, 6), (23, 9), (20, 9), (20, 10)))
CIPHERS = static("none", "40bit wep", "104 bit wep", "aes-ccm", "tkip")
RATES = {n: name for n, name in enumerate("1Mbps 2Mbps 5.5Mbps 11Mbps".split())}
RATES.update(enumerate("6Mbps 9Mbps 12Mbps 18Mbps 24Mbps 36Mbps 48Mbps 54Mbps".split(), 8))
RATES.update({base + n: f"HT{width}-{n}" for base, width in ((16, 20), (24, 40)) for n in range(8)})


def device(id="u10d6d8"):
    return F("Device", "enm", id, "device", values=DEVICES, width=150)


def menu(name, window_, page, *links, group="Tools"):
    """An entry of the context menu that opens another window with values of the row."""
    return {"name": name, "type": "contextmenu", "autostart": 1, **({"group": group} if group else {}), "link": list(links),
            "open": window_, "tab": page}


def move(src, dst, **attrs):
    return {"dst": dst, "src": src, **attrs}


def put(dst, value, **attrs):
    return {"conv": "put", "dst": dst, "val": value, **attrs}


def reach(address, torch=True, mac="MAC Address"):
    """Ping, Telnet and Torch for the address and the interface of a row."""
    return [menu("Ping", "Ping", "Ping", move(address, "Ping To")), menu("MAC Ping", "Ping", "Ping", move(mac, "Ping To")),
            menu("Telnet", "Telnet", "Telnet", put("Type", 1), move(address, "Address")),
            menu("MAC Telnet", "Telnet", "Telnet", put("Type", 3), move(mac, "MAC Address")),
            menu("Torch", "Torch", "Torch", move("Interface", "Interface"), move(address, "Src. Address", conv="u32_network"),
                 put("MAC Protocol ", 0, bool=1))]


def both(name, upload, download, **attrs):
    """One value for each direction of a queue."""
    return split(name, " ", upload, download, **attrs)


HEADS = both("", label("Target Upload"), label("Target Download"))


def halves(key, part):
    def read(row):
        parts = text(row.get(key)).split("/")
        return parts[part] if len(parts) == 2 else None
    return read


# ---- rows ----
def _printed(name):
    """What the console prints for a menu, the engine's own menus included."""
    from openros_management import execute
    return execute(name + "/print", {}, encrypted=True)[0]


def _own(name):
    """A table of the router itself, with the router as its device."""
    def rows():
        return [{"device": socket.gethostname(), **row} for row in _printed(name)]
    return rows


def _numbered(work=lambda rows: rows):
    """Rows that go by the number of their device, as the client expects of tables with one row for each device."""
    def numbered(rows):
        numbers = {row["name"]: row[".id"] for row in _printed("dude/devices/device")}
        return ({**row, ".id": numbers.get(row["device"], row[".id"])} for row in work(rows))
    return numbered


def _processor(row):
    cpu = row.get("cpu")
    return cpu.get("model") if isinstance(cpu, dict) else cpu


def _resources(rows):
    more = _printed("system/resource")
    for row in rows:
        yield {**(more[0] if row["device"] == socket.gethostname() and more else {}), **row}


def _health(rows):
    """One row for each device, from one row for each sensor."""
    found = {}
    for row in rows:
        item = found.setdefault(row["device"], {".id": row[".id"], "device": row["device"]})
        name = row["name"].lower()
        for key in ("voltage", "current", "power-consumption", "temperature", "fan-speed"):
            if key in row:
                full = key
                if key == "temperature":
                    full = "cpu-temperature" if "cpu" in name or "core" in name else "board-temperature" if "board" in name else key
                elif key == "fan-speed":
                    full = next((f"fan{n}-speed" for n in (2, 3, 4) if str(n) in name), key)
                elif name.startswith("psu") and name[3:4] in "12" and key in ("voltage", "current"):
                    full = f"psu{name[3]}-{key}"
                item.setdefault(full, row[key])
    return found.values()


def _names(name):
    def rows():
        return [{".id": row[".id"], "name": row["name"]} for row in _printed(name) if row.get("name")]
    return rows


def _gateway(row):
    return text(row.get("gateway")).partition("%")[0] or None


def _origin(row):
    yes = lambda key: text(row.get(key)) in ("true", "yes")
    return "2" if yes("connect") else "3" if yes("static") else None


def _signal(row):
    found = text(row.get("signal")).split()
    return found[0] if found else None


def _radio(verb, attrs, row):
    """The tab has a menu of its own: the wireless menu belongs to the Wireless window, and references go by menu."""
    from openros_wireless_status import disconnect
    if verb != "remove":
        raise ValueError("A registration can only be removed")
    disconnect(row["interface"], row["mac-address"])


def _reset(request, reply, row):
    raise ValueError("Linux keeps the counters of a station until it disconnects")


def _lease(verb):
    def run(request, reply, row):
        lease = chosen((103, 79, 23, 1), request)
        match = next((r for r in sections.read("ip/dhcp-server/lease") if r["mac-address"].upper() == lease["mac-address"].upper()), None)
        if match is None:
            raise ValueError("The lease has ended")
        sections.change("ip/dhcp-server/lease", verb, {".id": match[".id"]})
    return run


# ---- tabs ----
RESOURCES = [
    device("ufe0001"), F("Uptime", "interval", "u1", "uptime", width=100), LINE,
    F("Free Memory", "kbytes", "u3", read=lambda row: row["free-memory"] >> 10, width=80),
    F("Total Memory", "kbytes", "u2", read=lambda row: row["total-memory"] >> 10, width=80), LINE,
    F("CPU", "string", "s4", "cpu", read=_processor, width=70), F("CPU Count", "number", "u18", "cpu-count", width=60),
    F("CPU Frequency", "number", "u5", "cpu-frequency", opt=1, postfix="MHz", width=80), F("CPU Load", "number", "u9", "cpu-load", postfix="%", width=70), LINE,
    F("Free HDD Space", "kbytes", "ub", read=lambda row: row["free-hdd-space"] >> 10, width=100),
    F("Total HDD Size", "kbytes", "ua", read=lambda row: row["total-hdd-size"] >> 10, width=100), LINE,
    F("Sector Writes Since Reboot", "bigdecimal", "q14", "write-sect-since-reboot"), F("Total Sector Writes", "bigdecimal", "q13", "write-sect-total"),
    F("Bad Blocks", "fixedpoint", "u17", postfix="%", scale=10), LINE,
    F("Architecture Name", "string", "s1a", "architecture-name", width=100), F("Board Name", "string", "s2c", "board-name", width=100),
    F("Version", "version", "s16", "version", width=80), F("Build Time", "string", "s27", "build-time"),
]
BOARD = [
    device("ufe0001"), F("Routerboard", "bool", "b10", "routerboard", width=80), F("Model", "string", "sa", "model", width=150),
    F("Serial Number", "string", "sd", "serial-number", width=90), LINE, F("Firmware Type", "string", "s18", "firmware-type", width=70),
    *(F(name + " Firmware", "string", id, name.lower() + "-firmware", cols=10, width=80)
      for name, id in (("Factory", "s9"), ("Current", "s7"), ("Upgrade", "sf"))),
]


def _sensor(name, type, id, key=None, **attrs):
    return F(name, type, id, key, opt=1, ro=1, width=80, **attrs)


HEALTH = [
    device("ufe0001"), F("Fan Mode", "enm", "ub", values=static("manual", "auto")), F("Use Fan", "enm", "u1f5", values=static("auxiliary", "main")),
    _sensor("Voltage", "fixedpoint", "ud", "voltage", postfix="V", scale=10),
    *(_sensor(name, "integer", id, name.lower().replace(" ", "-"), postfix="C") for name, id in (
        ("Temperature", "ue"), ("CPU Temperature", "u11"), ("Board Temperature", "u1bbd"), ("Board Temperature 2", "u1bbe"))),
    F("Current", "number", "u12", "current", opt=1, postfix="mA", ro=1, width=80, read=lambda row: round(float(row["current"]) * 1000) if "current" in row else None),
    _sensor("Power Consumption", "fixedpoint", "u10", "power-consumption", postfix="W", scale=10),
    _sensor("Active Fan", "enm", "u1f6", values=static("auxiliary", "main")),
    *(_sensor(f"Fan{n} Speed", "number", id, f"fan{n}-speed", postfix="RPM")
      for n, id in (("", "u1b59"), (2, "u1b5a"), (3, "u1b5b"), (4, "u1b5c"))),
    *(_sensor(f"PSU{n} State", "enm", id, values=static("ok", "failed")) for n, id in ((1, "u1ce9"), (2, "u1cea"))),
    *(_sensor(f"PSU{n} {what}", "fixedpoint", id, f"psu{n}-{what.lower()}", postfix=unit, scale=10) for n, what, id, unit in (
        (1, "Voltage", "u1c21", "V"), (1, "Current", "u1c85", "A"), (2, "Voltage", "u1c22", "V"), (2, "Current", "u1c86", "A"))),
]
ARP = [
    device(), F("IP Address", "ipaddr", "u1", "ip-address", width=110, zeroinvalid=1),
    F("MAC Address", "macaddr", "r2", "mac-address", on="nonpub", width=130), F("Interface", "enm", "u3", "interface", values=LINKS, width=100), LINE,
    F("Published", "bool", "b5"), ENABLE, REMARK, BROKEN, AUTOMATIC, F("published", "flag", "b5", hint="P"),
    menu("Make Static", "ARP", "ARP List", *(move(name, name) for name in ("IP Address", "MAC Address", "Interface")), group="IP"),
    *reach("IP Address"), when("nonpub", field_is("Published", "bool", 0)),
]
NEIGHBOR = [
    device(), F("Interface", "enm", "u4", "interface", values=LINKS, width=100), F("IP Address", "ipaddr", "u1", "ip-address", opt=1, width=95),
    F("IPv6 Address", "ip6addr", "ae", "ipv6-address", opt=1), F("MAC Address", "macaddr", "r2", "mac-address", width=105),
    F("Identity", "string", "s6", "identity", cols=10, width=60), F("Platform", "string", "s8", "platform", cols=10, width=60),
    F("Version", "version", "s7", "version", width=60), F("Board Name", "string", "sc", "board-name", width=60),
    F("Interface Name", "string", "sf", "interface-name"), F("Software ID", "string", "sb", "software-id"), LINE,
    F("Unpacking", "enm", "u5", "unpacking", values=static("none", "simple", "", "uncompress headers", "", "", "", "uncompress all")),
    F("IPv6", "bool", "bd", "ipv6", width=40), F("Age", "number", "u3", "age", postfix="s", width=50), F("UPtime", "interval", "ua", "uptime", width=80),
    *reach("IP Address"),
]


def _ends(name, flag=None):
    """What a queue applies to: an address of either family or an interface."""
    first, second, third, fourth, link = ("u1", "u2", "a3", "u4", "u5") if flag is None else ("u65", "u67", "a70", "u71", "u74")
    choice = F("", "union", None, None, [F("", "network", first, maskid=second), F("", "network6", third, maskid=fourth, deflen=0),
                                         F("", "enm", link, values=LINKS)], single=1)
    return F(name, "multi", "M72", "target", [choice], min=1, optid="b75", width=65) if flag is None else optional(name, flag, choice, "dst")


def _rate(name, first, second, key=None, **attrs):
    return both(name, F("Upload " + name, "bigunit", first, read=halves(key, 0) if key else None, **attrs),
                F("Download " + name, "bigunit", second, read=halves(key, 1) if key else None, **attrs), postfix="bits/s")


def _seen(name, type, first, second, **attrs):
    return both(name, F("Upload " + name, type, first, opt=1, ro=1), F("Download " + name, type, second, opt=1, ro=1), **attrs)


def _direction(name, type, first, second):
    return both(name, F("Total Uploaded " + name, type, first, ro=1), F("Total Downloaded " + name, type, second, ro=1))


def _total(name, type, id, **attrs):
    return F("Total " + name, type, id, **attrs)


BITS = {"opt": 1, "postfix": "bits/s"}
QUEUE = [
    tab("General"),
    device(), F("Name", "string", "s2", "name", width=70), _ends("Target"), _ends("Dst.", "b73"), LINE,
    {**HEADS, "postfix": " "}, _rate("Max Limit", "qd8", "q13c", "max-limit", width=100),
    group("Burst", _rate("Burst Limit", "qd9", "q13d", width=70), _rate("Burst Threshold", "qda", "q13e", width=70),
          both("Burst Time", F("Upload Burst Time", "number", "u43", width=70), F("Download Burst Time", "number", "u4a", width=70), postfix="s"),
          keys=["Burst Limit", "Burst Threshold", "Burst Time"]),
    group("Time", split("Time", "-", F("Time From", "interval", "u6b", max=86399), G("Time To", "interval", "u6c", init=86400, max=86400), postfix=" "),
          G("Days", "set", "u6a", init=127, small=1, values=static("sun", "mon", "tue", "wed", "thu", "fri", "sat", "and", "or", "not")), id="b6d"),
    tab("Advanced"),
    F("Packet Marks", "multistring", "Sc", None, [F("", "string")], max=256, width=100), LINE,
    {**HEADS, "postfix": " "}, _rate("Limit At", "qd7", "q13b"),
    both("Priority", G("Upload Priority", "number", "u36", init=8, max=8, min=1), G("Download Priority", "number", "u4c", init=8, max=8, min=1), postfix=" "),
    both("Bucket Size", *(G("", "fixedpoint", id, init=100, high=10000, low=0, scale=1000) for id in ("u37", "u4d")), postfix="ratio "),
    both("Queue Type", F("Upload Queue Type", "enm", "ua", values=KINDS), F("Download Queue Type", "enm", "u4b", values=KINDS), postfix=" "), LINE,
    F("Parent", "enm", "u1", values=default(0, "none", QUEUES)),
    tab("Statistics"),
    HEADS, _seen("Avg. Rate", "bitrate", "ucc", "u130"), _seen("Avg. Packet Rate", "decimal", "ucd", "u131"), LINE,
    _seen("Queued Bytes", "bytes", "ucf", "u133"), _seen("Queued Packets", "decimal", "uce", "u132"), LINE,
    _direction("Bytes", "bigbytes", "qc8", "q12c"), _direction("Packets", "decimal", "uc9", "u12d"), LINE,
    _seen("Dropped", "decimal", "uca", "u12e"), _seen("PCQ Queues", "decimal", "ud5", "u139"),
    tab("Traffic"),
    HEADS, both("Rate", *({"name": name, "type": "bigbitchangerate", "value": f"Total {name}ed Bytes"} for name in ("Upload", "Download"))),
    both("Packet Rate", *({"name": name + " Packets", "type": "changerate", "postfix": "p/s", "value": f"Total {name}ed Packets"}
                          for name in ("Upload", "Download"))),
    {"type": "graphbox", "graphs": [*graph("Byte Graph", "Upload", "Download")["graphs"],
                                    *graph("Packet Graph", "Upload Packets", "Download Packets", big=False)["graphs"]]},
    tab("Total"),
    _total("Limit At", "bigunit", "q19f", **BITS), _total("Max Limit", "bigunit", "q1a0", width=100, **BITS),
    _total("Priority", "number", "u56", **{"def": 8}, max=8, min=1, opt=1), _total("Burst Limit", "bigunit", "q1a1", **BITS),
    _total("Burst Threshold", "bigunit", "q1a2", **BITS), _total("Burst Time", "number", "u54", opt=1, postfix="s"),
    _total("Queue Type", "enm", "u55", values=KINDS),
    tab("Total Statistics"),
    _total("Avg. Rate", "bitrate", "u194", ro=1), _total("Avg. Packet Rate", "decimal", "u195", ro=1), LINE,
    _total("Queued Bytes", "bytes", "u197", ro=1), _total("Queued Packets", "decimal", "u196", ro=1), LINE,
    _total("Bytes", "bigbytes", "q190", ro=1), _total("Packets", "decimal", "u191", ro=1), LINE,
    _total("Dropped", "decimal", "u192", ro=1), _total("PCQ Queues", "decimal", "u19d", opt=1, ro=1),
    ENABLE, BROKEN, AUTOMATIC, REMARK,
    menu("Torch", "Torch", "Torch", move("Target", "Src. Address", id="u1", aid="M72", conv="multi_network", mid="u2"),
         move("Dst.", "Dst. Address", id="u65", conv="any_network", mid="u67"), put("MAC Protocol ", 0, bool=1)),
    F("Load", "number", "ube", nonpublic=1),
]
HOP = F("", "union", None, None, [
    F("", "tuple", None, None, [F("", "ipaddr", "u1", zeroinvalid=1), F("", "enm", "u3", values=LINKS)], sep="%"),
    F("", "tuple", None, None, [F("", "ipaddr", "u1", zeroinvalid=1), F("", "enm", "u9", values=static(n254="main"))], sep="@"),
    F("", "ipaddr", "u1", zeroinvalid=1), F("", "enm", "u3", values=LINKS)], single=1, **{"def": 2})
GATEWAY = split("", " ", HOP, F("", "tuple", None, None, [
    F("on ", "prefix", None, None, [F("", "string", "s4", opt=1, ro=1)]),
    G("", "enm", "u5", init=3, ro=1, values=static("unreachable", "reachable", "recursive", " ")),
    F("via ", "prefix", None, None, [{"name": "", **F("", "multiipaddr", "U6", None, [F("", "ipaddr")], opt=1, ro=1)}]),
    {"name": "", **F("", "multinumber", "U8", None, [F("", "enm", values=LINKS)], ro=1)}], ro=1, sep=" "), compact=1)


def _attribute(name, flag, type, id, c=None, **attrs):
    return optional(name, flag, F("", type, id, None, c, **attrs))


ROUTE = [
    tab("General"),
    device(), F("Dst. Address", "network", "u1", "dst-address", maskid="u2", hardfilter=1, width=100),
    F("Gateway", "multi", "M2e", "gateway", [GATEWAY], read=_gateway, width=300), LINE,
    optional("Check Gateway", "b3f9", G("", "enm", "u11", init=2, values=static("", "arp", "ping")), "check-gateway", hide=1),
    G("Type", "enm", "u23", read=lambda row: "blackhole" if text(row.get("blackhole")) in ("true", "yes") else "unicast", init=1,
      values=static(n1="unicast", n6="blackhole", n7="unreachable", n8="prohibit")), LINE,
    optional("Distance", "b3f0", F("", "number", "u8", max=255, min=1), "distance", width=60),
    G("Scope", "number", "uf", "scope", init=30, max=255), G("Target Scope", "number", "u10", "target-scope", init=10, max=255),
    optional("Routing Mark", "b3fb", F("Routing Mark", "string", "s13"), read=lambda row: row.get("routing-table") if row.get("routing-table") != "main" else None, width=80),
    optional("Pref. Source", "b3eb", F("", "ipaddr", "u3"), "pref-src", width=80),
    tab("Attributes"),
    _attribute("BGP AS Path", "b3fd", "string", "s15"), _attribute("BGP Weight", "b402", "integer", "u1a"),
    _attribute("BGP Local Pref.", "b3ff", "number", "u17"),
    _attribute("BGP Prepend", "b401", "enm", "u19", [F("", "number", max=16)], values=static(n255="default")),
    _attribute("BGP MED", "b3fe", "number", "u16"),
    _attribute("BGP Atomic Aggregate", "b400", "enm", "b18", values=static("present", "absent")),
    _attribute("BGP Origin", "b3fc", "enm", "u14", values=static("igp", "egp", "incomplete")),
    group("BGP Communities", F("BGP Communities", "multinumberrange", "U1b", None, [F("", "community")]), id="b403"), LINE,
    _attribute("Route Tag", "b405", "number", "u1d", max=65535), LINE,
    F("OSPF Metric", "number", "u2f", opt=1, ro=1),
    F("OSPF Type", "enm", "u30", opt=1, ro=1, values=static("", "intra area", "inter area", "external type 1", "external type 2")),
    AUTOMATIC, BROKEN, ENABLE, REMARK, F("active", "flag", "be", "active", hint="A"),
    {"type": "numflag", "id": "u7", "_read": _origin, "c": {
        "2": ["connected", "C"], "3": ["static", "S"], "4": ["RIP", "r"], "6": ["OSPF", "o"], "7": ["MME", "m"], "8": ["BGP", "b"]}},
    {"type": "numflag", "id": "u23", "c": {"6": ["blackhole", "B"], "7": ["unreachable", "U"], "8": ["prohibit", "P"]}},
    when("inactive", field_is("enable", "bool", 1), field_is("invalid", "bool", 0), field_is("active", "bool", 0)),
    when("main", field_is("Routing Mark", "bool", 0)),
]


def _state(name, type, id, key=None, **attrs):
    return F(name, type, id, key, opt=1, ro=1, **attrs)


def _strength(name, sent, received, **attrs):
    return F(name, "tuple", None, None, [F("", "integer", sent, opt=1, ro=1), F("", "integer", received, opt=1, ro=1)], postfix="dBm", ro=1, **attrs)


def _traffic(name, type, sent, received, key=None):
    return F(name, "tuple", None, None, [F("", type, sent, read=halves(key, 0) if key else None),
                                         F("", type, received, read=halves(key, 1) if key else None)], opt=1)


REGISTRATION = [
    tab("General"),
    device(), F("Radio Name", "string", "s21", width=80), F("MAC Address", "macaddr", "r1", "mac-address", width=115),
    F("Interface", "enm", "u2", "interface", values=LINKS, width=65), F("Uptime", "interval", "ua", "uptime", width=60),
    _state("Distance", "number", "ue", postfix="km"), _state("RouterOS Version", "version", "s22"), LINE,
    _state("AP Tx Limit", "unit", "u4b"), _state("Client Tx Limit", "unit", "u4c"), LINE, _state("Last IP", "ipaddr", "u29"), LINE,
    F("AP", "bool", "b6e", width=45), F("WDS", "bool", "b6f", "wds", width=25), _state("Compression", "bool", "b70"),
    F("WMM Enabled", "bool", "b54", "wmm-enabled"),
    tab("802.1x"),
    _state("802.1x Port Enabled", "bool", "b53", "authorized"),
    _state("Authentication Type", "enm", "u50", "authentication-type", **{"def": NONE}, values=static("WPA PSK", "WPA2 PSK", "WPA EAP", "WPA2 EAP")),
    F("Encryption", "enm", "u51", "encryption", opt=1, values=CIPHERS), _state("Group Encryption", "enm", "u52", "group-encryption", values=CIPHERS),
    tab("Signal"),
    F("Last Activity", "fixedpoint", "uc", "last-activity", postfix="s", scale=1000, width=65),
    F("Tx/Rx Signal Strength", "tuple", None, None, [F("", "integer", "u28", opt=1, ro=1), F("", "integer", "u7", read=_signal, opt=1, ro=1)],
      postfix="dBm", ro=1, width=80),
    *(_strength(f"Tx/Rx Signal Strength Ch{n}", sent, received, opt=1) for n, (sent, received) in enumerate((("u58", "u55"), ("u59", "u56"), ("u5a", "u57")))),
    _state("Signal To Noise", "integer", "u4e", "signal-to-noise", postfix="dB"),
    F("Tx/Rx CCQ", "tuple", None, None, [F("", "number", "u46", opt=1, ro=1), F("", "number", "u47", opt=1, ro=1)], postfix="%"),
    _state("P Throughput", "number", "u4d", "p-throughput", postfix="kbps"),
    F("Signal Strengths", "numbertable", "U4a", None, [
        F("Strength", "fixedpoint", "u1", max=100, offset=100),
        F("Rate", "enm", "u0", sortbyvalue=1, values=static(**{f"n{n}": name for n, name in RATES.items()}), width=45),
        {"name": "Strength", "type": "columnalias", "width": 120}, F("Last Measured", "interval", "u2", scale=100, width=80)]),
    tab("Nstreme"),
    F("Framing Mode", "enm", "u2a", values=static("none", "", "best fit", "exact size", "dynamic size")),
    _state("Framing Limit", "number", "u2b"), _state("Framing Current Size", "number", "u48"), _state("Nstreme", "bool", "b1f"),
    tab("NV2"),
    _state("TDMA Timing Offset", "integer", "u64", **{"def": 1 << 31}), _state("TDMA Tx Size", "number", "u65"), _state("TDMA Rx Size", "number", "u66"),
    tab("Statistics"),
    F("Tx Rate", "string", "s9", "tx-rate", ro=1, width=65), F("Rx Rate", "string", "s8", "rx-rate", ro=1, width=65),
    _traffic("Tx/Rx Packets", "decimal", "u32", "u3c", "tx-rx-packets"), _traffic("Tx/Rx Bytes", "bytes", "u33", "u3d", "tx-rx-bytes"), LINE,
    _traffic("Tx/Rx Frames", "decimal", "u34", "u3e"), _traffic("Tx/Rx Frame Bytes", "bytes", "u35", "u3f"), LINE,
    _traffic("Tx/Rx Hw. Frames", "decimal", "u36", "u40"), _traffic("Tx/Rx Hw. Frame Bytes", "bytes", "u37", "u41"),
    REMARK, button("Reset", 1, icon=100),
    *(menu(f"Copy to {name}", "Wireless", name, move("MAC Address", "MAC Address"), move("Interface", "Interface"), group="")
      for name in ("Access List", "Connect List")),
    *reach("Last IP"),
]
WAIT = {"values": static(n4294967294="sometime", n4294967295="never")}
LEASE = [
    tab("General"),
    device(), F("Address", "union", None, "address", [F("", "ipaddr", "u65"), F("", "enm", "u7a", values=POOLS)], on="rostat", single=1, width=80),
    F("MAC Address", "macaddr", "r64", "mac-address", on="rostat", width=100), F("Use Src. MAC Address", "bool", "b7d", on="stat"),
    F("Client ID", "string", "s7b", "client-id", on="rostat", opt=1, width=100),
    F("Server", "enm", "u79", "server", on="rostat", opt=1, values=default(0, "all", SERVERS), width=75), {**LINE, "on": "stat"},
    F("Lease Time", "interval", "u5", "lease-time", on="stat", opt=1), F("Block Access", "bool", "b7e", "block-access", on="stat"),
    F("Always Broadcast", "bool", "bf", "always-broadcast", on="stat"), {**LINE, "on": "stat"},
    F("DHCP Options", "multinumber", "U11", "dhcp-options", [F("", "enm", values=OPTIONS)], on="stat"),
    G("DHCP Option Set", "enm", "u10", "dhcp-option-set", init=NONE, on="stat", opt=1, values=SETS),
    F("Rate Limit", "string", "s7c", on="stat", opt=1),
    G("Insert Queue Before", "enm", "u80", init=0, on="stat", values=pair(QUEUES, static(n0="first", n4294967295="bottom"))),
    F("Address List", "multistring", "S82", None, [F("", "string")], on="stat"),
    tab("Active"),
    _state("Active Address", "ipaddr", "u6f", "active-address", width=80), _state("Active MAC Address", "macaddr", "r70", "active-mac-address", width=100),
    _state("Active Client ID", "string", "s6c", "active-client-id"), _state("Active Host Name", "string", "s73", "active-host-name", width=65),
    _state("Active Server", "enm", "u66", "active-server", values=SERVERS), LINE,
    _state("Expires After", "age", "u67", "expires-after", width=85), _state("Last Seen", "age", "u77", "last-seen", _past=1, **WAIT), LINE,
    _state("Agent Circuit Id", "string", "sa1", "agent-circuit-id"), _state("Agent Remote Id", "string", "sa2", "agent-remote-id"),
    {"type": "statusbar", "withouttitle": 1, "c": [
        F("Status", "enm", "u68", "status", values=static("waiting", "testing", "busy", "offered", "bound", "authorizing"), width=90)]},
    F("radius", "flag", "b71", hint="R"), F("blocked", "flag", "b7e", hint="B"), ENABLE, REMARK, AUTOMATIC,
    button("Make Static", 3, nonglobal=1, on="dyn"), button("Check Status", 2),
    when("stat", field_is("dynamic", "bool", 0), hide=1), when("rostat", field_is("dynamic", "bool", 0), makero=1),
    when("dyn", field_is("dynamic", "bool", 1), hide=1),
]


def info(title, path, table, c, work=lambda rows: rows, **attrs):
    return T(title, "map", path, INFO + table, c, rows=live(INFO + table, work), **attrs)


def helper(title, path, menu_, name, **attrs):
    """A table without a window that other fields choose from."""
    return T(title, "map", path, None, [F("Name", "string", "sfe0010", "name", **attrs)], name=name, nameval="Name", hide=1, nonpublic=1,
             rows=_names(menu_))


CARD = {"0": 72}
WINDOW = window(
    "RouterOS Info",
    info("Resources", (103, 80, 24, 2), "resources", RESOURCES, _numbered(_resources), name="Resources", autorefresh=1000, nameval="Board Name", ro=1),
    info("Routerboard", (103, 80, 24, 17), "routerboard", BOARD, _numbered(), autorefresh=3000, ro=1),
    info("Health", (103, 80, 24, 14), "health", HEALTH, _numbered(_health), autorefresh=3000),
    info("Interfaces", (103, 79, 20, 0), "interfaces", [device(), F("Name", "string", "s10006", "name", width=100), ENABLE, AUTOMATIC, BROKEN, REMARK],
         name="Interface", icons=CARD, nameval="Name", ro=1),
    info("Addresses", (103, 79, 20, 1), "addresses", [
        device(), F("Address", "network", "u1", "address", maskid="u3", hostnonzero=1, width=100, zeroinvalid=1),
        F("Network", "ipaddr", "u2", "network", opt=1, width=90), F("Interface", "enm", "ua", "interface", values=LINKS, width=90),
        ENABLE, AUTOMATIC, BROKEN, REMARK], name="Address", icons=CARD, nameval="Address", ro=1),
    info("ARPs", (103, 79, 20, 8), "arps", ARP, name="ARPs", icons={"0": 76}, nameval="IP Address", ro=1),
    info("Neighbors", (103, 79, 10, 1), "neighbors", NEIGHBOR, name="Neighbour", alias="Identity", autorefresh=2000, icons={"0": 71},
         nameval="MAC Address", ro=1),
    helper("Queue Type", (103, 79, 20, 10), "queue/type", "Queue Type", width=150),
    info("Simple Queues", (103, 79, 20, 9), "simple-queues", QUEUE, name="Simple Queue", autorefresh=2000, iconon="Load",
         icons={"0": 97, "1": 98, "2": 99}, nameval="Name", ordered=1, prefix="queue", refreshfilter=2, ro=1, treeon="Parent"),
    info("Routes", (103, 79, 44, 1), "routes", ROUTE, lambda rows: _own("ip/route")(), name="Route", colors=[{"color": "#4040ff", "on": "inactive"}], icons={"0": 70},
         maxobjs=10000, maxobjsmsg="Only the first routes are shown.\nFilter by Dst. Address to find others.\n", nameval="Dst. Address",
         refetchonchange=1, refreshfilter=131072, ro=1),
    info("Wireless Registrations", (103, 79, 88, 1), "wireless-registrations", REGISTRATION, lambda rows: _own(RADIOS)(), name="AP Client",
         change=_radio, run={1: _reset}, autorefresh=1000, icons={"0": 64}, nameval="MAC Address", refreshfilter=2, removable=1, ro=1),
    helper("IP Pools", (103, 79, 84, 2), "ip/pool", "IP Pool"), helper("DHCP Servers", (103, 79, 23, 0), "ip/dhcp-server", "DHCP Server"),
    helper("DHCP Options", (103, 79, 23, 6), "ip/dhcp-server/option", "DHCP Options"),
    helper("DHCP Option Sets", (103, 79, 23, 9), "ip/dhcp-server/option/sets", "DHCP Option Set"),
    info("DHCP Leases", (103, 79, 23, 1), "dhcp-leases", LEASE, name="DHCP Lease",
         nameval={"type": "concat", "first": "Address", "second": "Active Address", "sep": ","}, refetchonchange=1, ro=1,
         run={2: _lease("check-status"), 3: _lease("make-static")}),
)
