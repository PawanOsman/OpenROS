# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The Interfaces, Bridge, WireGuard and Mesh windows of WinBox."""
from functools import lru_cache
import re
import time

import openros_hardware as hardware
import openros_interfaces as links
from openros_winbox_codec import STD_ID, T_BOOL as B, T_DWORD as U, T_STRING as S
from openros_winbox_forms import (
    ABOUT, AUTOMATIC, BROKEN, CANCEL, ENABLE, INTERFACES, LINE, POLL, REMARK, START, F, Names, T, W, command, default, dynamic, fill, interfaces, negated, optional, pair, static, tab,
)

VRFS, LISTS = dynamic(20, 101), dynamic(20, 90)
ARP_MODES = static("disabled", "enabled", "proxy-arp", "reply-only", "local-proxy-arp")
# What an interface can be used for. Other windows offer an interface only where its bits allow it.
CAPS = {"ethernet": 270947, "bridge": 98851, "eoip": 8803, "eoipv6": 8803, "veth": 8803, "vpls": 8803, "vlan": 8803, "vxlan": 8803, "bonding": 8803,
        "wifi": 10851, "mesh": 33315, "macsec": 611, "macvlan": 8291, "vrrp": 547}


# ---- helpers ----
def menu(path, verb="print", **attrs):
    from openros_management import execute
    return execute(f"{path}/{verb}", attrs, encrypted=True)[0 if verb == "print" else 1]


def listed(kind, path=None):
    """Rows of one kind of interface: what the kernel says about it, and what the menu of that kind adds."""
    def rows():
        live = {row["name"]: row for row in links.view()[0]}
        if path is None:
            return [row for row in live.values() if row["kind"] == kind]
        return [{**live.get(row.get("name") or row.get("interface"), {}), **row} for row in menu(path)]
    return rows


def done(name):
    """The answer to a new item. The interface called name gives it its number."""
    return {".id": name, "name": name}


def edits(kind):
    """Changes of an interface that openros_interfaces keeps."""
    def change(verb, attrs, row):
        return done(links.change(kind, verb, row and row["name"], attrs))
    return change


def shows(work):
    """A value worked out from the row. An absent one is not sent."""
    def read(row):
        try:
            return work(row)
        except (KeyError, TypeError, ValueError):
            return None
    return read


def moment(key):
    """A point in time travels as the uptime in hundredths of a second."""
    return shows(lambda row: time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(round(row[key] * 100))))


def flag(name, ident, hint, key):
    # The original sends these letters only while they are on.
    return F(name, "flag", ident, hint=hint, read=lambda row: True if row.get(key) else None)


def when(name, on, pred, **attrs):
    """A condition other fields refer to with on=."""
    return {"name": name, "type": "cond", **attrs, "c": [{"on": on, "pred": pred} if on else {"pred": pred}]}


def bits(mask):
    return {"type": "bitmap", "mask": mask, "value": mask}


def able(mask):
    """Interfaces with a capability, for a list of choices."""
    return dynamic(20, 0, pred={"type": "slot", "pred": bits(mask), "slot": "caps"})


def typed(number):
    """Interfaces of one type, for a list of choices."""
    return dynamic(20, 0, pred={"type": "slot", "pred": {"type": "number", "value": [number]}, "slot": "type"})


# ---- the generic tab ----
MEASURES = {"_needs": ("read", "test")}


def tunnels():
    """({name: number}, {kernel device: name}) of the links that the PPP menus make."""
    try:
        from openros_winbox_vpn_data import entries
        return entries()
    except Exception:
        # The interfaces themselves are worth showing without it.
        return {}, {}


def everything():
    """Every interface. A connected PPP link is listed under the name of its entry, not that of its kernel device."""
    aliases = tunnels()[1]
    return [{**row, "name": aliases[row["name"]]} if row["name"] in aliases else row for row in links.view()[0]]


# The kinds whose comment openros_interfaces does not keep. The menu of the kind has it.
NOTED = {kind: "interface/" + kind for kind in ("bridge", "vlan", "eoip", "eoipv6", "macsec", "mesh", "vrrp")}


def overview():
    """The rows of the window with every interface, each with the comment that its own window shows."""
    rows, notes = everything(), {}
    try:
        from openros_winbox_vpn_data import remarks
        notes.update(remarks())
    except Exception:
        # The interfaces themselves are worth showing without it.
        pass
    for path in sorted({NOTED[row["kind"]] for row in rows if row["kind"] in NOTED}):
        try:
            # A MACsec link has no name in its menu, only in its window.
            items = macsec_rows() if path == "interface/macsec" else menu(path)
            notes.update({item["name"]: item.get("comment") or "" for item in items})
        except Exception:
            # One broken menu must not take the window down.
            continue
    return [row if row.get("comment") or not notes.get(row["name"]) else {**row, "comment": notes[row["name"]]} for row in rows]


def rate(name, ident, key, **attrs):
    return F(name, "bigbitrate", ident, **{"lastcol": 1, "ro": 1, "width": 120, **attrs}, read=lambda row: row.get(key, 0))


def whole(key):
    """A "decimal" is a plain number on the wire here, where forms counts in tenths by default."""
    return shows(lambda row: int(row.get(key, 0)) / 10)


def packets(name, ident, key, **attrs):
    return F(name, "decimal", ident, **{"lastcol": 1, "postfix": "p/s", "ro": 1, "width": 100, **attrs}, read=whole(key))


def total(name, ident, key, type="decimal"):
    return F(name, type, ident, ro=1, read=whole(key)) if type == "decimal" else F(name, type, ident, key, ro=1)


def both(name, tx, rx, **attrs):
    return F(name, "tuple", c=[tx, rx], separate=1, **attrs)


GENERIC = T("Interface", "map", (20, 0), None, [
    F("type", "number", "u10001", nonpublic=1, ro=1),
    F("caps", "number", "u10002", nonpublic=1, ro=1, read=lambda row: CAPS.get(row.get("kind"), 0)),
    F("link", "number", "u10004", nonpublic=1, ro=1, read=lambda row: row.get("ifindex")),
    tab("General"),
    F("Name", "string", "s10006", "name", min=1, width=100),
    F("Default Name", "string", "s10031", "default-name", on="nodefname", ro=1),
    F("Type", "objtype", width=120),
    F("MTU", "number", "u10064", "mtu", max=65535, min=64, nonpublic=1, width=50, **{"def": 1500}),
    F("Actual MTU", "number", "u10069", opt=1, ro=1, width=70, read=lambda row: row.get("actual-mtu")),
    F("L2 MTU", "number", "u10065", opt=1, ro=1, width=50, read=lambda row: L2MTU.get(row.get("kind"))),
    F("VRF", "enm", "u10066", ro=1, values=VRFS, read=lambda row: row.get("vrf")),
    tab("Status", priority=4294967294),
    F("Last Link Down Time", "dateandtime", "u10037", opt=1, relative=1, ro=1, scale=100, read=moment("last-link-down")),
    F("Last Link Up Time", "dateandtime", "u10038", opt=1, relative=1, ro=1, scale=100, read=moment("last-link-up")),
    F("Link Downs", "number", "u10039", "link-downs", ro=1),
    LINE,
    tab("Traffic", priority=4294967295),
    F("Answer Time", "age", "u100ca", nonpublic=1, ro=1, read=lambda row: "0s"),
    both("Tx/Rx Rate", rate("Tx", "q100d4", "tx-bytes-rate"), rate("Rx", "q100d3", "rx-bytes-rate")),
    both("Tx/Rx Packet Rate", packets("Tx Packet", "u100cd", "tx-packets-rate"),
         packets("Rx Packet", "u100cb", "rx-packets-rate"), width=100),
    LINE,
    # Linux has no path beside the ordinary one that counts on its own, so these stay at zero.
    both("FP Tx/Rx Rate", rate("FP Tx", "q100d6", "fp-tx-rate"), rate("FP Rx", "q100d5", "fp-rx-rate")),
    both("FP Tx/Rx Packet Rate", packets("FP Tx Packet", "u100d8", "fp-tx-packet-rate"),
         packets("FP Rx Packet", "u100d7", "fp-rx-packet-rate"), width=100),
    LINE,
    both("Tx/Rx Bytes", total("Tx Bytes", "q100fd", "tx-bytes", "bigbytes"), total("Rx Bytes", "q100fc", "rx-bytes", "bigbytes")),
    both("Tx/Rx Packets", total("Tx Packets", "q100ff", "tx-packets", "bigdecimal"),
         total("Rx Packets", "q100fe", "rx-packets", "bigdecimal")),
    both("Tx/Rx Drops", total("Tx Drops", "u100f9", "tx-drops"), total("Rx Drops", "u100f8", "rx-drops")),
    total("Tx Queue Drops", "u10104", "tx-queue-drops"),
    both("Tx/Rx Errors", total("Tx Errors", "u100fb", "tx-errors"), total("Rx Errors", "u100fa", "rx-errors")),
    {"type": "graphbox", "graphs": [
        {"name": "Byte Graph", "type": "graph", "curves": [
            {"name": "Tx", "ll": 1, "time": "Answer Time", "value": "Tx"},
            {"name": "Rx", "ll": 1, "time": "Answer Time", "value": "Rx"}]},
        {"name": "Packet Graph", "type": "graph", "curves": [
            {"name": "Tx Packet", "time": "Answer Time", "value": "Tx Packet"},
            {"name": "Rx Packet", "time": "Answer Time", "value": "Rx Packet"}]}]},
    {"name": "Torch", "type": "contextmenu", "autostart": 1, "group": "Tools", "link": [{"dst": "Interface"}],
     "open": "Torch", "tab": "Torch"},
    F("Reset Traffic Counters", "doit", cmd=10, nonglobal=1),
    ENABLE, REMARK, AUTOMATIC, ABOUT,
    F("running", "flag", "b1000e", "running", hint="R"),
    flag("slave", "b10029", "S", "slave"),
    flag("passthrough", "b1003d", "P", "passthrough"),
    flag("power-limited", "b1003e", "w", "power-limited"),
    flag("inactive", "bfe0008", "I", "inactive"),
    when("notrunning", "running", {"type": "bool", "value": 0}),
    when("nodefname", "Default Name", {"type": "not", "pred": {"type": "string", "value": ""}}, hidedynamicly=1),
], generic="iface", typeon="type", name="Interface", autorefresh=1000, autostart=1, highlight="notrunning", icons={"0": 64},
    nameval="Name", nonaddable=1, refreshfilter=262154, ident="interface", rows=overview,
    run={10: lambda request, reply, row: links.reset_counters(row["name"])},
    # A row without a tab of its own, such as a PPP session, can only change what every interface has.
    change=edits("ethernet"))
L2MTU = {**dict.fromkeys(("bridge", "eoip", "eoipv6", *links.TUNNELS, "vxlan", "veth", "bonding", "macsec"), 65535), "vlan": 65531}

# ---- fields several types share ----
GENERAL = tab("General", combine=1)


def mtu(key="mtu", **attrs):
    return F("MTU", "number", "u10064", key, **{"def": 1500, "max": 65535, "min": 64, "override": 1, "width": 50, **attrs})


# A tunnel or a bridge without an MTU of its own takes the one that fits.
AUTO_MTU = {"def": 0, "opt": 1, "width": None}
ACTUAL = F("Actual MTU", "number", "u10069", opt=1, override=1, ro=1, width=50, read=lambda row: row.get("actual-mtu"))


def sized(**attrs):
    return {k: v for k, v in mtu(**attrs).items() if v is not None}


def address(key="mac-address", **attrs):
    return F("MAC Address", "macaddr", "r3e9", key, **attrs)


def put(key, words):
    """Write a value whose console form differs from the plain one: words maps wire text to the console's."""
    def write(text, attrs):
        attrs[key] = words.get(text, text)
    return write


def arp(**attrs):
    return [F("ARP", "enm", "u3ea", "arp", values=ARP_MODES, **attrs),
            F("ARP Timeout", "interval", "u1003b", "arp-timeout", opt=1, write=put("arp-timeout", {"0s": "auto", "": "auto"}),
              read=lambda row: "0s" if row.get("arp-timeout") == "auto" else row.get("arp-timeout"))]


LOOP = [
    tab("Loop Protect"),
    F("Loop Protect", "enm", "u416", "loop-protect", values=static("default", "off", "on")),
    F("Send Interval", "interval", "u418", "loop-protect-send-interval", min=1, **{"def": 5}),
    F("Disable Time", "interval", "u419", "loop-protect-disable-time", **{"def": 300}),
    LINE,
    F("Status", "enm", "u417", opt=1, ro=1, values=static("", "off", "on", "disabled"),
      read=lambda row: "off" if "loop-protect" in row else None),
]
OFFLOADED = F("Hw. Offloaded", "flag", "bfe0029", hint="H", read=lambda row: False)
IPSEC, SECRET6 = (optional("IPsec Secret", "b7da", F("", "secret", "s7db"), "ipsec-secret",
                           read=lambda row: "set" if row.get("has-ipsec-secret") else "", **attrs) for attrs in ({"width": 80}, {}))
VLAN_PARENTS, PORTS, BRIDGES = able(512), able(64), typed(12)

LINK_MODES = static(**{f"n{number}": name.replace("-", " ") for number, name in hardware.LINK_MODES.items()})
LINK_STATES = static("unknown", "link ok", "no link", "initializing", "auto-init-failed")


# ---- Ethernet ----
ETHER = "interface/ethernet"


def ethernet():
    """Ports with what their driver reports, read less often than the counters."""
    known, (made, aliases) = {row["name"]: row for row in cached("ethernet", 5, lambda: menu(ETHER))}, tunnels()
    return [{**known.get(row["name"], {}), **row, "ethernet-id": known.get(row["name"], {}).get(".id")}
            for row in links.view()[0] if row["kind"] == "ethernet" and row["name"] not in {**made, **aliases}]


_kept = {}


def cached(name, age, read):
    """Slow answers, such as those of ethtool, are kept for some seconds."""
    when_, value = _kept.get(name, (None, None))
    if when_ is None or time.monotonic() - when_ > age:
        value = read()
        _kept[name] = time.monotonic(), value
    return value


def ether_change(verb, attrs, row):
    driver = {key: attrs.pop(key) for key in ("auto-negotiation", "advertise", "link-mode", "tx-flow-control", "rx-flow-control")
              if key in attrs}
    mode = driver.pop("link-mode", None)
    if "advertise" in driver:
        names = {name.lower(): name for name in hardware.LINK_MODES.values()}
        driver["advertise"] = ",".join(names[name.lower()] for name in driver["advertise"].split(",") if name)
    if mode:
        speed, _, duplex = mode.partition("-base")
        number = {"10m": 10, "100m": 100, "1g": 1000, "2.5g": 2500, "5g": 5000, "10g": 10000, "25g": 25000, "40g": 40000,
                  "50g": 50000, "100g": 100000, "200g": 200000, "400g": 400000}[speed]
        driver.update({"speed": number, "duplex": "half" if duplex.endswith("half") else "full"})
        driver.setdefault("auto-negotiation", "false")
    if verb == "remove":
        raise ValueError("A hardware port cannot be removed")
    if driver:
        menu(ETHER, "set", **{".id": row["ethernet-id"], **driver})
        _kept.pop("ethernet", None)
    name = row["name"]
    if attrs or verb != "set":
        name = links.change("ethernet", verb, name, attrs)
        _kept.pop("ethernet", None)
    return done(name)


def port_command(verb):
    """A button of the Ethernet tab that the ethernet menu carries out."""
    def run(request, reply, row):
        if row.get("kind") != "ethernet":
            raise ValueError("This works on a hardware port only")
        ident = next(item[".id"] for item in menu(ETHER) if item["name"] == row["name"])
        menu(ETHER, verb, **{".id": ident})
        _kept.pop("ethernet", None)
        links.forget()
    return run


def reset_mac(request, reply, row):
    if row.get("kind") != "ethernet":
        raise ValueError("This interface has no address from the factory")
    return port_command("reset-mac-address")(request, reply, row)


def no_hardware(what):
    def run(request, reply, row):
        raise ValueError(f"No interface here has {what}")
    return run


def modes(key):
    """Link modes as ethtool names them, in the names of the window."""
    return lambda row: hardware.mode_names(row.get(key)).lower()


def link_rate(row):
    speed = int(row.get("speed") or 0)
    return f"{speed // 1000}Gbps" if speed >= 1000 and speed % 1000 == 0 else "2.5Gbps" if speed == 2500 else f"{speed}Mbps" if speed else None


def saved(row):
    """What somebody set about the driver of a port, which may do something else at the moment."""
    return dict(word.split("=", 1) for word in (row.get("saved") or "").split())


def fixed_mode(row):
    """The mode of a port that does not negotiate. Its driver tells the speed, not the medium."""
    own = saved(row)
    speed = int(own.get("speed") or row["speed"])
    if speed <= 1000:
        full = own["duplex"] == "full" if "duplex" in own else row["full-duplex"]
        return {10: "10M", 100: "100M", 1000: "1G"}[speed] + " baseT " + ("full" if full else "half")
    return {2500: "2.5G baseT", 5000: "5G baseT", 10000: "10G baseT", 25000: "25G baseCR", 40000: "40G baseCR4", 50000: "50G baseCR2",
            100000: "100G baseCR4", 200000: "200G baseCR4", 400000: "400G baseCR8"}[speed]


def modes_field(name, ident, read=None, key=None, **attrs):
    return F(name, "multinumber", ident, key, c=[F("", "enm", values=LINK_MODES)], **attrs, **({"read": read} if read else {}))


def counts(name, *sides, **attrs):
    """Counters of a switch port, one value per queue. The client hides them on x86."""
    made = [F(label, "multibignumber", ident, key, [F("", kind_)], **({} if len(sides) > 1 else {"hideonempty": 1, "on": "extrastats", "ro": 1}))
            for label, ident, key, kind_ in sides]
    if len(made) == 1:
        return made[0]
    return F(name, "multituple", c=made, hideonempty=1, on="extrastats", ro=1)


def two(what, tx, rx, keys=(None, None), kind_="bignumber"):
    return counts("Tx/Rx " + what, ("Tx " + what, tx, keys[0], kind_), ("Rx " + what, rx, keys[1], kind_))


def one(name, ident, key=None):
    return counts(name, (name, ident, key, "bignumber"))


def counters():
    """The statistics tabs that Ethernet and power line ports have in common."""
    return [
        tab("Overall Stats", on="extrastats"),
        two("Packets", "Q480", "Q478", ("tx-packets", "rx-packets")),
        two("Bytes", "Q469", "Q45c", ("tx-bytes", "rx-bytes"), "bigbytes"),
        two("64", "Q461", "Q453"), two("65-127", "Q462", "Q454"), two("128-255", "Q463", "Q455"), two("256-511", "Q464", "Q456"),
        two("512-1023", "Q465", "Q457"), two("1024-1518", "Q466", "Q458"), two("1519-max", "Q467", "Q459"),
        two("1024-max", "Q4af", "Q4b0"),
        one("Tx&Rx 64", "Q471"), one("Tx&Rx 65-127", "Q472"), one("Tx&Rx 128-255", "Q473"), one("Tx&Rx 256-511", "Q474"),
        one("Tx&Rx 512-1023", "Q475"), one("Tx&Rx 1024-1518", "Q476"), one("Tx&Rx 1519-max", "Q477"), one("Tx&Rx 1024-max", "Q4ae"),
        tab("Rx Stats", on="extrastats"),
        one("Rx Unicast", "Q4ab"), one("Rx Broadcast", "Q44c", "rx-broadcast"), one("Rx Pause", "Q44d"), one("Rx Multicast", "Q44e", "rx-multicast"),
        one("Rx FCS Error", "Q44f", "rx-fcs-error"), one("Rx Align Error", "Q450", "rx-align-error"), one("Rx Too Short", "Q451"),
        one("Rx Too Long", "Q45a"), one("Rx Fragment", "Q452"), one("Rx Overflow", "Q45b", "rx-overflow"), one("Rx Control", "Q479"),
        one("Rx Unknown Op", "Q47a"), one("Rx Length Error", "Q47b", "rx-length-error"), one("Rx Code Error", "Q47c"),
        one("Rx Carrier Error", "Q47d"), one("Rx Jabber", "Q47e"), one("Rx Drop", "Q47f", "rx-drop"), one("Rx Error Events", "Q4ad"),
        tab("Tx Stats", on="extrastats"),
        one("Tx Unicast", "Q4ac"), one("Tx Broadcast", "Q45d", "tx-broadcast"), one("Tx Pause", "Q45e"), one("Tx Multicast", "Q45f", "tx-multicast"),
        one("Tx Underrun", "Q460", "tx-underrun"), one("Tx Collision", "Q46a", "tx-collision"), one("Tx Excessive Collision", "Q46b"),
        one("Tx Multiple Collision", "Q46c"), one("Tx Single Collision", "Q46d"), one("Tx Excessive Deferred", "Q46e"),
        one("Tx Deferred", "Q46f"), one("Tx Late Collision", "Q470"), one("Tx Total Collision", "Q481"),
        one("Tx Pause Honorred", "Q482"), one("Tx Drop", "Q483", "tx-drop"), one("Tx Jabber", "Q484"), one("Tx FCS Error", "Q485"),
        one("Tx Control", "Q486"), one("Tx Too Short", "Q487"), one("Tx Fragment", "Q488"),
        F("hastxqueuestats", "bool", "b41f", nonpublic=1, ro=1),
    ]


STATE_BAR = {"type": "statusbar", "c": [F("", "enm", "u44c", values=LINK_STATES, read=lambda row: (
    "link ok" if row.get("running") else "no link"))]}
NOT_X86 = when("extrastats", None, {"type": "not", "pred": {"type": "board", "re": 0, "value": "x86"}}, hide=1)
L2MTU_SET = when("l2mtu", "caps", bits(131072), makero=1)
L2MTU_MAX = when("maxl2mtu", "Max L2 MTU", {"type": "not", "pred": {"type": "number", "value": [0]}}, hidedynamicly=1)
UNSET = {"type": "not", "pred": {"type": "number", "value": [4294967295]}}
SOME = {"type": "not", "pred": {"type": "number", "value": [0]}}
TEXT = {"type": "not", "pred": {"type": "string", "value": ""}}
ON, OFF = {"type": "bool", "value": 1}, {"type": "bool", "value": 0}


def dyn(name, on, pred, **attrs):
    return when(name, on, pred, hidedynamicly=1, **attrs)


def poe(name, type, ident, **attrs):
    return F(name, type, ident, **{"on": "poe", **attrs})


def sfp(name, type, ident, key=None, **attrs):
    """What an optical module says about itself. Absent without one."""
    return F(name, type, ident, key, **{"on": "sfp", "opt": 1, "ro": 1, **attrs})


def reading(key):
    """The first number of a module's reading, such as 3.2979 V."""
    return shows(lambda row: re.match(r"-?[\d.]+", row[key])[0])


ETHERNET = T("Ethernet", "map", None, None, [
    GENERAL,
    F("sfp", "bool", "b400", nonpublic=1, ro=1, read=lambda row: bool(row.get("module-present"))),
    mtu(),
    F("L2 MTU", "number", "u10065", on="l2mtu", override=1, width=50),
    F("Max L2 MTU", "number", "u10067", on="maxl2mtu", opt=1, ro=1),
    address(), *arp(),
    F("combo", "number", "u40a", nonpublic=1, opt=1, ro=1, **{"def": 4294967295}),
    {**LINE, "on": "combo"},
    F("Combo Mode", "enm", "u40a", on="combo", values=static("auto", "copper", "sfp")),
    {**LINE, "on": "pcie_passthrough"},
    F("pcie_passthrough", "number", "u40e", nonpublic=1, opt=1, ro=1, **{"def": 4294967295}),
    F("Passthrough Interface", "enm", "u40e", on="pcie_passthrough", values=default(0, "none", able(2))),
    # No x86 port feeds power to its cable, so the client never shows this pane.
    tab("PoE", on="poe"),
    F("poeV", "bool", "b48d", nonpublic=1, ro=1),
    F("poecurr", "number", "u466", nonpublic=1, opt=1, ro=1), F("poevolt", "number", "u467", nonpublic=1, opt=1, ro=1),
    F("poepower", "number", "u468", nonpublic=1, opt=1, ro=1),
    poe("PoE Out", "enm", "u3ff", values=static("off", "auto on", "forced on"), width=65),
    poe("PoE Voltage", "enm", "u406", on="poeV", values=static("auto", "low", "high"), width=55),
    poe("PoE Priority", "number", "u403", max=100, width=55),
    {**LINE, "on": "poe"},
    poe("Power Cycle Ping Enabled", "bool", "b410"),
    poe("Power Cycle Ping Address", "union", None, on="poeping", single=1, c=[
        F("Ping To IP4", "ipaddr", "u411", zeroinvalid=1), F("Ping to IP6", "ip6addr", "a412", zeroinvalid=1),
        F("Ping to MAC", "macaddr", "r413")]),
    poe("Power Cycle Ping Timeout", "interval", "u414", max=3600, on="poeping"),
    {**LINE, "on": "poe"},
    poe("Power Cycle Interval", "interval", "u415", opt=1),
    {**LINE, "on": "poe"},
    poe("PoE Out Status", "enm", "u469", opt=1, ro=1, values=static(
        "", "disabled", "waiting for load", "powered on", "overload", "short circuit", "voltage too low", "current too low",
        "power cycle", "voltage too high", "controller error", "controller upgrade", "voltage on poe-in", "no valid psu")),
    poe("PoE Out Current", "number", "u466", on="poecurr", opt=1, postfix="mA", ro=1, width=60),
    poe("PoE Out Voltage", "fixedpoint", "u467", on="poevolt", opt=1, postfix="V", ro=1, scale=10),
    poe("PoE Out Power", "fixedpoint", "u468", on="poepower", opt=1, postfix="W", ro=1, scale=10),
    {**LINE, "on": "poeping"},
    poe("Power Cycle Host Alive", "bool", "b475", on="poeping", opt=1, ro=1),
    poe("Power Cycle After", "age", "u476", opt=1, ro=1),
    {"name": "Power Cycle", "type": "contextmenu", "link": [{"dst": "Interface"}], "on": "poe", "open": "Interfaces", "tab": "Power Cycle"},
    tab("SFP", on="sfp"),
    F("Module Present", "bool", "b451", "module-present", on="sfp", ro=1),
    F("Rx Loss", "bool", "b452", on="sfp", ro=1),
    F("Tx Fault", "bool", "b453", on="sfp", ro=1),
    F("CMIS Revision", "tuple", c=[F("Major", "number", "u47d", ro=1), F("Minor", "number", "u47c", ro=1)], on="sfp", opt=1,
      ro=1, sep=".", separate=1),
    sfp("CMIS Module State", "enm", "u486", values=static(n1="low power", n2="power up", n3="ready", n4="power down", n5="fault")),
    sfp("Connector Type", "enm", "u454", read=shows(lambda row: re.search(r"\((.+)\)", row["connector-type"])[1]), values=static(
        n0="unknown", n1="SC", n7="LC", n11="optical pigtail", n12="multifiber parallel optic 1x12", n33="copper pigtail",
        n34="RJ45", n35="no separable connector", n40="multifiber parallel optic 1x16")),
    sfp("Encoding", "enm", "u483", read=shows(lambda row: re.search(r"\((.+)\)", row["encoding"])[1]), values=static(
        n0="unspecified", n1="8B/10B", n2="4B/5B", n3="nrz", n4="manchester", n5="sonet", n6="64B/66B", n7="256B/257B", n8="pam4")),
    F("sfprate", "number", "b40f", nonpublic=1, opt=1, ro=1),
    F("Rate Select", "enm", "b402", on="sfprate", values=static("low", "high")),
    F("Ignore Rx LOS", "bool", "b41d", on="sfp"),
    F("fec", "number", "u40b", nonpublic=1, opt=1, ro=1, **{"def": 4294967295}),
    F("FEC Mode", "enm", "u40b", on="fec", values=static("off", "auto", "fec74", "fec91")),
    F("sfpshutdown", "bool", "b41a", nonpublic=1, opt=1, ro=1),
    {**LINE, "on": "sfp"},
    modes_field("Supported", "U478", modes("supported"), on="sfp", ro=1),
    modes_field("SFP Supported", "U479", on="sfp", ro=1),
    {**LINE, "on": "sfp"},
    F("SFP Shutdown Temperature", "number", "u40d", on="sfpshutdown", postfix="C"),
    {**LINE, "on": "sfp"},
    sfp("SM Link Length", "fixedpoint", "u455", postfix="km", scale=1000),
    sfp("OM1 Link Length", "number", "u457", postfix="m"), sfp("OM2 Link Length", "number", "u456", postfix="m"),
    sfp("OM3 Link Length", "number", "u482", postfix="m"), sfp("OM4 Link Length", "number", "u47a", postfix="m"),
    sfp("OM5 Link Length", "number", "u47b", postfix="m"),
    sfp("Copper/Active/OM4 Link Length", "number", "u458", postfix="m"),
    sfp("Cable Assembly Link Length", "fixedpoint", "u473", postfix="m", scale=10),
    {**LINE, "on": "sfp"},
    *(F(label, "string", ident, key, on="sfp", ro=1) for label, ident, key in (
        ("Vendor Name", "s459", "vendor-name"), ("Vendor Part Number", "s45a", "vendor-part-number"),
        ("Vendor Revision", "s45b", "vendor-revision"), ("Vendor Serial", "s45c", "vendor-serial"),
        ("Manufacturing Date", "s45d", "manufacturing-date"))),
    {**LINE, "on": "sfp"},
    sfp("Wavelength", "fixedpoint", "u45e", postfix="nm", scale=100, read=reading("wavelength")),
    sfp("Temperature", "integer", "u45f", postfix="C", read=shows(lambda row: round(float(reading("temperature")(row))))),
    sfp("Supply Voltage", "fixedpoint", "u460", postfix="V", scale=1000, read=reading("supply-voltage")),
    sfp("Tx Bias Current", "number", "u461", postfix="mA", read=shows(lambda row: round(float(reading("tx-bias-current")(row))))),
    sfp("Power Class", "number", "u484"), sfp("Max Power", "fixedpoint", "u485", postfix="W", scale=100),
    *(sfp(label, "fixedpoint", ident, postfix="dBm", scale=1000, read=shows(lambda row, key=key: re.search(r"(-?[\d.]+) dBm", row[key])[1]))
      for label, ident, key in (("Tx Power", "u462", "tx-power"), ("Rx Power", "u463", "rx-power"))),
    {**LINE, "on": "sfp"},
    F("MAC Address", "macaddr", "r474", on="sfp", opt=1, ro=1),
    tab("Ethernet"),
    F("flowcontrol", "number", "u407", nonpublic=1, ro=1, **{"def": 4294967295}),
    F("Tx Flow Control", "enm", "u407", "tx-flow-control", on="flowcntrl", values=static("off", "on", "auto")),
    F("Rx Flow Control", "enm", "u408", "rx-flow-control", on="flowcntrl", values=static("off", "on", "auto")),
    {**LINE, "on": "flowcntrl"},
    F("autoneg", "bool", "b3f3", "auto-negotiation", title="Auto Negotiation"),
    modes_field("Advertise", "U40c", lambda row: str(row.get("advertise") or "").lower(), key="advertise", on="autoneg"),
    F("Speed", "enm", "u41b", "link-mode", on="noautoneg", values=LINK_MODES, read=shows(fixed_mode)),
    tab("Status", combine=1),
    F("Auto Negotiation", "enm", "u44d", ro=1, read=lambda row: "done" if row.get("auto-negotiation") and row.get("running") else
      "incomplete" if row.get("auto-negotiation") else "disabled" if row.get("auto-negotiation") is False else "not available",
      values=static("incomplete", "done", "no negotiation", "failed", "restarted", "disabled", "not available")),
    F("Rate", "opt", c=[F("", "enm", "u44e", values=static("unknown", "10Mbps", "100Mbps", "1Gbps", "2.5Gbps", "5Gbps", "10Gbps",
                                                         "25Gbps", "40Gbps", "50Gbps", "100Gbps", "200Gbps", "400Gbps"))],
      ro=1, read=shows(link_rate)),
    F("FEC", "enm", "u477", on="fec", ro=1, values=static(n0="off", n2="fec74", n3="fec91")),
    F("Full Duplex", "opt", c=[F("", "bool", "b44f")], ro=1, read=lambda row: row.get("full-duplex")),
    LINE,
    modes_field("Advertising", "U46d", modes("advertising"), ro=1),
    modes_field("Link Partner Advertising", "U46e", modes("link-partner-advertising"), ro=1),
    *LOOP, *counters(),
    {"type": "buttonsep"},
    {"name": "Cable Test", "type": "contextmenu", "autostart": 1, "link": [{"dst": "Interface"}], "open": "Interfaces", "tab": "Cable Test"},
    F("Blink", "doit", cmd=2, nonglobal=1),
    F("Reset MAC Address", "doit", cmd=14, nonglobal=1),
    F("Reset Counters", "doit", cmd=1001, nonglobal=1, on="extrastats"),
    STATE_BAR,
    when("poe", "caps", bits(524288), hide=1),
    dyn("poecurr", "poecurr", SOME), dyn("poevolt", "poevolt", SOME), dyn("poepower", "poepower", SOME),
    {"name": "poeping", "type": "cond", "hidedynamicly": 1, "c": [
        {"on": "caps", "pred": bits(524288)}, {"on": "Power Cycle Ping Enabled", "pred": ON}]},
    dyn("poeV", "poeV", ON), dyn("non_mgmt", "hastxqueuestats", ON), NOT_X86,
    dyn("combo", "combo", UNSET), when("sfp", "sfp", ON, hide=1), dyn("sfprate", "sfprate", {"type": "number", "value": [1]}),
    dyn("sfpshutdown", "sfpshutdown", ON), dyn("fec", "fec", UNSET), dyn("autoneg", "autoneg", ON), dyn("noautoneg", "autoneg", OFF),
    dyn("flowcntrl", "flowcontrol", UNSET), L2MTU_SET, L2MTU_MAX, dyn("pcie_passthrough", "pcie_passthrough", UNSET),
], icons={"0": 83}, inherit="iface", nonaddable=1, typevalue=1, ident="interface", rows=ethernet, change=ether_change,
    run={2: port_command("blink"), 14: reset_mac, 1001: port_command("reset-counters"),
         1005: no_hardware("PoE to switch off"), 1006: no_hardware("a transceiver that can test its cable"),
         1007: no_hardware("a power line modem"), 1009: no_hardware("a power line modem"), 1010: no_hardware("a power line modem")})

PWR = T("PWR", "map", None, None, [
    GENERAL, mtu(), F("L2 MTU", "number", "u10065", on="l2mtu", override=1, width=50),
    F("Max L2 MTU", "number", "u10067", on="maxl2mtu", opt=1, ro=1), address(ro=1), *arp(), *LOOP,
    tab("PLC"),
    F("HW Platform", "string", "s7dc", opt=1, ro=1), F("FW Platform", "string", "s7dd", opt=1, ro=1), F("FW Version", "string", "s7de", opt=1, ro=1),
    LINE, F("Network Key", "string", "s7d4", opt=1, ro=1), LINE,
    F("Line Freq", "enm", "u7df", opt=1, ro=1, values=static("", "50Hz", "60Hz")),
    F("Zero Crossing", "enm", "u7e0", opt=1, ro=1, values=static(n0="not yet detected", n4="detected", n8="missing")),
    F("Role", "enm", "u7e2", opt=1, ro=1, values=static("station", "proxy coordinator", "central coordinator")),
    F("Station Count", "number", "u7e4", opt=1, ro=1, **{"def": 4294967295}),
    F("MAC Address", "macaddr", "r7db", opt=1, ro=1), F("CCO MAC", "macaddr", "r7e3", opt=1, ro=1),
    *counters(),
    {"type": "buttonsep"},
    {"name": "Configure...", "type": "contextmenu", "link": [{"dst": "Interface"}], "open": "Interfaces", "tab": "PWR Configure"},
    F("Join", "doit", cmd=1007), F("Leave", "doit", cmd=1010),
    {"type": "buttonsep"},
    F("Reset MAC Address", "doit", cmd=14, nonglobal=1),
    F("Reset Counters", "doit", cmd=1001, nonglobal=1, on="extrastats"),
    STATE_BAR, dyn("non_mgmt", "hastxqueuestats", ON), NOT_X86, L2MTU_SET, L2MTU_MAX,
], hide=1, icons={"0": 83}, inherit="iface", nonaddable=1, nonpublic=1, typevalue=63, ident="interface", rows=lambda: [],
    change=edits("ethernet"))

POWER_CYCLE = T("Power Cycle", "doit", (20, 0), None, [
    F("Interface", "enm", "ufe0001", values=able(524288)),
    F("Duration", "number", "u2706", max=60, postfix="s", **{"def": 5})], cmd=1005)
CABLE_TEST = T("Cable Test", "action", (20, 0), None, [
    F("Status", "enm", "u44c", values=LINK_STATES),
    F("Cable Pairs", "multituple", c=[
        F("", "multinumber", "U464", c=[F("", "enm", values=static("normal", "shorted", "open", "unknown", "line driver", "mismatch"))], title=""),
        F("", "multinumber", "U465", c=[F("", "number", opt=1, postfix="m", **{"def": 4294967295})], title="")])],
    request=[F("Interface", "enm", "ufe0001", nonpublic=1, opt=1, values=INTERFACES)],
    autorefresh=1000, startcmd=1006, pollcmd=1006, cancelcmd=1006, hide=1, nonpublic=1)


# ---- tunnels ----
def remote(ident):
    return F("Remote Address", "addr", ident, "remote-address", allow="4Dv", req=1, width=100)


def keepalive(flag_, interval, retries, width=80, usual=1, **attrs):
    return optional("Keepalive", flag_, F("", "tuple", c=[
        F("", "interval", interval, min=1, **{"def": 10}), F("", "number", retries, min=1, **{"def": 10})], sep=",", separate=1),
        "keepalive", **({"width": width} if width else {}), **{"read": lambda row: row.get("keepalive") or None, **attrs},
        **({"def": 1} if usual else {}))


def dscp(ident):
    return F("DSCP", "enm", ident, "dscp", [F("", "number", max=63)], values=static(n256="inherit"), **{"def": 256})


def fragment():
    # The two choices travel as one bit.
    return F("Dont Fragment", "enm", "b7d8", "dont-fragment", values=static("no", "inherit"),
             write=put("dont-fragment", {"true": "inherit", "false": "no"}))


def tunnel(**names):
    return [F("Clamp TCP MSS", "bool", "b7d6", names.get("clamp", "clamp-tcp-mss"), **{"def": 1}),
            F("Allow Fast Path", "bool", "b7df", names.get("fast", "allow-fast-path"), **{"def": 1})]


# What the EoIP menu does not have, because nothing on this system does it.
EOIP_FIXED = links.LOOP


# The same for EoIPv6. Its outer packets have no bit that could forbid their fragmentation.
EOIPV6_FIXED = {**links.LOOP, "dont-fragment": "no"}


def ethernet_tunnels(kind, path, fixed, names):
    """The rows and the changes of an Ethernet tunnel, which has a menu of its own."""
    def rows():
        return [{**fixed, **row} for row in listed(kind, path)()]

    def change(verb, attrs, row):
        links.refused({key: attrs.pop(key) for key in fixed if key in attrs}, fixed, names)
        if attrs.get("local-address") == "0.0.0.0":
            attrs["local-address"] = ""
        if attrs or verb != "set":
            menu(path, verb, **({".id": row[".id"]} if row else {}), **attrs)
        links.forget()
        return done(attrs.get("name") or row["name"])
    return {"rows": rows, "change": change}


def ethernet_keepalive(**attrs):
    return keepalive("b7d4", "u7d5", "u7d9", write=put("keepalive", {"": "disabled"}),
                     read=lambda row: None if row.get("keepalive") == "disabled" else row.get("keepalive"), **attrs)


EOIP = T("EoIP Tunnel", "map", None, None, [
    GENERAL, sized(**AUTO_MTU), ACTUAL, address(randomdef=1), *arp(**{"def": 1}), LINE,
    F("Local Address", "ipaddr", "u7d1", "local-address", opt=1), remote("m7e1"),
    F("Tunnel ID", "number", "u7d3", "tunnel-id", max=65535, width=50),
    LINE, IPSEC, LINE, ethernet_keepalive(), LINE, dscp("u7d7"), fragment(), *tunnel(), *LOOP,
], name="Interface", inherit="iface", prefix="eoip-tunnel", typevalue=17, ident="interface",
    **ethernet_tunnels("eoip", "interface/eoip", EOIP_FIXED, links.FIXED))
IPIP = T("IP Tunnel", "map", None, None, [
    GENERAL, sized(**AUTO_MTU), ACTUAL, LINE, F("Local Address", "ipaddr", "u3e9", "local-address", opt=1), remote("m7e3"),
    LINE, IPSEC, LINE, keepalive("b7d4", "u7d5", "u7d9"), dscp("u3eb"), fragment(), *tunnel(),
], name="Interface", inherit="iface", prefix="ipip-tunnel", typevalue=21, ident="interface", rows=listed("ipip"), change=edits("ipip"))
GRE = T("GRE Tunnel", "map", None, None, [
    GENERAL, sized(**AUTO_MTU), ACTUAL, LINE, F("Local Address", "ipaddr", "u7d1", "local-address", opt=1), remote("m7e5"),
    LINE, IPSEC, LINE, keepalive("b7d3", "u7d4", "u7d9"), LINE, dscp("u7d5"), fragment(), *tunnel(),
], name="Interface", inherit="iface", prefix="gre-tunnel", typevalue=55, ident="interface", rows=listed("gre"), change=edits("gre"))


# ---- the tunnels of the IPv6 windows ----
def six(name, title, number, fields, **attrs):
    return T(title, "map", None, None, [GENERAL, sized(**{**AUTO_MTU, **attrs.pop("size", {})}), *fields], name="Interface", inherit="iface",
             prefix=name + "-tunnel", typevalue=number, ident="interface", **attrs)


def far6(ident):
    return F("Remote Address", "addr", ident, "remote-address", allow="6Dv", req=1)


def near6(ident):
    return F("Local Address", "ip6addr", ident, "local-address", opt=1)


HIDDEN = {"hide": 1, "nonpublic": 1}
SIX_TO_FOUR = six("6to4", "6to4 Tunnel", 43, [
    LINE, F("Local Address", "ipaddr", "u3e9", "local-address", opt=1),
    F("Remote Address", "union", None, "remote-address", [F("", "ipaddr", "u3ea", zeroinvalid=1), F("", "string", "s7dc", min=1)], opt=1, single=1),
    LINE, SECRET6, LINE, keepalive("b7d4", "u7d5", "u7d9", width=None, usual=0), LINE, dscp("u3eb"), fragment(), tunnel()[0],
], rows=listed("sit"), change=edits("sit"), **HIDDEN)
IPIPV6 = six("ipipv6", "IPIPv6 Tunnel", 56, [
    LINE, near6("a3e9"), far6("m7e4"), LINE, SECRET6, LINE, keepalive("b7d4", "u7d5", "u7d9", width=None), dscp("u3eb"), fragment(), tunnel()[0],
], rows=listed("ip6tnl"), change=edits("ip6tnl"), **HIDDEN)
EOIPV6 = six("eoipv6", "EoIPv6 Tunnel", 57, [
    address(randomdef=1), *arp(**{"def": 1}), LINE, near6("a7d1"), far6("m7e2"), F("Tunnel ID", "number", "u7d3", "tunnel-id", max=4095),
    LINE, SECRET6, LINE, ethernet_keepalive(width=None), dscp("u3eb"), fragment(), tunnel()[0], *LOOP,
], **HIDDEN, **ethernet_tunnels("eoipv6", "interface/eoipv6", EOIPV6_FIXED, {
    **links.FIXED, "dont-fragment": "A bit against fragmentation on IPv6"}))
GRE6 = six("gre6", "GRE6 Tunnel", 59, [
    LINE, near6("a7d1"), far6("m7e6"), LINE, SECRET6, LINE, keepalive("b7d3", "u7d4", "u7d9", width=None), dscp("u3eb"), tunnel()[0],
], size={"width": 50}, rows=listed("ip6gre"), change=edits("ip6gre"))


# ---- VLAN and VXLAN ----
def engine_change(kind, path, own):
    """Bridges and VLANs have a console menu of their own. It takes some of the properties, openros_interfaces the rest."""
    def change(verb, attrs, row):
        # A VLAN whose ID or parent changes is made again. openros_interfaces keeps its number.
        taken = own if verb == "add" else own - {"vlan-id", "interface"}
        extra = {key: attrs.pop(key) for key in list(attrs) if key not in taken}
        name = attrs.get("name") or row["name"]
        if verb == "add":
            ident = menu(path, "add", **attrs)
            ident = ident.get(".id") if isinstance(ident, dict) else ident
        elif attrs or verb != "set":
            menu(path, verb, **{".id": row[".id"], **attrs})
        links.forget()
        if verb in ("add", "set"):
            try:
                size = extra.pop("mtu", "0" if verb == "add" else None)
                if size is not None and (verb, size) != ("add", "0"):
                    links.change(kind, "set", name, {"mtu": size})
                links.options(kind, name, extra)
            except Exception:
                if verb == "add":
                    menu(path, "remove", **{".id": ident or next(item[".id"] for item in menu(path) if item["name"] == name)})
                    links.forget()
                raise
        return done(name)
    return change


VLAN = T("VLAN", "map", None, None, [
    GENERAL, mtu(), address(opt=1, ro=1), *arp(**{"def": 1}), LINE,
    F("VLAN ID", "number", "u7d1", "vlan-id", max=4094, min=1, width=50, **{"def": 1}),
    F("Interface", "enm", "u7d2", "interface", values=VLAN_PARENTS, width=80),
    F("Use Service Tag", "bool", "b7d3", "use-service-tag"), F("MVRP", "bool", "b7d4", "mvrp"),
    F("L3 Hw Offloading", "bool", "b7d5", "l3-hw-offloading", on="prestera", **{"def": 1}),
    OFFLOADED, *LOOP, when("prestera", None, {"type": "syscap", "value": 53}, hide=1),
], name="Interface", icons={"0": 64}, inherit="iface", prefix="vlan", treeon="Interface", typevalue=30, ident="interface",
    rows=listed("vlan", "interface/vlan"),
    change=engine_change("vlan", "interface/vlan", {"name", "vlan-id", "interface", "disabled", "mtu", "comment"}))
VXLAN = T("VXLAN", "map", None, None, [
    GENERAL, mtu(), address(opt=1), *arp(**{"def": 1}), LINE,
    F("VNI", "number", "u1", "vni", max=16777216, min=1, width=50, **{"def": 1}),
    optional("Group", "b5", F("", "union", c=[F("", "ipaddr", "u2"), F("", "ip6addr", "a7")], single=1), "group"),
    optional("Interface", "b6", F("", "enm", "u3", values=INTERFACES), "interface"),
    F("Port", "number", "u4", "port", max=65535, min=1, **{"def": 4789}),
    optional("Local Address", "bb", F("", "addr", "m9", allow="46", req=1, width=100), "local-address"),
    F("Don't Fragment", "enm", "uc", "dont-fragment", values=static(n0="disabled", n1="enabled", n2="auto"), **{"def": 2}),
    F("Max FDB Size", "number", "ue", "max-fdb-size", max=65535, min=1, **{"def": 4096}),
    F("TTL", "number", "uf", "ttl", max=255, values=static("auto"), **{"def": 0}),
    F("VTEPS IP version", "enm", "u8", "vteps-ip-version", values=static(n1="IPv4", n2="IPv6")),
    F("VTEP VRF", "enm", "ua", "vtep-vrf", values=VRFS),
    F("Allow Fast Path", "bool", "bd", "allow-fast-path", **{"def": 1}),
    F("Learning", "bool", "b13", "learning", **{"def": 1}),
    F("Checksum", "bool", "b14", "checksum"),
    F("Remote Checksum Offload", "enm", "u16", "rem-csum", values=static(n0="none", n1="rx", n2="tx", n3="both"), **{"def": 0}),
    LINE,
    optional("Bridge", "b15", F("", "enm", "u11", values=BRIDGES), "bridge"),
    F("Bridge PVID", "number", "u12", "bridge-pvid", max=4094, min=1, on="bridge"),
    F("HW", "bool", "b10", "hw", **{"def": 1}),
    OFFLOADED, *LOOP,
    {"name": "VTEP", "type": "contextmenu", "autostart": 1, "link": [], "open": "Interfaces", "tab": "VTEP"},
    {"name": "FDB", "type": "contextmenu", "autostart": 1, "link": [], "open": "Interfaces", "tab": "FDB"},
    dyn("bridge", "Bridge", ON),
], name="Interface", icons={"0": 64}, inherit="iface", prefix="vxlan", treeon="Interface", typevalue=66, ident="interface",
    rows=listed("vxlan"), change=edits("vxlan"))


def either(name, ident4, ident6, key, **attrs):
    """An address of either family in the field its family has."""
    return F(name, "union", key=key, c=[F("", "ipaddr", ident4), F("", "ip6addr", ident6)], **attrs)


VTEP = T("VTEP", "map", (20, 104), "interface/vxlan/vteps", [
    F("Interface", "enm", "u1", "interface", values=INTERFACES, width=100),
    either("Remote Ip", "u2", "a4", "remote-ip", single=1, width=100),
    OFFLOADED, REMARK, F("", "enable")], name="VTEP", autorefresh=1000, hide=1)
FDB = T("FDB", "map", (20, 113), "interface/vxlan/fdb", [
    either("Remote Ip", "u1", "a2", "remote-ip", ro=1, single=1, width=100),
    F("MAC Address", "macaddr", "r3", "mac-address", ro=1, width=100),
    F("Interface", "enm", "u4", "interface", ro=1, values=INTERFACES, width=100)],
    name="FDB", autorefresh=5000, hide=1, nonaddable=1)

# ---- VRRP, VETH, MACsec, MACVLAN ----
def vrrp_rows():
    rows = []
    live = {row["name"]: row for row in links.view()[0] if row["kind"] == "vrrp"}
    for row in menu("interface/vrrp"):
        # There is a device only while the virtual router runs, and none for one with address=.
        state = {"address-active": "master", "waiting": "backup"}.get(row.get("state"))
        rows.append({"vrf": "main", **live.get(row["name"], {}), **row, "kind": "vrrp", "running": state == "master", "role": state, "mtu": "1500",
                     "parent": row["interface"], "inactive": not row["disabled"] and state is None})
    return rows


def vrrp_change(verb, attrs, row):
    if verb == "add":
        menu("interface/vrrp", "add", **{"disabled": "no", **attrs})
    else:
        menu("interface/vrrp", verb, **{".id": row[".id"], **attrs})
    links.forget()
    return done(attrs.get("name") or row["name"])


VRRP = T("VRRP", "map", None, None, [
    GENERAL, F("MTU", "number", "u10064", "mtu", override=1, ro=1, width=50),
    address(ro=1), *arp(**{"def": 1}),
    tab("VRRP"),
    F("Interface", "enm", "u2", "interface", values=VLAN_PARENTS, width=100),
    F("VRID", "number", "u3", "vrid", max=255, width=45, **{"def": 1}),
    F("Priority", "number", "u4", "priority", max=254, min=1, width=60, **{"def": 100}),
    F("Group Authority", "enm", "u15", "group-authority", values=pair(typed(3), static(n0="none", n4294967295="self")), width=80,
      read=lambda row: row.get("group-authority") or "none"),
    F("Interval", "fixedpoint", "u5", "interval", postfix="s", scale=100, **{"def": 100},
      read=shows(lambda row: str(links.seconds(row["interval"]))), write=lambda text, attrs: attrs.update(interval=links.span(float(text)))),
    F("Preemption Mode", "bool", "b7", "preemption-mode", **{"def": 1}),
    F("V3 Checksum As V2", "bool", "b17", "v3-checksum-as-v2", on="v3"),
    LINE,
    F("Authentication", "enm", "u8", "authentication", radio=1, values=static("none", "simple", "ah"), width=60),
    F("Password", "secret", "s9", "password", max=8, opt=1, width=60),
    LINE,
    F("Version", "enm", "ue", "version", values=static("", "", "2", "3"), **{"def": 3}),
    F("V3 Protocol", "enm", "uf", "v3-protocol", on="v3", values=static("", "IPv4", "IPv6"), **{"def": 1},
      read=lambda row: {"ipv4": "IPv4", "ipv6": "IPv6"}.get(row.get("v3-protocol")), write=put("v3-protocol", {"IPv4": "ipv4", "IPv6": "ipv6"})),
    tab("Conn. Tracking"),
    F("Sync. Connection Tracking", "bool", "b10"),
    F("Remote Address", "ipaddr", "u11", "remote-address", on="conntrack", opt=1),
    F("Conn. Tracking Port", "number", "u16", "connection-tracking-port", max=65535, **{"def": 8275}),
    F("Conn. Tracking Mode", "enm", "u17", "connection-tracking-mode", values=static("passive/active", "active/active"), **{"def": 0},
      read=lambda row: row.get("connection-tracking-mode", "").replace("-", "/"),
      write=lambda text, attrs: attrs.update({"connection-tracking-mode": text.replace("/", "-")})),
    tab("Scripts"), F("On Master", "script", "sd", "on-master"), F("On Backup", "script", "sc", "on-backup"),
    {"type": "numflag", "id": "ua", "c": {"1": ["master", "M"], "2": ["backup", "B"], "3": ["failure", "F"]}},
    when("v3", "Version", {"type": "number", "value": [3]}), when("conntrack", "Sync. Connection Tracking", ON),
], name="Interface", icons={"0": 64}, inherit="iface", prefix="vrrp", treeon="Interface", typevalue=3, ident="interface",
    rows=vrrp_rows, change=vrrp_change)


def addresses(name, ident, key, allow="46/", **attrs):
    return F(name, "multi", ident, key, [F("", "addr", allow=allow, req=1)], **attrs)


VETH = T("VETH", "map", None, None, [
    GENERAL, LINE, address(opt=1), F("Container MAC Address", "macaddr", "r3ef", "container-mac-address", opt=1),
    addresses("Address", "M3eb", "address"),
    F("Gateway", "addr", "m3ea", "gateway", allow="4"), F("IPv6 Gateway", "addr", "m3ec", "gateway6", allow="6"),
    F("DHCP", "bool", "b3ed", "dhcp"),
    F("DHCP Address", "addr", "m3ee", allow="46/", opt=1, req=1, ro=1),
], name="Interface", inherit="iface", pred={"type": "syscap", "value": 2}, prefix="veth", typevalue=71, ident="interface",
    rows=listed("veth"), change=edits("veth"))


def macsec_rows():
    live = {row["name"]: row for row in links.view()[0]}
    rows = []
    for row in menu("interface/macsec"):
        # The device exists only while the key agreement runs.
        name = row.get("actual-interface") or "macsec-" + row["interface"]
        rows.append({**live.get(name, {"kind": "macsec", "running": False, "vrf": "main"}), **row, "name": name,
                     "mtu": row.get("mtu") or row.get("actual-mtu") or "1468",
                     "inactive": not row["disabled"] and name not in live})
    return rows


PROFILE = "interface/macsec/profile"
# The profile that is there from the start. The menu gets it with its first use.
FIRST = {"name": "default", "server-priority": "10"}


def profiles():
    rows = menu(PROFILE)
    own = next((row for row in rows if row["name"] == "default"), {**FIRST, ".id": None})
    return [{**own, ".id": "*1", "real": own[".id"]}, *(row for row in rows if row["name"] != "default")]


def profile_change(verb, attrs, row):
    if row and row["name"] == "default":
        if verb != "set" or "name" in attrs:
            raise ValueError("The default profile keeps its name and cannot be removed")
        if row["real"] is None:
            menu(PROFILE, "add", **{**FIRST, **attrs})
            return row
    result = menu(PROFILE, verb, **({".id": row.get("real", row[".id"])} if row else {}), **attrs)
    return result if verb == "add" else row


def macsec_change(verb, attrs, row):
    if verb == "add" and attrs.setdefault("profile", "default") == "default" and not any(item["name"] == "default" for item in menu(PROFILE)):
        menu(PROFILE, "add", **FIRST)
    name = attrs.pop("name", "")
    if name and (row or not re.fullmatch(r"macsec\d*", name)):
        raise ValueError("A MACsec interface is named by the system")
    start = verb == "add" and attrs.get("disabled", "false") == "false"
    if start:
        # The menu wants to see a new link before it starts it.
        attrs["disabled"] = "true"
    result = menu("interface/macsec", verb, **({".id": row[".id"]} if row else {}), **attrs)
    if start:
        try:
            menu("interface/macsec", "enable", **{".id": result[".id"]})
        except Exception:
            menu("interface/macsec", "remove", **{".id": result[".id"]})
            raise
    links.forget()
    return result if verb == "add" else row


MACSEC = T("MACsec", "map", None, None, [
    GENERAL, sized(**{"def": 1468, "width": None}), address(ro=1), LINE,
    F("Interface", "enm", "u1", "interface", values=typed(1), width=100),
    F("Hardware Offload", "bool", "b6", "hardware-offload", read=lambda row: row.get("hardware-offload", "off") != "off",
      write=put("hardware-offload", {"true": "mac", "false": "off"})),
    F("CAK", "raw", "r3", "cak"), F("CKN", "raw", "r4", "ckn"),
    F("Profile", "enm", "u5", "profile", values=dynamic(130, 6)),
    LINE, F("Status", "string", "s2", "status", ro=1, width=100), OFFLOADED,
    {"name": "Profiles", "type": "contextmenu", "autostart": 1, "link": [], "open": "Interfaces", "tab": "Profiles"},
], name="Interface", inherit="iface", pred={"type": "not", "pred": {"type": "arch", "value": "smips"}}, prefix="macsec",
    treeon="Interface", typevalue=65, ident="interface", rows=macsec_rows, change=macsec_change)
PROFILES = T("Profiles", "map", (130, 6), None, [
    F("Name", "string", "sfe0010", "name", width=100),
    F("Server Priority", "number", "u2", "server-priority", max=255, width=100),
    F("", "preset", c=[F("", "bool", "bfe000d", ro=1, read=lambda row: row["name"] == "default")])],
    name="MKA Profile", hide=1, nameval="Name", rows=profiles, change=profile_change, pred={"type": "not", "pred": {"type": "arch", "value": "smips"}})
MACVLAN = T("MACVLAN", "map", None, None, [
    GENERAL, mtu(), address(opt=1), LINE, F("Interface", "enm", "u7d1", "interface", values=able(2)),
    F("Mode", "enm", "u7d2", "mode", values=static(n1="private", n4="bridge")),
], name="Interface", icons={"0": 64}, inherit="iface", prefix="macvlan", treeon="Interface", typevalue=75, ident="interface",
    rows=listed("macvlan"), change=edits("macvlan"))

# ---- Bonding ----
BOND_MODES = static("balance rr", "active backup", "balance xor", "broadcast", "802.3ad", "balance tlb", "balance alb")
SLAVES = able(8192)


def several(name, ident, key, values, **attrs):
    return F(name, "multinumber", ident, key, [F("", "enm", values=values)], **attrs)


def chosen(request, reply=None):
    """The name of the interface a request is about."""
    number = request.one(U, STD_ID, 0)
    name = next((name for name, known in interfaces().items() if known == number), None)
    if name is None:
        raise ValueError("Select an interface")
    return name


BOND_STATUS = [
    F("Mode", "enm", "u1", "mode", opt=1, ro=1, values=BOND_MODES, **{"def": 4294967295}),
    several("Active Ports", "U2", "active-ports", INTERFACES, ro=1, width=100),
    several("Inactive Ports", "U3", "inactive-ports", INTERFACES, ro=1, width=100), LINE,
    F("LACP System ID", "macaddr", "r4", "lacp-system-id", opt=1, ro=1),
    F("LACP System Priority", "number", "u5", "lacp-system-priority", opt=1, ro=1),
    F("LACP Partner System ID", "macaddr", "rc8", "lacp-partner-system-id", opt=1, ro=1)]


def bond_ports(name):
    return [row for row in menu("interface/monitor-slaves") if row.get("bonding") == name]


def bond_status(request, reply, row):
    name = chosen(request)
    bond = next((item for item in links.view()[0] if item["name"] == name and item["kind"] == "bonding"), None)
    if bond is None:
        raise ValueError("Select a bonding interface")
    return fill({"type": "item", "c": BOND_STATUS}, bond_facts(bond), reply, Names())


def bond_facts(bond):
    ports = bond_ports(bond["name"])
    lacp = bond["mode"] == "802.3ad"
    values = {"mode": bond["mode"], "active-ports": [p["interface"] for p in ports if p.get("active")],
              "inactive-ports": [p["interface"] for p in ports if not p.get("active")]}
    if lacp:
        values["lacp-system-id"] = next((p["system-id"] for p in ports if p.get("system-id")), bond.get("mac-address"))
        values["lacp-system-priority"] = next((p["system-priority"] for p in ports if p.get("system-priority")), bond["lacp-system-priority"])
        partner = next((p["partner-system-id"] for p in ports if p.get("active") and p.get("partner-system-id")), None)
        if partner and partner != "00:00:00:00:00:00":
            values["lacp-partner-system-id"] = partner
    return values


BONDING = T("Bonding", "map", None, None, [
    GENERAL, mtu(), address(ro=1), *arp(**{"def": 1}),
    optional("Forced. MAC Address", "b7de", F("", "macaddr", "r7dd"), "forced-mac-address"),
    tab("Bonding"),
    several("Slaves", "U7d1", "slaves", SLAVES, min=1, width=120),
    F("Mode", "enm", "u7d2", "mode", values=BOND_MODES, width=80),
    F("Primary", "enm", "u7d3", "primary", on="backuplink", values=default(0, "none", SLAVES)),
    F("Link Monitoring", "enm", "u7d4", "link-monitoring", values=static("none", "arp", "mii"), **{"def": 2}),
    F("Transmit Hash Policy", "enm", "u7db", "transmit-hash-policy",
      values=static("layer 2", "layer 3 and 4", "layer 2 and 3", "encap 2 and 3", "encap 3 and 4")),
    F("Min. Links", "number", "u7dc", "min-links"), LINE,
    F("Down Delay", "number", "u7d8", "down-delay", postfix="ms"), F("Up Delay", "number", "u7d9", "up-delay", postfix="ms"),
    F("LACP Rate", "enm", "u7da", "lacp-rate", values=static("30 s", "1 s")),
    F("LACP User Key", "number", "u7e1", "lacp-user-key", max=1023, opt=1),
    F("MLAG Id", "number", "u7df", opt=1),
    F("LACP Mode", "enm", "u7e2", "lacp-mode", values=static("passive", "active"), **{"def": 1}),
    optional("LACP System Id", "b7e3", F("", "macaddr", "r7e0"), "lacp-system-id"),
    F("LACP System Priority", "number", "u7e4", "lacp-system-priority", max=65535, min=1, **{"def": 65535}), LINE,
    {"type": "deck", "selon": "Link Monitoring", "panes": [
        {"vals": [1], "c": [F("ARP Interval", "number", "u7d5", "arp-interval", postfix="ms", **{"def": 100}),
                            F("ARP IP Targets", "multiipaddr", "U7d6", "arp-ip-targets", [F("", "ipaddr")])]},
        {"vals": [2], "c": [F("MII Interval", "number", "u7d7", "mii-interval", postfix="ms", **{"def": 100})]}]},
    tab("Status", combine=1),
    {"type": "status", "path": [20, 109], "cmd": 1, "c": [{k: v for k, v in node.items() if k != "_key"} for node in BOND_STATUS]},
    {"name": "Monitor Slaves", "type": "contextmenu", "autostart": 1, "link": [{"dst": "Bonding Interface"}], "open": "Interfaces",
     "tab": "Monitor Slaves"},
    when("backuplink", "Mode", {"type": "number", "value": [1, 5, 6]}),
], name="Interface", inherit="iface", prefix="bonding", typevalue=40, ident="interface", rows=listed("bonding"), change=edits("bonding"))


def monitor_slaves(task):
    name = task.attrs.get("bonding")
    while not task.stopped.is_set():
        for row in bond_ports(name):
            task.row(row, interfaces().get(row["interface"], 0))
        task.wait(1)


MONITOR = command("Monitor Slaves", "query", (20, 109), monitor_slaves, [F("Bonding Interface", "enm", "ufe0001", "bonding", values=typed(40))], [
    F("Port", "enm", "u6", "interface", values=INTERFACES, width=80), F("Key", "number", "u66", "key", opt=1, width=55),
    F("Flags", "string", "s67", "flags", width=55), F("Partner System ID", "macaddr", "rc8", "partner-system-id", opt=1, width=80),
    F("Partner System Priority", "number", "uc9", "partner-system-priority", opt=1, width=55),
    F("Partner Key", "number", "uca", "partner-key", opt=1, width=55), F("Partner Flags", "string", "scb", "partner-flags", width=55),
    F("Active", "flag", "b7", "active", hint="A"),
    F("Partner", "flag", "b8", hint="P", read=lambda row: row.get("partner-system-id") not in (None, "", "00:00:00:00:00:00"))],
    rows=POLL, run={1: bond_status}, **MEASURES)

LOOPBACK = T("Loopback", "map", None, None, [], hide=1, inherit="iface", nonaddable=1, nonpublic=1, typevalue=76,
             ident="interface", rows=listed("loopback"), change=edits("ethernet"))
VRF = T("VRF", "map", None, None, [], hide=1, inherit="iface", nonaddable=1, nonpublic=1, ro=1, typevalue=77,
        ident="interface", rows=listed("vrf"), change=edits("ethernet"))

# ---- interface lists and Detect Internet ----
OWN_LISTS = dynamic(20, 90, pred={"type": "slot", "pred": OFF, "slot": "default"})
LIST_TABLE = T("Interface Lists", "map", (20, 90), "interface/list", [
    F("Name", "string", "sfe0010", "name", min=1, width=150),
    # A lone separator makes an empty list, which the original sends too.
    several("Include", "U1", "include", LISTS, read=lambda row: row.get("include") or ","),
    several("Exclude", "U2", "exclude", LISTS, read=lambda row: row.get("exclude") or ","), REMARK,
    # The lists that are always there are marked, so that the client does not offer them as a target.
    F("", "preset", c=[F("", "bool", "bfe000d", "builtin", ro=1)])],
    name="Interface List", hide=1, nameval="Name", prefix="list")
MEMBERS = T("Interface List", "map", (20, 91), "interface/list/member", [
    F("List", "enm", "u2", "list", values=OWN_LISTS, width=150), F("Interface", "enm", "u1", "interface", values=INTERFACES, width=150),
    ENABLE, AUTOMATIC, REMARK,
    {"name": "Lists", "type": "contextmenu", "autostart": 1, "link": [], "open": "Interfaces", "tab": "Interface Lists"},
    {"type": "filter", "filteron": "List", "values": OWN_LISTS}],
    name="Interface List Member", nameval={"type": "concat", "first": "List", "second": "Interface", "sep": "/"})
DETECT = "interface/detect-internet"


def detected():
    shown = {row["name"] for row in links.view()[0]}
    return [row for row in menu(DETECT + "/state") if row["selected"] and row["interface"] in shown]


DETECTED = T("Detect Internet State", "map", (132, 2), DETECT + "/state", [
    F("Interface", "enm", "ufe0001", "interface", values=INTERFACES, width=120),
    F("State", "enm", "u1", "state", values=static("no link", "unknown", "lan", "wan", "internet", "slave"), width=100)],
    hide=1, ro=1, ident="interface", rows=detected)
DETECTION = T("Detect Internet", "item", (132, 1), DETECT, [
    *(F(name + " Interface List", "enm", ident, name.lower() + "-interface-list", values=LISTS)
      for name, ident in (("Detect", "u1"), ("LAN", "u2"), ("WAN", "u3"), ("Internet", "u4"))),
    F("Cloud Request Interval", "interval", "u5", "cloud-request-interval", max=86400, min=60,
      write=lambda text, attrs: attrs.update({"cloud-request-interval": f"{round(links.seconds(text))}s"})),
    {"name": "Interface Statuses", "type": "contextmenu", "autostart": 1, "link": [], "open": "Interfaces", "tab": "Detect Internet State"}])

# ---- LTE ----
LTE_MENU = "interface/lte"
MODEMS = typed(58)
BAR = {"poor": "#ff0000", "fair": "#ffb20d", "good": "#ffff48", "excellent": "#42d342"}


def lte_rows():
    live = {row["name"]: row for row in links.view()[0]}
    return [{**live.get(row["name"], {"kind": "lte"}), **row} for row in menu(LTE_MENU)]


def lte_change(verb, attrs, row):
    if verb == "remove":
        raise ValueError("Unplug the modem to remove its interface")
    if set(attrs) & {"comment", "name"}:
        links.change("ethernet", "set", row["name"], {key: attrs.pop(key) for key in ("comment", "name") if key in attrs})
    if attrs or verb != "set":
        menu(LTE_MENU, verb, **{".id": row[".id"], **attrs})
    links.forget()
    return done(row["name"])


def measure(name, ident, on, key, levels, scale=1, read=None, **attrs):
    """A signal reading drawn as a bar. levels gives the end of each colour."""
    def reading_(row):
        return str(round(float(re.match(r"-?[\d.]+", str(row[key]))[0]) * scale))
    return F(name, "numbar", ident, on=on, opt=1, read=shows(read or reading_), **attrs, **({"scale": scale} if scale != 1 else {}),
             colors=[{"color": BAR[label], "label": label, "level": level} for label, level in {**levels, "excellent": 2147483647}.items()])


def seen(name, type, ident, on, key=None, **attrs):
    return F(name, type, ident, key, on=on, opt=1, ro=1, **attrs)


def hidden(name, type, ident, **attrs):
    return F(name, type, ident, nonpublic=1, **attrs)


def capability(name, type, ident, on, read=None):
    return F(name, type, ident, on=on, ro=1, **({"read": read} if read else {}))


NO_LEVEL = {"def": 2147483648}
STRENGTH, NOISE = {"poor": 5, "fair": 15, "good": 25}, {"poor": 0, "fair": 13, "good": 20}
QUALITY = {"poor": 0, "fair": 50, "good": 100}
CAPABILITIES = [
    capability("Modem Bus Location", "string", "s1", "mblocation"), capability("APN Address Family", "string", "s4", "aafamily"),
    capability("RAT Modes", "string", "s6", "ratmodes"), capability("LTE Bands", "string", "s8", "ltebands"),
    capability("NR Bands", "string", "s9", "nrbands"), capability("Max APN Count", "number", "u5", "apncount"),
    capability("Passthrough", "bool", "ba", "passthr"), capability("Firmware Update", "bool", "bc", "fwupdate"),
    capability("LTE Attach Config", "bool", "bd", "attconfig"), capability("AT Chat", "bool", "be", "atchat"),
    capability("Cell Scan", "bool", "b2", "cscan"), capability("Network Scan", "bool", "b3", "nscan"),
    capability("Roaming Barring", "bool", "b11", "roaming"), capability("Band Selection", "bool", "b7", "bselection"),
    capability("eSIM Detected", "bool", "bb", "hasesim"),
    *(dyn(node["on"], node["name"], {"string": TEXT, "number": SOME, "bool": ON}[node["type"]]) for node in [
        {"on": on, "name": name, "type": kind_} for on, name, kind_ in (
            ("mblocation", "Modem Bus Location", "string"), ("aafamily", "APN Address Family", "string"), ("ratmodes", "RAT Modes", "string"),
            ("ltebands", "LTE Bands", "string"), ("nrbands", "NR Bands", "string"), ("apncount", "Max APN Count", "number"),
            ("passthr", "Passthrough", "bool"), ("fwupdate", "Firmware Update", "bool"), ("attconfig", "LTE Attach Config", "bool"),
            ("atchat", "AT Chat", "bool"), ("cscan", "Cell Scan", "bool"), ("nscan", "Network Scan", "bool"),
            ("roaming", "Roaming Barring", "bool"), ("bselection", "Band Selection", "bool"), ("hasesim", "eSIM Detected", "bool"))]),
]


def modem(request):
    name = chosen(request)
    row = next((row for row in menu(LTE_MENU) if row["name"] == name), None)
    if row is None:
        raise ValueError("Select an LTE modem")
    return row


def capabilities(request, reply, row):
    """What is known of the modem without asking it."""
    modem(request)
    return reply.add(B, 0x2, True).add(B, 0x3, True)


LTE = T("LTE", "map", None, None, [
    hidden("netmode", "bool", "b407", read=lambda row: True), GENERAL,
    mtu(values=static("auto")), hidden("band", "bool", "b3f8"), hidden("nr_band", "bool", "b40e"), LINE,
    F("Network Mode", "set", "u3ff", "network-mode", compact=1, on="netmode", values=dynamic(20, 105),
      read=lambda row: "" if row.get("network-mode") == "any" else row.get("network-mode"),
      write=lambda text, attrs: attrs.update({"network-mode": text or "any"})),
    F("LTE Bands", "multinumber", "U40c", on="band", c=[F("", "enm", values=dynamic(20, 85))]),
    F("NR Bands", "multinumber", "U40f", on="nr_band", c=[F("", "enm", values=dynamic(20, 103))]), LINE,
    F("PIN", "secret", "s3ee", opt=1), F("Operator", "string", "s406", "operator", opt=1),
    F("Modem Init", "opt", "b40d", c=[F("", "string", "s3ef")]),
    several("APN Profile", "U405", "apn-profile", dynamic(20, 102)),
    hidden("allow roaming", "bool", "b408", read=lambda row: True),
    F("Allow Roaming", "bool", "b3fd", "allow-roaming", on="allow roaming", **{"def": 1}),
    {**LINE, "on": "manuf"},
    seen("Manufacturer", "string", "s2", "manuf", "manufacturer", cols=10), seen("Model", "string", "s3", "model", "model"),
    seen("Revision", "string", "s4", "rev", "revision"), seen("Serial Number", "string", "s5", "serial"),
    tab("Status", combine=1),
    seen("Registration Status", "string", "s6", "status", "registration-status"), seen("PIN Status", "string", "s1", "pinstatus", "pin-status"),
    hidden("functionality", "number", "u8", opt=1, ro=1, **{"def": 4294967295}),
    seen("Functionality", "enm", "u8", "func", values=static("minimum", "full", "tx rf disabled", "rx rf disabled", "tx and rc rf disabled"),
         read=shows(lambda row: {"hardware on, software on": "full"}.get(row["functionality"], "tx and rc rf disabled") if row["functionality"] else None),
         **{"def": 4294967295}),
    tab("Cellular"),
    seen("Current Operator", "string", "s9", "curop", "current-operator"), seen("LAC", "number", "u14", "lac", "lac"),
    seen("Current Cell ID", "number", "u13", "curid", "current-cell-id"), seen("eNB ID", "number", "u26", "enbid", "enb-id"),
    seen("Sector ID", "number", "u1f", "sectorid", "sector-id"), seen("PHY Cell ID", "number", "u15", "phycellid", "phy-cell-id"),
    seen("Roaming", "bool", "b25", "roaming", "roaming"), seen("Access Technology", "string", "s10", "tech", "access-technology"),
    seen("Data Class", "string", "s3b", "class", "data-class"), seen("Frame Error Rate", "string", "s12", "erate", "frame-error-rate"),
    seen("User Command", "string", "s11", "cmd"), {**LINE, "on": "curid"},
    seen("IMEI", "string", "s17", "imei"), seen("IMSI", "string", "s16", "imsi"), seen("ICCID", "string", "s18", "iccid"),
    seen("Subscriber Number", "string", "s1e", "subscribern"), {**LINE, "on": "imei"},
    seen("EARFCN", "string", "s1d", "earfcn", "earfcn"), seen("Primary Band", "string", "s28", "primaryband", "primary-band"),
    hidden("hascaband", "bool", "b5a"), seen("CA Band", "multistring", "S27", "hascaband", c=[F("", "string")]),
    hidden("hasulband", "bool", "b4d"), seen("UL CA Band", "multistring", "S23", "hasulband", c=[F("", "string")]),
    hidden("sessionuptime", "number", "u21", opt=1, ro=1),
    seen("Session Uptime", "age", "u21", "hassessuptime", _past=1, read=shows(lambda row: f"{int(row['session-uptime'])}s")),
    measure("RSSI", "u19", "rssi", "rssi", {"poor": 10, "fair": 20, "good": 30}, max=40, offset=95, postfix="dBm",
            # The modem answers with a step from 0 to 31.
            read=lambda row: str(-113 + 2 * int(row["rssi"]))),
    measure("RSRP", "u1a", "rsrp", "rsrp", STRENGTH, max=30, offset=105, postfix="dBm"),
    hidden("sinr", "number", "u1c", opt=1, ro=1, **NO_LEVEL),
    measure("SINR", "u1c", "sinr", "sinr", NOISE, max=25, postfix="dB", **NO_LEVEL),
    measure("RSRQ", "u1b", "rsrq", "rsrq", QUALITY, 10, max=200, offset=200, postfix="dB"),
    hidden("rscp", "number", "u31", opt=1, ro=1, **NO_LEVEL),
    measure("RSCP", "u31", "rscp", "rscp", {"poor": 15, "fair": 25, "good": 40}, max=55, offset=100, postfix="dBm", **NO_LEVEL),
    hidden("ecio", "number", "u29", opt=1, ro=1, **NO_LEVEL),
    measure("EC/IO", "u29", "ecio", "ec-io", {"poor": 0, "good": 40}, 10, max=100, offset=100, postfix="dB", **NO_LEVEL),
    seen("CQI", "number", "u24", "cqi", **{"def": 4294967295}), seen("RI", "number", "u2e", "ri"), seen("MCS", "number", "u30", "mcs", **NO_LEVEL),
    {**LINE, "on": "nrrsrp"},
    measure("NR RSRP", "u48", "nrrsrp", "nr-rsrp", STRENGTH, max=30, offset=105, postfix="dBm"),
    hidden("nrsinr", "number", "u4a", opt=1, ro=1, **NO_LEVEL),
    measure("NR SINR", "u4a", "nrsinr", "nr-sinr", NOISE, max=25, postfix="dB", **NO_LEVEL),
    measure("NR RSRQ", "u49", "nrrsrq", "nr-rsrq", QUALITY, 10, max=200, offset=200, postfix="dB"),
    tab("Capabilities"), {"type": "status", "path": [20, 61], "cmd": 1022, "c": CAPABILITIES},
    {"name": "Scan...", "type": "contextmenu", "autostart": 1, "link": [{"dst": "Interface"}], "open": "Interfaces", "tab": "LTE Scanner"},
    {"name": "Cell Monitor...", "type": "contextmenu", "autostart": 1, "link": [{"dst": "Interface"}], "open": "Interfaces",
     "tab": "LTE Cell Monitor"},
    {"name": "Upgrade Firmware", "type": "contextmenu", "link": [{"dst": "Interface"}], "open": "Interfaces", "tab": "LTE Firmware Upgrade"},
    {"name": "LTE APNs", "type": "contextmenu", "autostart": 1, "globalbutton": 1, "link": [], "open": "Interfaces", "tab": "LTE APNs"},
    {"name": "eSIM", "type": "contextmenu", "autostart": 1, "globalbutton": 1, "link": [], "open": "LTE eSIM", "tab": "LTE eSIM"},
    *(dyn(name, on, TEXT) for name, on in (
        ("status", "Registration Status"), ("pinstatus", "PIN Status"), ("manuf", "Manufacturer"), ("model", "Model"), ("rev", "Revision"),
        ("serial", "Serial Number"), ("curop", "Current Operator"), ("tech", "Access Technology"), ("class", "Data Class"),
        ("erate", "Frame Error Rate"), ("cmd", "User Command"), ("earfcn", "EARFCN"), ("primaryband", "Primary Band"), ("imei", "IMEI"),
        ("imsi", "IMSI"), ("iccid", "ICCID"), ("subscribern", "Subscriber Number"))),
    *(dyn(name, on, SOME) for name, on in (
        ("curid", "Current Cell ID"), ("rssi", "RSSI"), ("rsrp", "RSRP"), ("rsrq", "RSRQ"), ("ri", "RI"), ("nrrsrp", "NR RSRP"),
        ("nrrsrq", "NR RSRQ"), ("enbid", "eNB ID"), ("sectorid", "Sector ID"), ("lac", "LAC"), ("hassessuptime", "sessionuptime"),
        ("phycellid", "PHY Cell ID"))),
    *(dyn(name, on, {"type": "not", "pred": {"type": "number", "value": [2147483648]}}) for name, on in (
        ("sinr", "sinr"), ("rscp", "rscp"), ("ecio", "ecio"), ("mcs", "MCS"), ("nrsinr", "nrsinr"))),
    dyn("cqi", "CQI", UNSET), dyn("func", "functionality", UNSET), dyn("roaming", "Roaming", ON),
    *(dyn(name, name, ON) for name in ("netmode", "allow roaming", "band", "nr_band", "hascaband", "hasulband")),
], name="Interface", inherit="iface", nonaddable=1, removable=1, typevalue=58, ident="interface", rows=lte_rows, change=lte_change)


def lte_cells(task):
    """The serving cell as last reported. Asking the modem again takes a refresh of the LTE menu."""
    name = task.attrs["interface"]
    while not task.stopped.is_set():
        for row in menu("interface/lte-cell-monitor"):
            if row["interface"] == name:
                task.row({**next(item for item in menu(LTE_MENU) if item["name"] == name), **row}, 0)
        task.wait(2)


def refused(message):
    def work(task):
        raise ValueError(message)
    return work


LTE_PORT = F("Interface", "enm", "ufe0001", "interface", values=MODEMS)
LTE_UPGRADE = command("LTE Firmware Upgrade", "action", (20, 61), refused("OpenROS has no firmware for this modem. Use the tool of its maker"), [
    F("Interface", "enm", "ufe0001", "interface", nonpublic=1, values=MODEMS), F("Upgrade", "bool", "b1", "upgrade"), LINE,
    dyn("upgr", "Upgrade", ON), dyn("nupgr", "Upgrade", OFF)], [
    F("Installed Version", "string", "s4", cols=10), F("Latest Version", "string", "s5", cols=10), F("Status", "string", "s3"),
    F("Note", "string", "s7", cols=10)], start=1003, poll=1002, cancel=1021, hide=1, nonpublic=1)
LTE_CELLS = command("LTE Cell Monitor", "query", (20, 61), lte_cells, [LTE_PORT, F("Max Age", "interval", "u2", "max-age", **{"def": 10})], [
    F("PHY Cell ID", "number", "u15", "phy-cell-id", width=60), F("Band", "string", "s28", "primary-band", opt=1, width=60),
    F("PSC", "number", "u32", opt=1, width=55, **NO_LEVEL), F("EARFCN", "string", "s1d", "earfcn", opt=1, width=55),
    F("RSRP", "integer", "u1a", "rsrp", opt=1, postfix="DBm", width=55), F("RSRQ", "fixedpoint", "u1b", "rsrq", opt=1, postfix="DB", scale=10, width=55),
    F("RSSI", "integer", "u19", opt=1, postfix="DBm", width=55, read=shows(lambda row: str(-113 + 2 * int(row["rssi"])))),
    F("SINR", "integer", "u1c", "sinr", opt=1, postfix="DB", width=55, **NO_LEVEL),
    F("RSCP", "integer", "u31", "rscp", opt=1, postfix="DBm", width=55, **NO_LEVEL), F("Age", "number", "u39", "age", postfix="s", width=60)],
    start=6, rows=5, cancel=7, **MEASURES)
APN = T("LTE APNs", "map", (20, 102), LTE_MENU + "/apn", [
    F("Name", "string", "sfe0010", "name", width=65), F("APN", "string", "sc", "apn", width=100),
    F("IP Type", "enm", "u1", "ip-type", values=static(n1="Auto", n2="IPv4", n3="IPv6"), alias={"ipv4v6": "Auto"}, width=45, **{"def": 2}),
    F("Use Peer DNS", "bool", "bb", "use-peer-dns", width=65, **{"def": 1}),
    F("Use Network APN", "bool", "bf", "use-network-apn", width=65, **{"def": 1}),
    F("Add Default Route", "bool", "b9", "add-default-route", width=65, **{"def": 1}),
    F("Default Route Distance", "number", "ua", "default-route-distance", min=1, on="add-def-route", **{"def": 2}),
    F("IPv6 Interface", "enm", "u8", values=default(0, "none", INTERFACES)), LINE,
    F("Authentication", "enm", "u2", "authentication", values=static(n0="none", n1="CHAP", n2="PAP"), width=65),
    F("User", "string", "s3", "user", on="auth", width=65), F("Password", "secret", "s4", "password", on="auth"), LINE,
    F("Passthrough Interface", "enm", "u5", values=default(0, "none", able(2)), width=120),
    F("Passthr. MAC Address", "opt", "b7", c=[F("", "macaddr", "r6")], inv=1, on="pass", width=100),
    F("Passthr. Subnet Size", "number", "u10", max=32, min=16, on="pass", values=static(n0="auto", n32="32")),
    REMARK, {"type": "preset"}, when("add-def-route", "Add Default Route", ON), dyn("auth", "Authentication", SOME),
    dyn("pass", "Passthrough Interface", SOME)], name="LTE APN", hide=1, nameval="Name", prefix="apn")
LTE_SCAN = command("LTE Scanner", "query", (20, 61), refused("This modem cannot search for networks through its MBIM interface"), [LTE_PORT], [
    F("Operator", "string", "sb", width=100), F("MCC MNC", "string", "sc", width=60), F("Access Technology", "string", "s10", width=60),
    F("RSSI", "integer", "u19", opt=1, postfix="dBm", width=60), F("current", "flag", "bd", band=1, hint="C"),
    F("available", "flag", "be", band=1, hint="A"), F("forbidden", "flag", "bf", band=1, hint="F")],
    rows=1004, name="Cell Operator", nameval="Operator", run={1022: capabilities})


def names_table(title, path, name, *names):
    """A short list the LTE form chooses from."""
    return T(title, "map", path, None, [F("Name", "string", "sfe0010", ro=1, read=lambda row: row["name"])], name=name, hide=1,
             nameval="Name", nonpublic=1, rows=lambda: [{".id": f"*{n + 1:X}", "name": label} for n, label in enumerate(names)] if menu(LTE_MENU) else [])


def modem_rows():
    return [{**row, "modem-mode": "mbim" if row["mode"] == "mbim" else None} for row in menu(LTE_MENU + "/settings")]


def modem_mode(text, attrs):
    if text not in ("auto", "mbim"):
        raise ValueError("Only MBIM modems are supported")
    found = menu(LTE_MENU)
    if not found:
        raise ValueError("No MBIM modem is connected")
    attrs.update(mode="mbim", interface=found[0]["name"])


MODEM = T("Modem", "item", (20, 107), LTE_MENU + "/settings", [
    F("Mode", "enm", "u4", "modem-mode", values=static(n1="auto", n2="serial", n3="mbim"), write=modem_mode),
    F("eSIM Channel", "enm", "ud", values=static("auto", "AT")), F("Firmware Path", "string", "s5"),
    F("SIM Slot", "enm", "u1", on="sim-slot", values=dynamic(20, 108)), F("SIM Link", "enm", "u10", on="sim-link", values=dynamic(20, 131)),
    F("External Antenna", "enm", "u6", on="antennaswitch", values={
        "type": "enumfilter", "filters": [{"id": 2}, {"id": 1}, {"id": 3}, {"id": 4}, {"id": 0, "pred": {"type": "syscap", "value": 49}}],
        "values": static(n0="auto", n1="main", n2="div", n3="both", n4="none")}),
    F("External Antenna Selected", "enm", "u64", on="antennaswitchauto", opt=1, ro=1,
      values=static(n0="none", n1="main", n2="div", n3="both", n4="none")),
    *(when(name, None, {"type": "syscap", "value": number}, hide=1) for name, number in (("sim-slot", 47), ("sim-link", 107), ("antennaswitch", 48))),
    dyn("antennaswitchauto", "External Antenna", {"type": "number", "value": [0]}, oron="antennaswitch")], rows=modem_rows)


def antenna_scan(request, reply, row):
    raise ValueError("This router has no switch for modem antennas")


ANTENNA = T("Antenna Scan", "action", (20, 106), None, [
    F("Best External Antenna", "enm", "u64", opt=1, values=static(n0="auto", n1="main", n2="div", n3="both", n4="none")),
    {"type": "statusbar", "c": [F("", "string", "sfe0010")]}], autorefresh=1000, cancelcmd=CANCEL, pollcmd=START, startcmd=START,
    pred={"type": "not", "pred": {"type": "or", "pred": [{"type": "not", "pred": {"type": "syscap", "value": number}} for number in (49, 5)]}},
    run={START: antenna_scan})
PWR_SETUP = T("PWR Configure", "doit", (20, 0), None, [
    F("Interface", "enm", "ufe0001", values=typed(63)), LINE,
    F("Network Key", "opt", "b7d0", c=[F("", "string", "s7d1")]), F("Network Password", "opt", "b7d2", c=[F("", "string", "s7d3")]),
    F("PLC CCO Selection Mode", "enm", "u7da", values=static("auto", "never", "always"))], cmd=1009, hide=1, nonpublic=1)

# ---- Bridge ----
BR = "interface/bridge"
# Interfaces that can be in a VLAN of a bridge: its ports and the bridge itself.
MEMBERS_OF = dynamic(20, 0, pred={"type": "slot", "pred": {"type": "not", "pred": {"type": "bitmap", "mask": 16386, "value": 0}}, "slot": "caps"})
VLAN_IDS = [F("", "numberrange", max=4094, min=1)]
FRAMES = static("admit all", "admit only VLAN tagged", "admit only untagged and priority tagged")
STATES = static("", "inactive", "active", "active", "disabled")
ROLES = static("disabled port", "root port", "designated port", "alternate port", "backup port", "master port")
NO_PORT = default(0, "none", INTERFACES)
QUERIES = static("Disabled", "Temporary Query", "Permanent")


def steps(size, count, width):
    """Priorities in hexadecimal, as the spanning tree protocol takes them."""
    return static(**{f"n{n * size}": f"0x{n * size:0{width}x}" for n in range(count)})


def pause(name, ident, key, unset):
    return F(name, "fixedpoint", ident, on="igmp", postfix="s", scale=100, low=100, **{"def": unset},
             read=shows(lambda row: f"{links.seconds(row[key]):g}"), write=lambda value, attrs: attrs.__setitem__(key, value + "s"))


# The bridge tab lists the rates without the widths of the generic one.
TRAFFIC = [tab("Traffic", combine=1, priority=4294967295)] + [
    F(name, "tuple", c=[F(label, kind_, ident, override=1, ro=1, **extra, read=work) for label, ident, work in sides], override=1, separate=1)
    for name, kind_, extra, sides in (
        ("Tx/Rx Rate", "bigbitrate", {}, (("Tx", "q100d4", lambda row: row.get("tx-bytes-rate", 0)), ("Rx", "q100d3", lambda row: row.get("rx-bytes-rate", 0)))),
        ("Tx/Rx Packet Rate", "decimal", {"postfix": "p/s"}, (("Tx Packet", "u100cd", whole("tx-packets-rate")), ("Rx Packet", "u100cb", whole("rx-packets-rate")))),
        ("FP Tx/Rx Rate", "bigbitrate", {}, (("FP Tx", "q100d6", lambda row: 0), ("FP Rx", "q100d5", lambda row: 0))),
        ("FP Tx/Rx Packet Rate", "decimal", {"postfix": "p/s"}, (("FP Tx Packet", "u100d8", lambda row: 0), ("FP Rx Packet", "u100d7", lambda row: 0))))]


def bridge_id(name, first, second, prio, mac, **attrs):
    return F(name, "tuple", c=[F("", "number", first, radix=16, ro=1), F("", "macaddr", second, ro=1)], ro=1, sep=".",
             read=shows(lambda row: f"0x{row[prio].removeprefix('0x')}.{row[mac]}"), **{"prefix": "0x", **attrs})


def deck(states, *fields):
    return {"type": "deck", "oncommited": 1, "selon": "status", "panes": [{"vals": list(states), "c": list(fields)}]}


def bridges():
    """The console's menu keeps some of the properties, openros_interfaces the others, which it reads from the kernel."""
    live = {row["name"]: row for row in links.view()[0]}
    return [{**row, **live.get(row["name"], {}), ".id": row[".id"], "comment": row.get("comment", "")} for row in menu(BR)]


def querier(name, ident, child, key):
    return F(name, "tuple", c=[F("", "enm", ident, values=NO_PORT), F("", "opt", c=[child])], on="igmp", ro=1, sep=" ",
             read=lambda row: f"{row.get(key + '-port') or 'none'} {row[key]}" if row.get(key) else None)


def spans(name, ident, **attrs):
    return F(name, "multinumberrange", ident, c=VLAN_IDS, **attrs)


BRIDGE_PRIORITY = F("Priority", "union", None, "priority", [
    F("", "number", "u2", max=65535, postfix="hex", radix=16, **{"def": 32768}),
    F("", "enm", "u2", values=steps(4096, 16, 4), **{"def": 32768})], width=50)
BRIDGE = T("Bridge", "map", None, None, [
    GENERAL, F("Type", "objtype", override=1),
    F("MTU", "number", "u10064", "mtu", override=1, max=65535, min=64, opt=1, **{"def": 0}),
    address(opt=1, ro=1, width=115), *arp(**{"def": 1}),
    optional("Admin. MAC Address", "b65", F("", "macaddr", "r66"), "admin-mac", inv=1), LINE,
    F("Ageing Time", "interval", "u4", "ageing-time", min=10, **{"def": 300}),
    F("Max Learned Entries", "enm", "u81", "max-learned-entries", [F("", "number")],
      values=static(n0="unlimited", n4294967295="auto"), **{"def": 4294967295}), LINE,
    F("DHCP Snooping", "bool", "b6f", "dhcp-snooping", width=100),
    optional("DHCP Agent Circuit ID", "b8f", F("", "string", "s88", **{"def": "$(INTERFACE):$(VID)"}), on="dhcpsnooping", width=100),
    optional("DHCP Agent Remote ID", "b90", F("", "string", "s89", **{"def": "$(BRIDGEMAC)"}), on="dhcpsnooping", width=100), LINE,
    F("DHCPv6 Snooping", "bool", "b8a", "dhcpv6-snooping", width=100),
    optional("DHCPv6 Agent Circuit ID", "b8b", F("", "string", "s8d", **{"def": "$(INTERFACE):$(VID)"}), on="dhcpv6snooping", width=100),
    optional("DHCPv6 Agent Remote ID", "b8c", F("", "string", "s8e", **{"def": "$(BRIDGEMAC)"}), on="dhcpv6snooping", width=100), LINE,
    F("RA Guard", "bool", "b87", "ra-guard", width=100), LINE,
    F("Fast Forward", "bool", "b68", "fast-forward", **{"def": 1}),
    *TRAFFIC,
    tab("STP"),
    F("Protocol Mode", "enm", "u64", "protocol-mode", compact=1, radio=1, values=static("none", "STP", "RSTP", "MSTP"), width=100, **{"def": 2}),
    BRIDGE_PRIORITY,
    F("Port Cost Mode", "enm", "b7d", "port-cost-mode", compact=1, radio=1, values=static(n0="short", n1="long"), width=100,
      write=put("port-cost-mode", {"true": "long", "false": "short"}), read=lambda row: str(row.get("port-cost-mode") == "long").lower(), **{"def": 1}),
    F("Forward Reserved", "bool", "b80", "forward-reserved", on="dumb"), LINE,
    F("Region Name", "string", "s10", "region-name", on="mstp"), F("Region Revision", "number", "u10", "region-revision", max=65535, on="mstp"), LINE,
    F("Max Message Age", "interval", "u8", "max-message-age", max=40, min=6, **{"def": 20}),
    F("Forward Delay", "interval", "u5", "forward-delay", max=30, min=4, **{"def": 15}),
    F("Transmit Hold Count", "number", "u67", "transmit-hold-count", max=10, min=1, **{"def": 6}),
    F("Max Hops", "number", "u13", "max-hops", max=40, min=6, **{"def": 20}),
    tab("VLAN"),
    F("VLAN Filtering", "bool", "b6a", "vlan-filtering", width=100),
    F("EtherType", "enm", "u6e", "ether-type", on="vlan", values=static(n33024="0x8100", n34984="0x88a8", n37120="0x9100"), **{"def": 33024}),
    F("PVID", "number", "u6b", "pvid", max=4094, min=1, on="vlan", write=put("pvid", {"0": ""})),
    F("Frame Types", "enm", "u6c", "frame-types", on="vlan", values=FRAMES),
    F("Ingress Filtering", "bool", "b6d", "ingress-filtering", on="vlan", **{"def": 1}), LINE,
    F("MVRP", "bool", "b7e", "mvrp", on="vlan", width=50),
    tab("IGMP"),
    F("IGMP Snooping", "bool", "b69", "igmp-snooping", width=100),
    F("IGMP Version", "enm", "u7b", "igmp-version", on="igmp", values=static(n2="2", n3="3"), **{"def": 2}),
    F("MLD Version", "enm", "u7c", "mld-version", on="igmp", values=static("", "1", "2"), **{"def": 1}),
    F("Multicast Router", "enm", "u71", "multicast-router", on="igmp", values=QUERIES, **{"def": 1}), LINE,
    F("Multicast Querier", "bool", "b7a", "multicast-querier", on="igmp"),
    F("Querier Uses Bridge Address", "bool", "b91", "querier-uses-bridge-address", on="igmp"),
    F("Startup Query Count", "number", "u72", "startup-query-count", on="igmp", **{"def": 2}),
    F("Last Member Query Count", "number", "u73", "last-member-query-count", on="igmp", **{"def": 2}),
    pause("Last Member Interval", "u74", "last-member-interval", 100), pause("Membership Interval", "u75", "membership-interval", 26000),
    pause("Querier Interval", "u76", "querier-interval", 25500), pause("Query Interval", "u77", "query-interval", 12500),
    pause("Query Response Interval", "u78", "query-response-interval", 1000),
    pause("Startup Query Interval", "u79", "startup-query-interval", 3125),
    tab("MLAG"),
    F("Peer Port", "enm", "u84", values=pair(default(4294967295, "none", typed(1)), typed(40))),
    F("Priority", "number", "u85", max=128, **{"def": 128}), F("Heartbeat", "interval", "u86", values=static("none"), **{"def": 5}),
    F("Active Role", "enm", "udd", opt=1, ro=1, values=static("primary", "secondary")), F("State", "string", "sdc", opt=1, ro=1),
    tab("Status", combine=1),
    F("status", "number", "uc8", "status", nonpublic=1, ro=1),
    deck([3],
         bridge_id("Bridge ID", "u2", "rc9", "bridge-priority", "bridge-mac"),
         F("Root Bridge", "bool", "bca", "root-bridge", ro=1, width=80),
         bridge_id("Root Bridge ID", "ucc", "rcb", "root-priority", "root-mac", width=150),
         F("Regional Root Bridge ID", "tuple", None, "regional-root", [F("", "number", "ud3", radix=16), F("", "macaddr", "rd2")], opt=1, ro=1, sep="."),
         F("Root Path Cost", "number", "ucd", "root-path-cost", ro=1, width=100),
         F("Root Port", "enm", "ud0", ro=1, values=NO_PORT, width=100, read=lambda row: row.get("root-port") or "none"), LINE,
         F("Port Count", "number", "uce", "port-count", ro=1),
         F("Designated Port Count", "number", "ucf", "designated-port-count", ro=1),
         F("MST Config Digest", "string", "sd1", "mst-config-digest", opt=1, ro=1), LINE),
    deck([2, 3],
         F("Is Multicast Router", "bool", "bd5", "multicast-router-now", on="igmp", ro=1),
         querier("IGMP Querier", "ud6", F("", "ipaddr", "ud7"), "igmp-querier"),
         querier("MLD Querier", "ud8", F("", "ip6addr", "ad9"), "mld-querier"), {**LINE, "on": "igmp"},
         spans("Declared VLAN IDs", "Uda", on="vlan", ro=1), spans("Registered VLAN IDs", "Udb", on="vlan", ro=1)),
    dyn("dumb", "Protocol Mode", {"type": "number", "value": [0]}), when("mstp", "Protocol Mode", {"type": "number", "value": [3]}),
    dyn("vlan", "VLAN Filtering", ON), dyn("dhcpsnooping", "DHCP Snooping", ON), dyn("dhcpv6snooping", "DHCPv6 Snooping", ON),
    dyn("igmp", "IGMP Snooping", ON),
], name="Interface", icons={"0": 73}, inherit="iface", prefix="bridge", typevalue=12, ident="interface", rows=bridges,
    change=engine_change("bridge", BR, {"name", "disabled", "protocol-mode", "igmp-snooping", "vlan-filtering", "comment"}))


def bridge_settings(verb, attrs, row):
    if attrs.pop("allow-fast-path", "true") != "true":
        raise ValueError("Turning the fast path off is not available on OpenROS yet")
    return links.bridge_firewall(attrs)


BRIDGE_SETTINGS = T("Settings", "item", (20, 17), None, [
    F("Use IP Firewall", "bool", "b3d", "use-ip-firewall"),
    F("Use IP Firewall For VLAN", "bool", "b3e", "use-ip-firewall-for-vlan", on="ipfw"),
    F("Use IP Firewall For PPPoE", "bool", "b3f", "use-ip-firewall-for-pppoe", on="ipfw"),
    F("Allow Fast Path", "bool", "b40", "allow-fast-path"), LINE,
    # Linux has no such path, so nothing ever takes it.
    F("Bridge Fast Path Active", "bool", "b41", ro=1, read=lambda row: False),
    F("Bridge Fast Path Packets", "bigdecimal", "q42", ro=1, read=lambda row: 0),
    F("Bridge Fast Path Bytes", "bigbytes", "q43", ro=1, read=lambda row: 0), LINE,
    F("Bridge Fast Forward Packets", "bigdecimal", "q44", ro=1, read=lambda row: 0),
    F("Bridge Fast Forward Bytes", "bigbytes", "q45", ro=1, read=lambda row: 0),
    when("ipfw", "Use IP Firewall", ON),
], name="Bridge Settings", autorefresh=1000, rows=lambda: [{**links.bridge_firewall(), "allow-fast-path": True}], change=bridge_settings)


def port_change(verb, attrs, row):
    if verb == "move":
        raise ValueError("Bridge ports have no order here")
    name = links.change_port(verb, row and row["interface"], attrs)
    return row if verb == "remove" else next(port for port in links.ports() if port["interface"] == name)


def pairs(name, first, second, one="", two="", **attrs):
    if one:
        attrs["read"] = shows(lambda row: f"{row['rapid'][one]}/{row['rapid'][two]}")
    return F(name, "tuple", c=[F("", "number", first, ro=1), F("", "number", second, ro=1)], ro=1, sep="/", **attrs)


def rapid(key):
    """What the program of the rapid spanning tree says about a port. Without it there is nothing to show."""
    return shows(lambda row: row["rapid"][key])


def inner(work):
    """The same of a port inside a region of MSTP."""
    return shows(lambda row: work(row) if row["rapid"]["internal"] else None)


def port_id(name, first, second, prio, number_):
    return F(name, "tuple", c=[F("", "number", first, radix=16, ro=1), F("", "number", second, ro=1)], prefix="0x", ro=1, sep=".",
             read=shows(lambda row: f"{prio(row)}.{number_(row)}"))


BRIDGE_PORTS = T("Ports", "map", (16, 2), None, [
    tab("General"),
    F("Parent", "number", "u5", nonpublic=1, ro=1, read=lambda row: interfaces().get(row["bridge"])),
    F("Interface", "enm", "u3", "interface", values=pair(PORTS, LISTS), width=100),
    F("Bridge", "enm", "u4", "bridge", values=BRIDGES, width=100), LINE,
    F("Horizon", "number", "ud", "horizon", opt=1, width=50),
    F("Learn", "enm", "uc", "learn", values=static("auto", "no", "yes")),
    F("Unknown Unicast Flood", "bool", "b17", "unknown-unicast-flood", **{"def": 1}),
    F("Unknown Multicast Flood", "bool", "b18", "unknown-multicast-flood", **{"def": 1}),
    F("Broadcast Flood", "bool", "b19", "broadcast-flood", **{"def": 1}),
    F("Trusted", "bool", "b1d", "trusted", width=50), LINE, F("Trusted RA", "bool", "b25", "trusted-ra", width=50), LINE,
    F("Trusted DHCPv6", "bool", "b26", "trusted-dhcpv6", width=50), LINE,
    F("Hardware Offload", "bool", "bf", "hw", **{"def": 1}), LINE,
    F("Multicast Router", "enm", "u1e", "multicast-router", values=QUERIES, **{"def": 1}),
    F("Fast Leave", "bool", "b1f", "fast-leave", width=65),
    tab("STP"),
    F("Priority", "enm", "u2", "priority", postfix="hex", values=steps(16, 16, 2), **{"def": 128}),
    optional("Path Cost", "b20", F("", "number", "u1", max=200000000, min=1), "path-cost"),
    optional("Internal Path Cost", "b21", F("", "number", "u12", max=200000000, min=1), "internal-path-cost"), LINE,
    F("Edge", "enm", "ua", "edge", values=static("auto", "yes", "no", "yes discover", "no discover")),
    F("Point To Point", "enm", "ub", "point-to-point", values=static("auto", "yes", "no")), LINE,
    F("Auto Isolate", "bool", "be", "auto-isolate"), F("Restricted Role", "bool", "b10", "restricted-role"),
    F("Restricted TCN", "bool", "b11", "restricted-tcn"), F("BPDU Guard", "bool", "b1c", "bpdu-guard", width=75),
    tab("VLAN"),
    # A field that nobody touched arrives as 0.
    F("PVID", "number", "u13", "pvid", max=4094, min=1, width=40, write=put("pvid", {"0": ""})),
    F("Frame Types", "enm", "u14", "frame-types", values=FRAMES, width=75),
    F("Ingress Filtering", "bool", "b15", "ingress-filtering", **{"def": 1}), F("Tag Stacking", "bool", "b1b", "tag-stacking"), LINE,
    F("MVRP Registrar State", "enm", "u22", "mvrp-registrar-state", values=static("normal", "fixed")),
    F("MVRP Applicant State", "enm", "u23", "mvrp-applicant-state", values=static("normal participant", "non participant")),
    tab("Status"),
    F("status", "number", "ud0", "status", nonpublic=1, ro=1),
    F("role", "number", "uc8", nonpublic=1, ro=1, read=lambda row: ROLES["map"].index(row["role"]) if row.get("role") else None),
    F("Port Status", "enm", "ud0", ro=1, values=STATES),
    F("Hw. Offload", "bool", "bd7", ro=1, read=lambda row: False),
    F("Hw. Offload Group", "enm", "udc", opt=1, ro=1, values=dynamic(20, 51), **{"def": 4294967295}), LINE,
    deck([2, 3],
         F("External FDB", "bool", "bce", "external-fdb", ro=1), F("Learning", "bool", "bcc", "learning", ro=1),
         F("Forwarding", "bool", "bcd", "forwarding", ro=1, width=75), LINE,
         F("Multicast Router", "bool", "bd8", "multicast-router-now", ro=1), LINE,
         spans("Declared VLAN IDs", "Ude", ro=1), spans("Registered VLAN IDs", "Udf", ro=1)),
    deck([3],
         LINE, port_id("Port ID", "uec", "ucf", lambda row: row["priority"], lambda row: row["port-number"]),
         F("Role", "enm", "uc8", ro=1, values=ROLES, width=100),
         F("Edge Port", "bool", "bc9", ro=1, width=100, read=rapid("edge")),
         F("Edge Port Discovery", "bool", "bd5", ro=1, read=rapid("auto-edge")),
         F("Point To Point Port", "bool", "bca", ro=1, width=100, read=rapid("point-to-point")),
         F("Sending RSTP", "bool", "bcb", ro=1, read=rapid("rstp")),
         F("Actual Path Cost", "number", "udd", "actual-path-cost", ro=1, width=60),
         F("Root Path Cost", "number", "ud6", "root-path-cost", ro=1, width=60),
         F("Internal Root Path Cost", "number", "ud9", ro=1, read=inner(lambda row: row["internal-root-path-cost"])), LINE,
         F("Designated Bridge ID", "tuple", c=[F("", "number", "ud1", radix=16, ro=1), F("", "macaddr", "rd2", ro=1)], prefix="0x", ro=1, sep=".",
           read=shows(lambda row: "0x%s.%s" % tuple(row["designated-bridge"]))),
         F("Designated Cost", "number", "ud3", "designated-cost", ro=1), F("Designated Internal Cost", "number", "uda", ro=1, read=inner(lambda row: row["designated-internal-cost"])),
         port_id("Designated Port ID", "ue8", "ud4", lambda row: hex(row["designated-port"] >> 10 << 2), lambda row: row["designated-port"] & 1023),
         F("Designated Message Age", "number", "ue9", opt=1, ro=1, read=shows(lambda row: row["rapid"]["times"][0])),
         F("Designated Max Age", "number", "uea", opt=1, ro=1, read=shows(lambda row: row["rapid"]["times"][1])),
         F("Designated Remaining Hops", "number", "ueb", opt=1, ro=1, read=inner(lambda row: row["rapid"]["times"][4])), LINE,
         pairs("Tx/Rx BPDU's", "ue0", "ue1", "tx", "rx", width=100),
         F("Discard Transitions", "number", "ue4", ro=1, read=rapid("discards")),
         F("Forward Transitions", "number", "ue5", ro=1, width=120, read=rapid("forwards")),
         pairs("Tx/Rx Topology Change", "ue2", "ue3", "tx-tc", "rx-tc", width=120),
         F("Topology Changes", "number", "ue6", ro=1, read=rapid("changes")),
         F("Last Topology Change", "age", "ue7", opt=1, ro=1, read=shows(lambda row: f"{row['rapid']['changed'] + 0}s"))),
    F("inactive", "flag", "bfe0008", "inactive", hint="I"), F("Hw. Offload", "flag", "bd7", hint="H"),
    REMARK, ENABLE, AUTOMATIC, ABOUT,
], name="Bridge Port", autorefresh=2000, icons={"0": 73}, nameval="Interface", ordered=1, refreshfilter=2, treeon="Parent",
    rows=lambda: links.ports(), change=port_change)

BRIDGE_VLANS = T("VLANs", "map", (16, 13), BR + "/vlan", [
    F("Bridge", "enm", "u2", "bridge", values=BRIDGES, width=100),
    F("VLAN IDs", "multinumberrange", "U1", "vlan-ids", VLAN_IDS, width=100),
    several("Tagged", "U3", "tagged", pair(MEMBERS_OF, LISTS)), several("Untagged", "U4", "untagged", pair(MEMBERS_OF, LISTS)), LINE,
    several("MVRP Forbidden", "U7", "mvrp-forbidden", pair(MEMBERS_OF, LISTS)), LINE,
    several("Current Tagged", "U5", "current-tagged", MEMBERS_OF, ro=1, width=200),
    several("Current Untagged", "U6", "current-untagged", MEMBERS_OF, ro=1, width=200),
    ENABLE, AUTOMATIC, REMARK, ABOUT,
    {"name": "MVRP Attributes", "type": "contextmenu", "autostart": 1, "link": [], "open": "Bridge", "tab": "MVRP Attributes"},
], name="Bridge VLAN", nameval="VLAN IDs")


def instances():
    """The instances of the bridges, and after them the bridges that are made for one instance."""
    links.forget()
    return [*({**row, "status": "active" if row["tree"] else "inactive", **links.instance_facts(row)} for row in links.msti_rows()), *menu(BR + "/msti")]


def instance_change(verb, attrs, row):
    """An instance of a bridge that is there. A bridge for one instance alone is made in the console."""
    if row and "used" not in row:
        return menu(BR + "/msti", verb, **{".id": row[".id"]}, **attrs)
    try:
        key = links.change_msti({"enable": "set", "disable": "set"}.get(verb, verb), row and row[".id"], {
            **attrs, **({"disabled": links.YES if verb == "disable" else links.NO} if verb in ("enable", "disable") else {})})
    finally:
        links.forget()
    return row if verb == "remove" else next(item for item in links.msti_rows() if item[".id"] == key)


def running(row):
    return "4" if row.get("disabled") in (True, "true") else "3" if row.get("tree") else "2" if row.get("status") in ("running", "active") else "1"


INSTANCES = T("MSTIs", "map", (16, 11), None, [
    tab("General"), F("Bridge", "enm", "u2", "bridge", values=BRIDGES, width=100),
    F("Identifier", "number", "u1", "identifier", max=31, min=1, width=75), LINE,
    F("Priority", "union", None, "priority", [F("", "number", "u4", max=65535, postfix="hex", radix=16, **{"def": 32768}),
                                              F("", "enm", "u4", values=steps(4096, 16, 4), **{"def": 32768})], width=50),
    F("VLAN Mapping", "multinumberrange", "U3", "vlan-mapping", VLAN_IDS, width=100),
    F("status", "number", "uc8", nonpublic=1, ro=1, read=running),
    tab("Status"),
    deck([3],
         F("Bridge ID", "tuple", None, "bridge-id", [F("", "number", "u4", radix=16, ro=1), F("", "macaddr", "rc9", ro=1)], prefix="0x", ro=1, sep="."),
         F("Root Bridge", "bool", "bca", "root-bridge", ro=1, width=80),
         F("Regional Root Bridge ID", "tuple", None, "regional-root-bridge-id", [
             F("", "number", "ud3", radix=16, ro=1), F("", "macaddr", "rd2", ro=1)], prefix="0x", ro=1, sep=".", width=150),
         F("Root Path Cost", "number", "ucd", "root-path-cost", ro=1, width=100),
         F("Root Port", "enm", "ud0", "root-port", ro=1, values=NO_PORT, width=100), LINE,
         F("Port Count", "number", "uce", "port-count", ro=1), F("Designated Port Count", "number", "ucf", "designated-port-count", ro=1)),
    ENABLE, AUTOMATIC, REMARK,
], name="Bridge MSTI", autorefresh=1000, nameval={"type": "concat", "first": "Bridge", "second": "Identifier", "sep": ":"}, refreshfilter=2,
    rows=instances, change=instance_change)


def overrides():
    """What the ports have of their own in an instance, in the same order."""
    links.forget()
    return [*({**row, "priority": str(int(row["priority"], 16)), "status": "active" if row["tree"] else "inactive", **links.override_facts(row)}
              for row in links.override_rows()), *menu(BR + "/port/mst-override")]


def override_change(verb, attrs, row):
    if "used" in row if row else links.net.load()["ports"].get(attrs.get("interface")):
        try:
            key = links.change_override({"enable": "set", "disable": "set"}.get(verb, verb), row and row[".id"], {
                **attrs, **({"disabled": links.YES if verb == "disable" else links.NO} if verb in ("enable", "disable") else {})})
        finally:
            links.forget()
        return row if verb == "remove" else next(item for item in links.override_rows() if item[".id"] == key)
    if verb == "add":
        homes = {item["bridge"] for item in menu(BR + "/msti") if str(item["identifier"]) == attrs.get("identifier")}
        if len(homes) != 1:
            raise ValueError("Add one MST instance with this identifier first")
        attrs["bridge"] = homes.pop()
    return menu(BR + "/port/mst-override", verb, **({".id": row[".id"]} if row else {}), **attrs)


OVERRIDES = T("Port MST Overrides", "map", (16, 12), None, [
    tab("General"), F("Interface", "enm", "u1", "interface", values=PORTS, width=100),
    F("Identifier", "number", "u2", "identifier", max=31, min=1, width=65, **{"def": 60}),
    F("Priority", "enm", "u3", "priority", postfix="hex", values=steps(16, 16, 2),
      write=lambda value, attrs: attrs.__setitem__("priority", str(int(value, 16)) if value else ""),
      read=shows(lambda row: f"0x{int(row['priority']):02x}"), **{"def": 128}),
    optional("Internal Path Cost", "b5", F("", "number", "u4", max=200000000, min=1), "internal-path-cost"),
    F("status", "number", "ud0", nonpublic=1, ro=1, read=running),
    tab("Status"), F("Status", "enm", "ud0", ro=1, values=STATES),
    deck([3],
         F("Learning", "bool", "bcc", "learning", ro=1), F("Forwarding", "bool", "bcd", "forwarding", ro=1, width=75),
         F("Identifier", "number", "u2", ro=1, read=lambda row: row["identifier"]),
         F("Port ID", "tuple", None, "port-id", [F("", "number", "u3", radix=16, ro=1), F("", "number", "ucf", ro=1)], prefix="0x", ro=1, sep="."),
         F("Role", "enm", "uc8", ro=1, values=ROLES, width=100, read=shows(lambda row: row["role"] + " port")),
         F("Internal Root Path Cost", "number", "ud9", "internal-root-path-cost", ro=1, width=100), LINE,
         F("Designated Bridge ID", "tuple", None, "designated-bridge-id", [F("", "number", "ud1", radix=16), F("", "macaddr", "rd2")], ro=1, sep="."),
         F("Designated Cost", "number", "ud3", ro=1), F("Designated Internal Cost", "number", "uda", "designated-internal-cost", ro=1),
         F("Designated Port ID", "tuple", None, "designated-port-id", [
             F("", "number", "ue8", radix=16, ro=1), F("", "number", "ud4", ro=1)], prefix="0x", ro=1, sep="."),
         F("Designated Remaining Hops", "number", "ueb", "designated-remaining-hops", ro=1), LINE,
         pairs("Tx/Rx BPDU's", "ue0", "ue1", width=100, read=shows(lambda row: f"{row['tx-bpdu']}/{row['rx-bpdu']}")),
         F("Discard Transitions", "number", "ue4", "discard-transitions", ro=1), F("Forward Transitions", "number", "ue5", "forward-transitions", ro=1),
         pairs("Tx/Rx Topology Change", "ue2", "ue3", width=120, read=shows(lambda row: f"{row['tx-tc']}/{row['rx-tc']}")),
         F("Topology Changes", "number", "ue6", "topology-changes", ro=1), F("Last Topology Change", "age", "ue7", "last-topology-change", opt=1, ro=1)),
    REMARK, AUTOMATIC, ENABLE,
], name="Bridge MST Override", autorefresh=1000, nameval="Interface", refreshfilter=2,
    rows=overrides, change=override_change)
MVRP = T("MVRP Attributes", "map", (16, 14), None, [
    F("Bridge", "enm", "u1", "bridge", values=BRIDGES, width=100), F("Interface", "enm", "u2", "interface", values=PORTS, width=100),
    F("VLAN ID", "number", "u3", "vlan-id", width=50),
    F("Registrar State", "enm", "u4", "registrar", values=static(n1="IN", n2="LV", n3="MT"), width=50),
    F("Applicant State", "enm", "u5", "applicant", width=100, values=static(
        n1="Very anxious Observer", n2="Very anxious Passive", n3="Very anxious New", n4="Anxious New", n5="Anxious Active", n6="Quiet Active",
        n7="Leaving Active", n8="Anxious Observer", n9="Quiet Observer", n10="Anxious Passive", n11="Quiet Passive", n12="Leaving Observer")),
    F("Last Event", "enm", "u6", "event", values=static(n0="New", n1="JoinIn", n2="In", n3="JoinEmpty", n4="Empty", n5="Leave"), width=100),
], autorefresh=1000, hide=1, ro=1, rows=lambda: [
    {".id": f"{bridge}/{port}/{vid}", "bridge": bridge, "interface": port, "vlan-id": vid, "registrar": registrar, "applicant": applicant, "event": event}
    for bridge, port, vid, registrar, applicant, event in links.mvrp_rows()])


# ---- Bridge Filter and NAT ----
def halves(value):
    """The value and the mask of a matcher."""
    value, _, mask = str(value or "").partition("/")
    return {"value": value, "mask": mask}


def rate_parts(value):
    import openros_firewall_rules as rules
    if not value:
        return {}
    _, amount, every, burst, _ = rules.rate(value)
    return {"rate": f"{amount}/{every}", "burst": str(burst)}


PIECES = {"limit": rate_parts}
PERIODS = {"sec": "1s", "min": "1m", "hour": "1h"}


def joined(key, part):
    if key == "limit":
        amount, _, every = part.get("rate", "").partition("/")
        return f"{amount or 1}/{PERIODS.get(every, (every or '1') + 's')},{part.get('burst') or 5}"
    mask = part.get("mask", "")
    return part["value"] + (f"/{mask}" if mask.upper() not in ("", "FF:FF:FF:FF:FF:FF") else "") if part.get("value") else ""


def gathered(attrs, row):
    """A box of the form arrives as its flag, called like the property, and its fields, called property/part."""
    result, parts = {}, {}
    for name, value in attrs.items():
        key, slash, part = name.partition("/")
        if slash:
            parts.setdefault(key, {})[part] = value
        else:
            result[key] = value
    for key in {*parts, *(key for key in BOXES if key in result)}:
        # Fields of a box that is off come along with their defaults. They must not make a matcher.
        if result.get(key) == "" or key not in result and not (row or {}).get(key):
            continue
        have = PIECES.get(key, halves)((row or {}).get(key))
        result[key] = joined(key, {**have, **parts.get(key, {})})
        if not result[key]:
            raise ValueError(f"{key.replace('-', ' ')} needs a value")
    return result


BOXES = set()


def piece(name, kind, ident, key, part="value", c=None, **attrs):
    return F(name, kind, ident, None, c, read=lambda row: PIECES.get(key, halves)(row.get(key)).get(part) or None,
             write=lambda value, found: found.__setitem__(f"{key}/{part}", value), **attrs)


def box(name, flag, key, *fields, **attrs):
    """A property shown as a box of fields that is on or off as a whole."""
    BOXES.add(key)
    return F(name, "group", flag, None, fields, read=lambda row: "true" if row.get(key) else None,
             write=lambda value, found: found.__setitem__(key, "" if value != "true" else "true"), **attrs)


def boxed(name, flag, turned, key, child, label=None, **attrs):
    return box(name, flag, key, piece(label or name, "not", turned, key, c=[child], **attrs))


def mac_box(name, flag, turned, value, mask, key, label="", **attrs):
    return box(name, flag, key, piece(label + "MAC Address", "not", turned, key, c=[F("", "macaddr", value)], **attrs),
               piece(label + "MAC Mask", "macaddr", mask, key, "mask", **{"def": 255}))


def match(name, flag, turned, child, key=None, **attrs):
    """A matcher that can be left out and turned around. Without a key OpenROS cannot match it, and says so."""
    return optional(name, flag, negated(turned, child), key, **attrs)


def bounds(name, flag, turned, low, high, key, **attrs):
    return match(name, flag, turned, F("", "numberrange", low, highid=high, **{"max": 65535, **attrs}), key)


ETHERTYPES = static(
    n1="length", n4="802.2", n2048="ip", n2054="arp", n32821="rarp", n33024="vlan", n33079="ipx", n34525="ipv6", n34825="lacp",
    n34887="mpls unicast", n34888="mpls multicast", n34915="pppoe discovery", n34916="pppoe", n34958="dot1x", n34984="service vlan",
    n35003="capsman", n35007="romon", n35020="lldp", n35041="homeplug av", n35045="macsec", n35061="mvrp", n36864="packing simple",
    n36865="packing compressed", n36867="loop protect")
PACKET_MARKS = dynamic(20, 13)
RULE_ICONS = {"0": 85, "1": 87, "2": 86, "3": 88, "4": 89, "5": 87, "6": 92, "7": 91, "8": 91, "9": 90, "10": 85, "11": 85}


def ip_protocols():
    import openros_firewall_rules as rules
    return static(**{f"n{number}": name for name, number in sorted(rules.PROTOCOLS.items(), key=lambda item: item[1])})


def frame_rules(title, name, path, first, chains, chains_path, actions):
    """The tab of the filter or that of the address translation. They share all matchers."""
    def change(verb, attrs, row):
        return menu(path, verb, **({".id": row[".id"]} if row else {}), **gathered(attrs, row))

    def reset(every):
        def run(request, reply, row):
            import openros_ipv6
            if not every and row is None:
                raise ValueError("Select a rule")
            openros_ipv6.change(path, "reset-counters-all" if every else "reset-counters", {} if every else {".id": row[".id"]})
        return run

    home = dynamic(*chains_path)
    protocol = F("Protocol-Num", "number", "ua", max=255, min=1, values=ip_protocols(), **{"def": 6})
    fields = [
        F("Action", "columnalias", width=50),
        tab("General"), F("Chain", "string", "s14", "chain", values=home, width=65, **{"def": first}),
        F("Interfaces", "group", c=[
            match("In. Interface", "bcd", "be", F("", "enm", "u1", values=PORTS), "in-interface", width=60),
            match("Out. Interface", "bce", "bf", F("", "enm", "u2", values=PORTS), "out-interface", width=60), LINE,
            match("In. Interface List", "bbb8", "b7d0", F("", "enm", "u44c", values=LISTS)),
            match("Out. Interface List", "bbb9", "b7d1", F("", "enm", "u44d", values=LISTS))]),
        F("Bridges", "group", c=[
            match("In. Bridge", "bc8", "b64", F("", "enm", "u17", values=BRIDGES), "in-bridge"),
            match("Out. Bridge", "bc9", "b65", F("", "enm", "u18", values=BRIDGES), "out-bridge"), LINE,
            match("In. Bridge List", "bbba", "b7d2", F("", "enm", "u44e", values=LISTS)),
            match("Out. Bridge List", "bbbb", "b7d3", F("", "enm", "u44f", values=LISTS))]),
        mac_box("Src. MAC Address", "bca", "bb", "r3", "r19", "src-mac-address", "Src. ", width=100),
        mac_box("Dst. MAC Address", "bcb", "bc", "r4", "r1a", "dst-mac-address", "Dst. ", width=100),
        boxed("MAC Protocol", "bcc", "bd", "mac-protocol",
              F("MAC Protocol-Num", "number", "u5", max=65535, min=1, radix=16, values=ETHERTYPES, **{"def": 2048}), postfix="hex", width=60),
        F("IP", "group", c=[
            match("Src. Address", "bcf", "b10", F("", "network", "u6", maskid="u7"), "src-address", on="ip"),
            match("Dst. Address", "bd0", "b11", F("", "network", "u8", maskid="u9"), "dst-address", on="ip"),
            match("Src. Address6", "bf2", "b83", F("", "network6", "a60", deflen=0, maskid="u61"), "src-address6", on="ipv6"),
            match("Dst. Address6", "bf3", "b84", F("", "network6", "a62", deflen=0, maskid="u63"), "dst-address6", on="ipv6"),
            F("Protocol", "opt", "bd1", "ip-protocol", [F("Protocol-Not", "not", "b12", None, [protocol])], on="ipif"),
            match("Src. Port", "bed", "b80", F("", "numberrange", "u4a", highid="u4b", deflow=0, defhigh=65535, max=65535), "src-port", on="tcp"),
            match("Dst. Port", "bee", "b81", F("", "numberrange", "u4c", highid="u4d", deflow=0, defhigh=65535, max=65535), "dst-port", on="tcp"),
            match("TLS Host", "bbbc", "b7d4", F("", "string", "s450"), on="tls")]),
        boxed("Packet Mark", "bdb", "b6f", "packet-mark", F("", "string", "s28", values=PACKET_MARKS)),
        F("Ingress Priority", "group", "bf0", None, [F("Ingress Priority", "not", "b82", None, [F("Ingress Priority", "number", "u5d", max=63)])]),
        tab("Advanced"),
        F("VLAN", "group", c=[
            match("VLAN ID", "be9", "b7d", F("", "number", "u40", max=4095), "vlan-id"),
            match("VLAN Priority", "bea", "b7e", F("", "number", "u41", max=7), "vlan-priority"),
            match("VLAN Encap", "beb", "b7f", F("", "number", "u42", max=65535, min=1, radix=16, values=ETHERTYPES, **{"def": 2048}), "vlan-encap",
                  postfix="hex")]),
        F("802.3", "group", c=[
            match("802.3 SAP", "bd2", "b66", F("", "number", "u1b", max=255, radix=16), "802.3-sap", postfix="hex"),
            match("802.3 Type", "bd3", "b67", F("", "number", "u1c", max=65535, radix=16), "802.3-type", postfix="hex")]),
        boxed("Packet Type", "bdc", "b70", "packet-type", F("", "enm", "u29", values=static("host", "broadcast", "multicast", "otherhost"))),
        box("Limit", "bec", "limit",
            piece("Rate", "tuple", None, "limit", "rate", [F("", "number", "u26", **{"def": 1}), F("", "number", "u47", values=static(
                n1="sec", n60="min", n3600="hour"), **{"def": 1})], sep="/", separate=1),
            piece("Burst", "number", "u27", "limit", "burst", **{"def": 5})),
        F("Time", "group", "bef", None, [
            F("Time", "tuple", c=[F("", "interval", "u4f", max=86399), F("", "interval", "u50", max=86400, **{"def": 86400})], postfix=" ", sep="-", separate=1),
            F("Days", "set", "u53", small=1, values=static(n0="sun", n1="mon", n2="tue", n3="wed", n4="thu", n5="fri", n6="sat"), **{"def": 127})]),
        tab("ARP"),
        boxed("ARP Opcode", "bd4", "b68", "arp-opcode", F("", "number", "u1d", max=65535, values=static(
            "", "request", "reply", "request-reverse", "reply-reverse", "DRARP-request", "DRARP-reply", "DRARP-error", "InARP-request",
            "InARP-reply", "ARP-NAK"))),
        boxed("ARP Hardware Type", "bd5", "b69", "arp-hardware-type", F("", "number", "u1e", max=65535), "Hardware Type"),
        boxed("ARP Packet Type", "bd6", "b6a", "arp-packet-type", F("", "number", "u1f", max=65535, radix=16), "Packet Type", postfix="hex"),
        F("ARP Addresses", "group", c=[
            match("Src. Address", "bd7", "b6b", F("", "network", "u20", maskid="u48"), "arp-src-address"),
            match("Dst. Address", "bd8", "b6c", F("", "network", "u21", maskid="u49"), "arp-dst-address")]),
        mac_box("ARP Src. MAC Address", "bd9", "b6d", "r22", "r23", "arp-src-mac-address", "Src. "),
        mac_box("ARP Dst. MAC Address", "bda", "b6e", "r24", "r25", "arp-dst-mac-address", "Dst. "),
        optional("ARP Gratuitous", "bf1", F("", "enm", "b5e", values=static("auto", "yes", "no"))),
        tab("STP"),
        boxed("STP Type", "bdd", "b71", "stp-type", F("", "number", "u2a", max=255, values=static(n0="config", n128="tcn")), "Type"),
        boxed("STP Flags", "bde", "b72", "stp-flags", F("", "number", "u2b", max=255, values=static(
            n1="topology-change", n128="topology-change-ack")), "Flags"),
        mac_box("STP Root Address", "be0", "b74", "r2e", "r2f", "stp-root-address"),
        boxed("STP Root Cost", "be1", "b75", "stp-root-cost", F("", "numberrange", "u30", highid="u31"), "Root Cost"),
        mac_box("STP Sender Address", "be3", "b77", "r34", "r35", "stp-sender-address"),
        boxed("STP Port", "be4", "b78", "stp-port", F("", "numberrange", "u36", highid="u37", max=65535), "Port"),
        F("STP Priorities", "group", c=[bounds("Root Priority", "bdf", "b73", "u2c", "u2d", "stp-root-priority"),
                                        bounds("Sender Priority", "be2", "b76", "u32", "u33", "stp-sender-priority")]),
        F("STP Ages", "group", c=[bounds("Msg. Age", "be5", "b79", "u38", "u39", "stp-msg-age"),
                                  bounds("Max. Age", "be6", "b7a", "u3a", "u3b", "stp-max-age")]),
        F("STP Time", "group", c=[bounds("Hello Time", "be7", "b7b", "u3c", "u3d", "stp-hello-time"),
                                  bounds("Forward Delay", "be8", "b7c", "u3e", "u3f", "stp-forward-delay")]),
        tab("Action"),
        F("Action", "enm", "u13", "action", values=static(**actions), width=4294967295), LINE,
        F("Log", "bool", "b5f", "log"), F("Log Prefix", "string", "s16", "log-prefix", max=31, opt=1),
        {"type": "deck", "selon": "Action", "panes": [
            {"vals": [3], "c": [F("Jump Target", "string", "s15", "jump-target", values=home)]},
            {"vals": [6], "c": [F("Packet Mark", "string", "s43", "new-packet-mark", values=PACKET_MARKS)]},
            {"vals": [7], "c": [F("To MAC Address", "macaddr", "r44", "to-src-mac-address")]},
            {"vals": [8], "c": [F("To MAC Address", "macaddr", "r45", "to-dst-mac-address")]},
            {"vals": [10], "c": [F("Src. MAC Address", "macaddr", "r46")]},
            {"vals": [11], "c": [F("New Priority", "enm", "u51", "new-priority", [F("", "number", max=7)], values=static(n65537="from ingress")),
                                 F("Passthrough", "bool", "b52", "passthrough", **{"def": 1})]}]},
        tab("Statistics"),
        F("Bytes", "bigbytes", "q2711", "bytes", ro=1, width=60), F("Packets", "bigdecimal", "q2710", "packets", ro=1, width=60),
        ENABLE, REMARK, {"type": "filter", "filteron": "Chain", "values": home},
        F("Reset Counters", "doit", cmd=2, icon=100), F("Reset All Counters", "doit", cmd=1, icon=100, **{"global": 1}),
        *({"name": what, "type": "cond", "c": [{"on": "MAC Protocol", "pred": OFF}, {"on": "MAC Protocol-Num", "pred": {"type": "number", "value": kinds}}]}
          for what, kinds in (("ip", [2048]), ("ipv6", [34525]), ("ipif", [2048, 34525]))),
        *({"name": what, "type": "cond", "c": [{"on": "Protocol", "pred": ON}, {"on": "Protocol-Not", "pred": OFF},
                                               {"on": "Protocol-Num", "pred": {"type": "number", "value": kinds}}]}
          for what, kinds in (("tcp", [6, 17]), ("tls", [6])))]

    def names():
        import openros_bridge_rules as frames
        return [{".id": f"*{n:X}", "name": chain} for n, chain in enumerate(frames.chains(path, menu(path)), 1)]

    listing = T("", "map", chains_path, None, [F("Name", "string", "sfe0010", "name", ro=1)], nameval="Name", rows=names)
    del listing["title"]
    listing["name"] = ""
    return [T(title, "map", chains, None, fields, name=name, autorefresh=2000, iconon="Action", icons=RULE_ICONS, ordered=1, refreshfilter=2,
              nameval={"type": "concat", "first": "Src. MAC Address", "second": "Dst. MAC Address", "sep": "->"},
              rows=lambda: menu(path), change=change, run={1: reset(True), 2: reset(False)}), listing]


COMMON = {"n0": "accept", "n1": "passthrough", "n2": "drop", "n3": "jump", "n4": "return", "n5": "log", "n6": "mark packet"}
FILTERS = frame_rules("Filters", "Bridge Filter Rule", BR + "/filter", "forward", (20, 31), (20, 30), {**COMMON, "n11": "set priority"})
NATS = frame_rules("NAT", "Bridge NAT Rule", BR + "/nat", "srcnat", (20, 29), (20, 28), {
    **COMMON, "n7": "src-nat", "n8": "dst-nat", "n9": "redirect", "n10": "arp-reply", "n11": "set priority"})


# ---- Hosts and MDB ----
def hosts():
    return [{**row, "vid": row.get("vid") or None, "dynamic": not row["managed"], "local": row["state"] == "permanent",
             "external": "extern_learn" in row["flags"], "on-interface": None if row["managed"] else row["interface"]} for row in menu(BR + "/host")]


HOSTS = T("Hosts", "map", (16, 3), BR + "/host", [
    F("MAC Address", "macaddr", "r2", "mac-address", width=115), optional("VID", "b7", F("", "number", "u6", max=4094, min=1), "vid", width=50),
    F("Interface", "enm", "u1", "interface", values=PORTS), F("On Interface", "enm", "u65", "on-interface", opt=1, ro=1, values=INTERFACES, width=100),
    F("Bridge", "enm", "u4", "bridge", values=BRIDGES, width=100),
    F("Remote IP", "union", c=[F("", "ipaddr", "u6b"), F("", "ip6addr", "a6c")], opt=1, ro=1, width=100),
    F("DHCPv4 IP", "ipaddr", "u9", opt=1, ro=1, width=100), F("DHCPv4 Server ID", "ipaddr", "ub", opt=1, ro=1, width=100),
    F("DHCPv4 Status", "enm", "u8", opt=1, ro=1, width=80, values=static(
        "bound", "requesting", "searching", "renewing", "rebinding", "expired", "relay agent"), **{"def": 4294967295}),
    F("DHCPv4 Expires After", "age", "ua", opt=1, ro=1, width=120), AUTOMATIC, REMARK, ENABLE,
    F("local", "flag", "b66", "local", hint="L"), F("external fdb", "flag", "b68", "external", hint="E"),
    F("aged", "flag", "b6d", hint="A"), F("aged on peer", "flag", "b6e", hint="a"),
], name="Host", autorefresh=3000, nameval="MAC Address", rows=hosts)


def groups():
    """Multicast groups. The menu has an entry for each port, the window one for all ports of a group."""
    found = {}
    for row in menu(BR + "/mdb"):
        key = row["bridge"], row["group"], row.get("vid") or 0, row["managed"]
        item = found.setdefault(key, {".id": row[".id"], "bridge": key[0], "group": key[1], "vid": key[2] or None, "dynamic": not key[3],
                                      "comment": row.get("comment", ""), "invalid": True, "interface": [], "on-interface": [], "ids": [],
                                      "disabled": row.get("disabled", False)})
        item["ids"].append(row[".id"])
        item["interface" if key[3] else "on-interface"].append(row["interface"])
        if row["active"]:
            item["invalid"] = False
    return [{**item, "interface": ",".join(item["interface"]), "on-interface": ",".join(item["on-interface"])} for item in found.values()]


def group_change(verb, attrs, row):
    path = BR + "/mdb"
    if verb == "remove":
        for ident in row["ids"]:
            menu(path, "remove", **{".id": ident})
        return row
    if verb == "set":
        old = {**{key: str(row[key] or "") for key in ("bridge", "group", "comment", "interface")}, "vid": str(row["vid"] or 0),
               "disabled": "true" if row["disabled"] else "false"}
        if set(attrs.get("interface", old["interface"]).split(",")) != set(old["interface"].split(",")):
            group_change("remove", {}, row)
            try:
                return group_change("add", {**old, **attrs}, None)
            except Exception:
                group_change("add", old, None)
                raise
        attrs.pop("interface", None)
        for ident in row["ids"] if attrs else ():
            menu(path, "set", **{".id": ident, **attrs})
        return row
    made = []
    try:
        for name in attrs.pop("interface", "").split(","):
            made.append(menu(path, "add", interface=name, **attrs))
    except Exception:
        for item in made:
            menu(path, "remove", **{".id": item[".id"]})
        raise
    return made[0]


GROUPS = T("MDB", "map", (16, 9), None, [
    F("Bridge", "enm", "u1", "bridge", values=BRIDGES, width=100), F("Group", "addr", "m8", "group", allow="46m", req=1, width=100),
    optional("VID", "b7", F("", "number", "u6", max=4094, min=1), "vid", width=50),
    several("Interface", "U4", "interface", able(2), min=1), several("On Interface", "U5", "on-interface", INTERFACES, ro=1, width=200),
    AUTOMATIC, BROKEN, REMARK, ENABLE,
], name="Bridge MDB Entry", autorefresh=3000, nameval="Group", rows=groups, change=group_change)


# ---- WireGuard ----
def trusted():
    """Whether the user who asks may see private keys."""
    import openros_system_accounts as accounts
    return accounts.trusted()


def wireguard_peers():
    config, open_, rows = links.net.load(), trusted(), []
    for row in links.peers(config):
        if not open_:
            row.pop("private-key", None)
            row.pop("preshared-key", None)
        elif any(row.get(key) for key in links.CLIENT):
            row["client-config"] = links.client_config(config, row)
            row["client-qr"] = scannable(row["client-config"])
        rows.append(row)
    return rows


@lru_cache(256)
def scannable(text):
    """The client draws # light and a space dark. Two light modules surround the code."""
    if not text:
        return ""
    from openros_interfaces_qr import draw
    code = draw(text)
    blank = ["0" * (len(code) + 4)] * 2
    lines = [*blank, *("00" + line + "00" for line in code), *blank]
    return "".join(line.translate({48: "#", 49: " "}) + "\n" for line in lines)


def wireguard_file(request):
    import openros_winbox_shell_files as files
    name = request.one(S, 0x3F9, "")
    name = name.decode("utf-8", "replace") if isinstance(name, bytes) else name
    if not name:
        raise ValueError("Enter a file name")
    return files, name


def wireguard_export(request, reply, row):
    if not trusted():
        raise ValueError("The file has private keys in it, so your group needs the policy \"policy\"")
    files, name = wireguard_file(request)
    name += "" if "." in name else ".conf"
    # Users who may only read the settings must not be able to load the keys.
    name += "" if files.private(name) else ".key"
    text = links.export_config(chosen(request))
    if any(item["name"] == name for item in files.rows()):
        raise ValueError("There is a file with this name already")
    files.save(name, text.encode())


def wireguard_import(request, reply, row):
    files, name = wireguard_file(request)
    try:
        text = files.load(name).decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("This is no WireGuard configuration") from None
    links.import_config(text, re.sub(r"[^A-Za-z0-9_-]", "-", name.partition(".")[0])[:15])
    links.forget()


def secret_or(name, number, ident, key):
    return F(name, "union", key=key, c=[F("", "number", number, opt=1, values=static(n0="none", n1="auto")), F("", "string", ident, opt=1)],
             opt=1, single=1)


TUNNELS = typed(70)
WIREGUARD = T("WireGuard", "map", None, None, [
    GENERAL, F("L2 MTU", "number", "u10065", nonpublic=1, override=1, **{"def": 1500}), mtu(**{"def": 1420}), LINE,
    F("Listen Port", "number", "u3eb", "listen-port", opt=1, width=55), F("Private Key", "secret", "s3e9", "private-key", opt=1, width=160),
    F("Public Key", "string", "s3ea", "public-key", ro=1, width=160),
    {"name": "WG Export", "type": "contextmenu", "link": [{"dst": "Interface"}], "open": "WireGuard", "tab": "WG Export"},
], name="Interface", icons={"0": 64}, inherit="iface", prefix="wg", typevalue=70, ident="interface",
    rows=listed("wireguard"), change=edits("wireguard"))
CONFIGURATIONS = {"type": "slot", "pred": {"type": "number", "value": [1]}, "slot": "family"}
WG_EXPORT = T("WG Export", "doit", (20, 110), None, [F("Interface", "enm", "ufe0001", values=TUNNELS), F("File Name", "string", "s3f9")],
              cmd=1, hide=1, nonpublic=1, run={1: wireguard_export})
WG_IMPORT = T("WG Import", "doit", (20, 110), None, [
    F("Old File Name", "string", "s3f9", title="File Name", on="oldfileman", values=dynamic(72, pred=CONFIGURATIONS)),
    F("File Name", "string", "s3f9", on="newfileman", values=dynamic(72, 5, pred=CONFIGURATIONS)),
    when("newfileman", None, {"type": "supportmsgid"}, hide=1),
    when("oldfileman", None, {"type": "not", "pred": {"type": "supportmsgid"}}, hide=1),
], cmd=2, run={2: wireguard_import})


def peer_change(verb, attrs, row):
    return {".id": links.change_peer(verb, row and row[".id"], attrs)}


PEERS = T("Peers", "map", (20, 110), None, [
    F("Name", "string", "sfe0010", "name", opt=1, width=100),
    F("Interface", "enm", "u3ef", "interface", values=TUNNELS, width=120),
    F("Public Key", "string", "s3ed", "public-key", width=160),
    secret_or("Private Key", "u401", "s400", "private-key"),
    F("Endpoint", "addr", "m3ee", "endpoint-address", allow="46D", opt=1, req=1, width=120),
    F("Endpoint Port", "number", "u3f6", "endpoint-port", max=65535, min=1, opt=1, width=60, **{"def": 0}),
    addresses("Allowed Address", "M3f0", "allowed-address", width=120),
    secret_or("Preshared Key", "u402", "s3f1", "preshared-key"),
    F("Persistent Keepalive", "interval", "u3f2", "persistent-keepalive", opt=1, width=55),
    F("Responder", "bool", "b406", "responder"), LINE,
    F("Current Endpoint Address", "addr", "m3f7", "current-endpoint-address", allow="46D", req=1, ro=1, width=80),
    F("Current Endpoint Port", "number", "u3f8", "current-endpoint-port", ro=1, width=80),
    F("Rx", "bigbytes", "q3f3", "rx", ro=1, width=80), F("Tx", "bigbytes", "q3f4", "tx", ro=1, width=80),
    F("Last Handshake", "interval", "u3f5", "last-handshake", ro=1, width=80), LINE,
    addresses("Client Address", "M3fb", "client-address", opt=1, width=120),
    addresses("Client DNS", "M3fc", "client-dns", allow="46", opt=1, width=120),
    F("Client Endpoint", "addr", "m3fd", "client-endpoint", allow="46D", opt=1, req=1, width=120),
    F("Client Keepalive", "interval", "u404", "client-keepalive", opt=1, width=55),
    F("Client Listen Port", "number", "u405", "client-listen-port", opt=1, width=55),
    addresses("Client Allowed Address", "M408", "client-allowed-address", opt=1, width=120),
    F("Client Config", "multilinestring", "s403", "client-config", lines=16, opt=1, ro=1),
    F("Client QR", "multilinestring", "s3fa", "client-qr", lines=75, opt=1, qr=1, ro=1),
    REMARK, ENABLE, AUTOMATIC, ABOUT,
], name="Wireguard Peer", autorefresh=1000, nameval="Public Key", rows=wireguard_peers, change=peer_change)

# ---- Mesh ----
# Linux meshes with batman-adv, which shares the purpose of these fields but not the protocol. What only HWMP+ has is left unbound.
MESH = "interface/mesh"
MESHES = typed(46)


def meshes():
    live = {row["name"]: row for row in links.view()[0]}
    # The device exists only while the mesh is enabled.
    return [{**live.get(row["name"], {"kind": "mesh", "running": False, "vrf": "main"}), **row,
             "inactive": not row["disabled"] and row["name"] not in live} for row in menu(MESH)]


def mesh_change(verb, attrs, row):
    if attrs.get("mesh-portal") == "true" and not (row or {}).get("gateway-down-kbit"):
        # What batman-adv announces when nobody says how fast the way out is.
        attrs.update({"gateway-down-kbit": "10000", "gateway-up-kbit": "2000"})
    menu(MESH, verb, **({".id": row[".id"]} if row else {}), **attrs)
    links.forget()
    return done(attrs.get("name") or row["name"])


def mesh_ports():
    return [{**row, "hello": round(row["hello-interval"] / 1000) if row.get("hello-interval") else 10,
             "active-type": "ethernet mesh" if row.get("status") == "attached" else None,
             "inactive": not row["disabled"] and row.get("status") != "attached"} for row in menu(MESH + "/port")]


def mesh_port_change(verb, attrs, row):
    hello = attrs.pop("hello", None)
    if hello is not None and (row or hello != "10"):
        # Only BATMAN_V has the setting, and its default fits a new port.
        attrs["hello-interval"] = str(int(hello) * 1000)
    result = menu(MESH + "/port", verb, **({".id": row[".id"]} if row else {}), **attrs)
    links.forget()
    return result if verb == "add" else row


def mesh_trace(task):
    wanted, limit = {"mesh": task.attrs.get("mesh", ""), "address": task.attrs.get("address", "")}, int(task.attrs.get("hoplimit") or 255)
    menu(MESH + "/mesh-traceroute", "set", **wanted)
    result = menu(MESH + "/mesh-traceroute")[0]
    hops = str(result.get("hop-times") or "").splitlines()
    for number, line in enumerate(hops[:limit], 1):
        _, hop, times = line.split(" ", 2)
        times = [float(value) for value in times.split(",") if value != "*"]
        cut = number == limit < len(hops)
        task.row({"hop": None if hop == "*" else hop, "ms": round(sum(times) / len(times)) if times else None,
                  "status": "ttl exceeded" if cut else "success" if hop != "*" else "timeout"}, number)
    if not hops:
        task.row({"hop": wanted["address"], "status": "timeout" if result.get("status") == "timed out" else "no route"}, 1)


MESH_TABLE = T("Mesh", "map", None, None, [
    GENERAL, sized(width=None), address(opt=1, ro=1, width=115), F("ARP", "enm", "u3ea", "arp", values=ARP_MODES, **{"def": 1}),
    F("ARP Timeout", "interval", "u1003b", "arp-timeout", opt=1, write=lambda text, attrs: attrs.update({
        "arp-timeout": str(round(links.seconds(text))) if text else "0"}), read=shows(lambda row: f"{row['arp-timeout']}s" if int(row["arp-timeout"]) else None)),
    optional("Admin. MAC Address", "b64", F("", "macaddr", "r65"), "admin-mac-address", inv=1),
    tab("HWMP"),
    F("Mesh Portal", "bool", "b66", "mesh-portal"),
    F("Default Hoplimit", "number", "u6a", max=255, min=1, **{"def": 32}),
    F("PREQ Waiting Time", "number", "u6b", max=30, min=1, postfix="s", **{"def": 4}),
    F("PREQ Retries", "number", "u6c", max=10, **{"def": 2}),
    F("PREQ Destination Only", "bool", "b6d", **{"def": 1}), F("PREQ Reply and Forward", "bool", "b6e", **{"def": 1}), LINE,
    F("PREP Lifetime", "interval", "u6f", max=3600, **{"def": 300}), F("RANN Interval", "interval", "u67", max=1800, **{"def": 10}),
    F("RANN Propagation Delay", "number", "u68", max=5000, min=100, postfix="ms", scale=10, **{"def": 500}),
    F("RANN Lifetime", "interval", "u69", max=3600, **{"def": 22}), F("Reoptimize Paths", "bool", "b6a"),
    {"name": "Mesh Traceroute", "type": "contextmenu", "link": [{"dst": "Mesh"}], "open": "Mesh", "tab": "Mesh Traceroute"},
], inherit="iface", typevalue=46, ident="interface", rows=meshes, change=mesh_change)
MESH_TRACE = command("Mesh Traceroute", "query", (135, 8), mesh_trace, [
    F("Mesh", "enm", "u1", "mesh", values=MESHES), F("Address", "macaddr", "r2", "address", values=dynamic(135, 7)),
    F("Hoplimit", "number", "u3", "hoplimit", max=255, min=1, **{"def": 255})], [
    F("Address", "macaddr", "r4", "hop", width=120), F("Time", "number", "u5", "ms", postfix="ms", width=80),
    F("Status", "enm", "u6", "status", opt=1, width=80, values=static("", "success", "ttl exceeded", "no route", "timeout"))],
    ordered=1, **MEASURES)
MESH_PORTS = T("Ports", "map", (135, 6), None, [
    F("Interface", "enm", "u3", "interface", width=100, values=dynamic(20, 0, pred={
        "type": "slot", "pred": {"type": "not", "pred": {"type": "bitmap", "mask": 65600, "value": 0}}, "slot": "caps"})),
    F("Mesh", "enm", "u4", "mesh", values=MESHES, width=100), LINE,
    F("Path Cost", "number", "u1", "path-cost", **{"def": 10}), F("Hello Interval", "number", "u34", "hello", max=60, min=1, postfix="s", **{"def": 10}),
    F("Port Type", "enm", "u32", values=static("auto", "WDS", "wireless", "ethernet")), LINE, F("DR Address", "macaddr", "r35", ro=1),
    {"type": "statusbar", "c": [F("Active Type", "enm", "u33", "active-type", values=static(
        "", "wireless", "WDS", "ethernet mesh", "ethernet bridge", "ethernet mixed"))]},
    ENABLE, REMARK, AUTOMATIC, F("inactive", "flag", "bfe0008", "inactive", hint="I"),
], name="Mesh Port", autorefresh=2000, nameval="Interface", refreshfilter=2, rows=mesh_ports, change=mesh_port_change)
def mesh_fdb():
    """The hosts of a mesh. The groups that a host listens to are in the same tables of batman-adv, and an address is there
    once for each VLAN it was seen in."""
    found = {}
    for row in menu(MESH + "/fdb"):
        if not int(row["mac-address"][:2], 16) & 1:
            found.setdefault((row["mesh"], row["type"], row["mac-address"]), {**row, "type": {"global": "mesh"}.get(row["type"], row["type"]),
                                                                              "seen": row.get("originator-age") or row.get("age") or "0ms"})
    return list(found.values())


MESH_FDB = T("FDB", "map", (135, 7), MESH + "/fdb", [
    F("Mesh", "enm", "u5", "mesh", values=INTERFACES, width=100),
    F("Type", "enm", "u6", "type", width=50,
      values=static("", "local", "outsider", "direct", "mesh", "neighbor", "larval")),
    F("MAC Address", "macaddr", "r2", "mac-address", width=115),
    F("On Interface", "enm", "u1", "interface", opt=1, values=INTERFACES, width=100),
    F("Lifetime", "number", "u7", "lifetime", opt=1, postfix="s", width=50),
    F("Age", "age", "u3", width=100, read=shows(lambda row: links.span(int(row["seen"][:-2]) // 1000))), LINE,
    F("Metric", "number", "u8", "metric", width=50), F("Seq. Number", "number", "u9", "seq-number", width=50),
    F("root", "flag", "ba", hint="R", read=lambda row: False), F("active", "flag", "bfe0008", hint="A", inv=1, read=lambda row: True),
], name="Mesh FDB Entry", autorefresh=3000, nameval="MAC Address", ro=1, rows=mesh_fdb)


WINDOWS = [
    W("Interfaces", [GENERIC, DETECTED, DETECTION, LIST_TABLE, MEMBERS, ETHERNET, PWR, POWER_CYCLE, CABLE_TEST, EOIP, IPIP, GRE,
                     VLAN, VXLAN, VTEP, FDB, VRRP, VETH, MACSEC, PROFILES, MACVLAN, BONDING, MONITOR, LOOPBACK, VRF,
                     LTE, LTE_UPGRADE, LTE_CELLS, APN, LTE_SCAN,
                     names_table("LTE Bands", (20, 85), "LTE Band"), names_table("NR Bands", (20, 103), "NR Band"),
                     names_table("LTE Network Modes", (20, 105), "LTE Network Mode", "3g", "lte", "5g"),
                     MODEM, ANTENNA, PWR_SETUP], icon=5, prio=99),
    W("Bridge", [BRIDGE, BRIDGE_SETTINGS, BRIDGE_PORTS, BRIDGE_VLANS, INSTANCES, OVERRIDES, MVRP, *FILTERS, *NATS, HOSTS, GROUPS], icon=1, prio=101),
    W("WireGuard", [WIREGUARD, WG_EXPORT, WG_IMPORT, PEERS], icon=39, prio=100),
    W("Mesh", [MESH_TABLE, MESH_TRACE, MESH_PORTS, MESH_FDB], icon=13, prio=102),
    W("6to4", [SIX_TO_FOUR, IPIPV6, EOIPV6], _unnamed=1), W("gre6", [GRE6], _unnamed=1),
]
