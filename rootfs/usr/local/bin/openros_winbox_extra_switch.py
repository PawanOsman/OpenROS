# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The Switch menu of WinBox, once for each of the two chip families that RouterOS knows.

A switch of OpenROS is a bridge with its ports. What only a chip can do has no property here, so it is refused by name."""
import hashlib
import ipaddress
from pathlib import Path

import openros_board_peer as board
import openros_interfaces as links
import openros_sections as sections
import openros_routing_switch as trunks
import openros_switch_asic as asic
import openros_switch_chip as chip
import openros_switch_rules as rules
from openros_winbox_extra_fields import NONE, any_of, button, field_is, group, none_of, only, typed, when
from openros_winbox_forms import (
    ABOUT, AUTOMATIC, BROKEN, ENABLE, ENDED, F, LINE, REMARK, T, W, Names, count, default, dynamic, encode, optional, pair,
    apply, request_attrs, seconds, static, switched, tab, tables, text)
from openros_winbox_services_windows import builtin

BASE = chip.BASE
STD_ID, SET, U = 0xFE0001, 0xFE0003, 0x08000000
PORT_PATH = (20, 55)
SWITCHES, PORTS, NEW_PORTS, TRUNKS, GROUPS = (dynamic(20, n) for n in (51, 55, 74, 81, 76))
PROFILES, MAPS, MANAGERS, PAUSES = (dynamic(20, n) for n in (114, 115, 120, 126))
MEMBERS, WITH_CPU = pair(NEW_PORTS, TRUNKS), pair(PORTS, dynamic(20, 0, pred=typed("type", 40)))
GROUP = default(NONE, "none", GROUPS)
ETHERTYPES = {2048: "ip", 2054: "arp", 32821: "rarp", 32923: "appletalk-ddp", 33011: "appletalk-aarp", 33024: "vlan", 33079: "ipx",
              34525: "ipv6", 34915: "pppoe-discovery", 34916: "pppoe-session"}
ETHERTYPE = static(**{f"n{number}": name for number, name in ETHERTYPES.items()})
PROTOCOLS = {1: "icmp", 2: "igmp", 3: "ggp", 4: "ip-encap", 5: "st", 6: "tcp", 8: "egp", 12: "pup", 17: "udp", 20: "hmp", 22: "xns-idp",
             27: "rdp", 29: "iso-tp4", 33: "dccp", 36: "xtp", 37: "ddp", 38: "idpr-cmtp", 41: "ipv6-encap", 46: "rsvp", 47: "gre",
             50: "ipsec-esp", 51: "ipsec-ah", 73: "rspf", 81: "vmtp", 89: "ospf", 94: "ipip", 97: "etherip", 98: "encap", 103: "pim",
             112: "vrrp", 115: "l2tp", 132: "sctp", 136: "udp-lite"}
COLORS, ISOLATIONS = static("green", "yellow", "red", "drop"), static("promiscuous", "isolated", "community1", "community2")
FRAMES = static("none", "untagged and priority tagged frames only", "tagged frames only", "all frames")
FRAME_WORDS = {"untagged-or-priority-tagged": "untagged and priority tagged frames only", "all": "all frames"}
LOOKUPS = static("untagged or tagged", "priority tagged or tagged", "tagged", "any")
EXACT = "/FF:FF:FF:FF:FF:FF"


# ---- helpers ----
def cap(name, value, negative=False):
    """A condition on what the board can do."""
    pred = {"type": "syscap", "value": value} if isinstance(value, int) else value
    return when(name, {"pred": none_of(pred) if negative else pred}, hide=1)


def window(name, bit, *tabs, **attrs):
    return W(name, tabs, "Switch", pred={"type": "syscap", "value": bit}, prio=101, **attrs)


def pick(name, flag, kind, id, key=None, *, outer=None, **attrs):
    """A field that can be left out. outer holds what belongs to the frame around it, such as its width."""
    return optional(name, flag, F("", kind, id, **attrs), key, **(outer or {}))


def many(name, id, key, values, **attrs):
    return F(name, "multinumber", id, key, [F("", "enm", values=values)], **attrs)


def refuse(sentence):
    def change(*_):
        raise ValueError(sentence)
    return change


def no_group(id, **attrs):
    return F("QoS Group", "enm", id, values=GROUP, **attrs, **only("none", "Choose a QoS group for a DSCP value, a protocol or a reserved address"))


def change(path, verb, attrs, row=None):
    if verb == "add" and switched(path):
        # Some of these menus start an entry disabled, the client an enabled one.
        attrs.setdefault("disabled", "false")
    return sections.change(path, verb, {**({".id": row[".id"]} if row else {}), **attrs})


def _settle(path, attrs, row, usual):
    """A port with settings of its own cannot leave its bridge. Forget them when they are back to what Linux does anyway."""
    result = change(path, "set", attrs, row)
    now = next((item for item in sections.read(path) if item[".id"] == row[".id"]), {})
    if now.get("configured") and all((now.get(key) or False) == value for key, value in usual.items()):
        change(path, "reset", {}, row)
    return result


def _entry(*parts):
    """An identifier that an entry keeps while its ports change."""
    return "*" + hashlib.sha256("/".join(map(str, parts)).encode()).hexdigest()[:7].upper()


def _addresses(path):
    """Entries of the forwarding table. Learned ones carry the mark of a dynamic one."""
    return [{**row, ".id": _entry(row["switch"], row["mac-address"], row.get("vlan-id") or 0), "dynamic": not row.get("managed"), "_row": row}
            for row in sections.read(path)]


def _switch_of(ports):
    """The bridge that a list of ports belongs to. These forms do not ask for the switch."""
    import openros_network as net
    owners = {net.load()["ports"].get(port) for port in ports.split(",") if port}
    if len(owners) != 1 or None in owners:
        raise ValueError("Choose ports of one bridge")
    return owners.pop()


def _every_port():
    """All ports of the only switch, for forms that work on a switch as a whole."""
    rows = sections.read(BASE)
    if len(rows) != 1:
        raise ValueError("There is no switch" if not rows else "There are several switches. Use the console to choose the ports")
    return rows[0]["name"], rows[0]["ports"]


def _next_order(path):
    return str(min(4000, max((row["order"] for row in sections.read(path)), default=90) + 10))


def _kib(value):
    """KiB per second of a rate in bits per second, rounded up."""
    return str(max(1, -(-count(value, {}) // 8192)))


def rate(name, id, key, **attrs):
    def write(value, out):
        out[key] = "" if value in ("", "0") else _kib(value)
    return F(name, "bigunit", id, key, read=lambda row: None if row.get(key) in (None, "") else str(int(row[key]) * 8192), write=write, **attrs)


def _hex(value, attrs):
    number = next((n for n, name in ETHERTYPES.items() if name == value), None)
    attrs["protocol"] = value if number in (None, 2048, 2054, 34525) else f"0x{number:04x}"


def ethertype(name, flag, id, key, limits=True, **attrs):
    return pick(name, flag, "number", id, key, radix=16, values=ETHERTYPE, **({"def": 2048, "max": 65535, "min": 1} if limits else {}), **attrs)


# ---- first family: ports ----
def _bits(value):
    return None if value in (None, "") else str(count(str(value), {}))


def _port_rows():
    limits = {row["port"]: row["rate"] * 8192 for row in sections.read(chip.POLICE) if not row["disabled"]}
    shaped = {row["port"]: _bits(row["rate"]) for row in sections.read(chip.SHAPE) if not row.get("disabled")}
    return [{**row, "ingress-rate": limits.get(row["name"]), "egress-rate": shaped.get(row["name"])} for row in sections.read(chip.PORT)]


def _limit(path, port, value):
    """One limit of a port, kept as an entry of the table that holds such limits."""
    old = next((row for row in sections.read(path) if row["port"] == port), None)
    if value in ("", "0"):
        if old:
            change(path, "remove", {}, old)
        return
    wanted = {"rate": _kib(value) if path == chip.POLICE else str(count(value, {}))}
    if old is None:
        change(path, "add", {"port": port, **wanted, "disabled": "false"})
    else:
        change(path, "set", wanted, old)
        if old.get("disabled"):
            change(path, "enable", {}, old)


def _port_save(verb, attrs, row):
    if verb != "set":
        raise ValueError("Add ports in the Bridge window")
    if "default-vlan-id" in attrs:
        links.change_port("set", row["name"], {"pvid": attrs["default-vlan-id"]})
    for key, path in (("ingress-rate", chip.POLICE), ("egress-rate", chip.SHAPE)):
        if key in attrs:
            _limit(path, row["name"], attrs[key])


def _isolate(verb, attrs, row):
    if verb != "set":
        raise ValueError("Add ports in the Bridge window")
    return _settle(chip.ISOLATION, attrs, row, {"forwarding-override": False, "forward-to": False})


def _parts(request, reply, row):
    """Three windows show parts of the table of ports. A request does not say which of them it comes from."""
    names, wanted = Names(), []
    for page in tables()[PORT_PATH]:
        before = row.get("_from", {}).get(id(page), row)
        attrs = {key: value for key, value in request_attrs(page, request, names).items() if text(before.get(key)) != value}
        if attrs:
            wanted.append((page, attrs, before))
    for page, attrs, before in wanted:
        apply(page, "set", attrs, before)
    reply.add(U, STD_ID, request.one(U, STD_ID))


ETHERNET = dynamic(20, 0, pred=typed("type", 1))
CHIPS = """ADMtek|IC Plus 175C|IC Plus 178C|IC Plus 175D|Atheros 8316|Atheros 7240|Atheros 8227|Atheros 8327|Atheros 8236|QCA 8513L
Atheros 8327N|QCA 8519|QCA 8511|QCA 8337|MediaTek MT7621|Realtek RTL8367|Marvell 98DX3236|Marvell 98DX8216|Marvell 98DX8208
Marvell 98DX8332|Marvell 98DX8212|Marvell 98DX3257|IPQ PPE|Marvell 98DX8525|Marvell 98PX1012|Marvell 98DX4310|Marvell 98DX224S
Marvell 98DX226S|Marvell 88E6393X|Marvell 98DX3255|Marvell 88E6191X|Marvell 98DX2528|Marvell 98CX8410|Marvell 88E6341|MediaTek MT7531
Marvell 88E6190|Marvell 98DX7335|Marvell 98DX3510|Marvell 98DX3550|MediaTek MT7531AE|Marvell 98DX1508M|IPQ 9570|Marvell 98DX3530
Marvell 98DX4550M|QCA 8386|EN7523|Marvell 98DX2521|Marvell 98DX2556|Marvell 98DX2588|Marvell 98DX7335M""".replace("\n", "|").split("|")
SWITCH = T("Switch", "map", (20, 51), BASE, name="Switch", nameval="Name", nonaddable=1, change=refuse("Change this bridge in the Bridge window"), c=[
    F("Name", "string", "sfe0010", "name", min=1, width=100), F("Type", "enm", "u1", values=static(*CHIPS), ro=1, width=70),
    F("Mirror Source", "enm", "u2", values=ETHERNET, on="switch_mirror1", opt=1, width=80),
    F("Mirror Target", "enm", "u5", values=pair(ETHERNET, static(n4294967295="cpu")), on="switch_mirror1_or_mirror_prestera", opt=1, width=80),
    F("Mirror Egress Target", "enm", "ua", values=default(0, "none", PORTS), on="switch_mv88e6xxx", width=80),
    F("RSPAN", "bool", "bc", on="prestera", width=40), F("RSPAN Ingress Vlan ID", "number", "ud", max=4095, min=1, on="prestera", width=80),
    F("RSPAN Egress Vlan ID", "number", "ue", max=4095, min=1, on="prestera", width=80), LINE,
    F("Switch All Ports", "bool", "b6"), pick("Cpu Flow Control", "b8", "bool", "b7", outer={"on": "old_or_amethyst"}),
    F("L3 Hw Offloading", "bool", "b9", on="prestera"), F("QoS Hw Offloading", "bool", "bb", on="crs_prestera"), BROKEN,
    cap("crs_prestera", 53), cap("switch_mv88e6xxx", 62), cap("prestera", 53), cap("switch_mirror_prestera", 63),
    cap("nomarvellswitches", 63, True), cap("old_or_amethyst", any_of({"type": "syscap", "value": 52}, {"type": "syscap", "value": 62})),
    cap("switch_mirror1", 61), cap("switch_mirror1_or_mirror_prestera", any_of({"type": "syscap", "value": 61}, {"type": "syscap", "value": 63}))])
WIDE, NARROW = {"width": 80}, {"width": 45}
PORT = T("Port", "map", PORT_PATH, chip.PORT, name="Switch Port", nameval="Name", nonaddable=1, ident="interface", rows=_port_rows, change=_port_save, c=[
    F("Name", "enm", "ufe0001", "name", ro=1, width=100, values=pair(dynamic(20, 0), static(
        n16777216="switch1 cpu", n16777217="switch2 cpu", n16777218="switch3 cpu"))),
    F("Switch", "enm", "u1", "switch", values=SWITCHES, ro=1, width=80),
    F("VLAN Mode", "enm", "u6", values=static("disabled", "fallback", "check", "secure"), on="old_switch", width=80),
    F("VLAN Header", "enm", "u9", values=static("leave as is", "always strip", "add if missing"), on="old_switch", width=80),
    F("Default VLAN ID", "number", "ua", "default-vlan-id", **{"def": 0}, max=4095, on="old_switch", opt=1, optval=NONE, width=100),
    {**LINE, "on": "old_switch"}, pick("Ingress Rate", "bb", "bigunit", "qc", "ingress-rate", outer={"on": "switch_rate", **WIDE}),
    pick("Egress Rate", "bd", "bigunit", "qe", "egress-rate", outer={"on": "switch_rate", **WIDE}), {**LINE, "on": "switch_rate"},
    F("Storm Rate", "fixedpoint", "u1d", **{"def": 100}, high=10000, low=1, on="prestera", postfix="%", scale=100, width=80),
    F("Limit Broadcasts", "bool", "b12", **{"def": 1}, on="prestera"), F("Limit Unknown Unicasts", "bool", "b10", on="prestera"),
    F("Limit Unknown Multicasts", "bool", "b11", on="prestera"),
    *(F("Mirror " + way, "bool", id, on=on, **NARROW) for way, id in (("Ingress", "b16"), ("Egress", "b17"))
      for on in ("switch_mirror_prestera", "switch_mv88e6xxx")),
    F("Mirror Ingress Target", "enm", "u18", values=default(0, "none", PORTS), on="switch_mv88e6xxx"),
    F("L3 Hw Offloading", "bool", "b15", on="prestera"), BROKEN, cap("switch_mv88e6xxx", 62), cap("switch_rate", 64), cap("old_switch", 52),
    cap("prestera", 53), cap("switch_mirror_prestera", 63)])
ISOLATED = T("Port Isolation", "map", PORT_PATH, chip.ISOLATION, name="Switch Port Isolation", nameval="Name", nonaddable=1, ident="interface",
             change=_isolate, c=[
    F("Name", "string", "sfe0010", "name", ro=1, width=100), F("Switch", "enm", "u1", "switch", values=SWITCHES, ro=1, width=80), LINE,
    F("Forwarding Override", "bool", "b14", "forwarding-override"), many("Forward To", "U13", "forward-to", PORTS, on="override", width=400), BROKEN,
    when("override", field_is("Forwarding Override", "bool", 1))])


# ---- VLAN, for both families ----
def _vlan(verb, attrs, row):
    """The client names the ports of a VLAN. A new one becomes tagged, and a port that is untagged now stays so."""
    if verb != "add" and row.get("dynamic"):
        raise ValueError("This VLAN comes from the PVID of its ports. Change it in the Bridge window")
    if attrs.pop("_shared", None) and verb == "set":
        raise ValueError("Linux learns addresses for each VLAN on its own")
    if "ports" in attrs:
        ports = [port for port in attrs.pop("ports").split(",") if port]
        plain = set((row or {}).get("untagged", "").split(","))
        if verb == "add" and "switch" not in attrs:
            attrs["switch"] = _switch_of(",".join(ports))
        attrs.update(tagged=",".join(p for p in ports if p not in plain), untagged=",".join(p for p in ports if p in plain))
    return change(chip.VLAN, verb, attrs, row)


def _learning(shared):
    """Linux keeps the addresses of each VLAN apart. A new form of the first family says otherwise, so only an edit is refused."""
    def write(value, attrs):
        if value == shared:
            attrs["_shared"] = True
    return {"read": lambda row: "false" if shared == "true" else "true", "write": write}


VLAN = T("VLAN", "map", (20, 53), chip.VLAN, name="Switch VLAN", nameval="VLAN ID", change=_vlan, c=[
    F("Switch", "enm", "u1", "switch", values=SWITCHES, width=80), F("VLAN ID", "number", "ud", "vlan-id", max=4095, width=50),
    many("Ports", "Ub", "ports", PORTS, width=150), F("Independent Learning", "bool", "b3d", **_learning("false")), ENABLE, BROKEN, REMARK])


# ---- rules ----
def _masked(key, network):
    """An address with its mask as text, which the rule keeps as a network."""
    def read(row):
        if not row.get(key):
            return None
        net = ipaddress.ip_network(row[key], strict=False)
        return net.with_netmask if network == 4 else str(net)

    def write(value, attrs):
        attrs[key] = str(ipaddress.ip_network(value, strict=False)) if value else ""
    return {"read": read, "write": write}


def _mac_mask(key):
    def write(value, attrs):
        attrs[key] = value.removesuffix(EXACT)
    return {"read": lambda row: row.get(key) and (row[key] if "/" in row[key] else row[key] + EXACT), "write": write}


def _protocol(value, attrs):
    number = next((n for n, name in PROTOCOLS.items() if name == value), value)
    attrs["protocol"] = value if value in ("", "tcp", "udp", "icmp") else str(number)


def _verdict(verb, attrs, row):
    """RouterOS drops a frame by sending it to an empty list of ports."""
    if "set-new-dst-ports" in attrs:
        attrs["action"] = "drop" if attrs.pop("set-new-dst-ports") == "true" else "accept"
    elif verb == "add":
        attrs["action"] = "accept"
    return change(chip.RULE, verb, attrs, row)


def macs(name, flag, first, second, key):
    pairs = F("", "tuple", c=[F("", "macaddr", first), F("", "macaddr", second, **{"def": 255})], sep="/", separate=1)
    return optional(name, flag, pairs, key, width=100, **_mac_mask(key))


def network(name, flag, address, mask, key, six=False):
    masks = [F("", "ip6addr", "a" + mask[0]), F("", "number", "u" + mask[1], max=128)] if six else [F("", "ipaddr", mask), F("", "netmask", mask)]
    pairs = F("", "tuple", c=[F("", "ip6addr" if six else "ipaddr", address), F("", "union", c=masks, single=1)], sep="/", separate=1)
    return optional(name, flag, pairs, key, **_masked(key, 6 if six else 4))


def ports(name, flag, first, last, key):
    return optional(name, flag, F("", "numberrange", first, highid=last, max=65535, defhigh=65535, deflow=0), key)


RULE = T("Rule", "map", (20, 54), chip.RULE, name="Switch Rule", ordered=1, change=_verdict,
         nameval={"type": "concat", "first": "Src. MAC Address", "second": "Dst. MAC Address", "sep": "->"}, c=[
    tab("Match"), F("Switch", "enm", "u1", "switch", values=SWITCHES, width=80), many("Ports", "Ub", "ports", WITH_CPU, optid="b4a", width=150),
    macs("Src. MAC Address", "b34", "r14", "r15", "src-mac-address"), macs("Dst. MAC Address", "b35", "r16", "r17", "dst-mac-address"),
    ethertype("MAC Protocol", "b30", "u31", "mac-protocol"),
    group("VLAN", pick("VLAN Header", "b18", "enm", "b19", values=static("not present", "present")),
          pick("VLAN ID", "b1a", "number", "ud", "vlan-id", max=4095), pick("VLAN Priority", "b9", "number", "ua", "vlan-priority", max=7)), LINE,
    pick("Rate", "b3a", "bigunit", "q44"),
    group("IP", network("Src. Address", "b36", "u1b", "u1c", "src-address"), network("Dst. Address", "b37", "u1d", "u1e", "dst-address"),
          pick("DSCP", "b21", "number", "u22", "dscp", max=63)),
    group("IP 6", network("Src. Address 6", "b39", "a2b", ("49", "2c"), "src-address6", True),
          network("Dst. Address 6", "b38", "a29", ("48", "2a"), "dst-address6", True),
          pick("Traffic Class", "b32", "number", "u33", max=255), pick("Flow Label", "b2d", "number", "u2e", max=1048575)),
    group("L3", pick("Protocol", "b1f", "number", "u20", "protocol", **{"def": 6}, max=255, min=1, outer={"write": _protocol},
                     values=static(**{f"n{number}": name for number, name in PROTOCOLS.items()}))),
    group("L4", ports("Src. Port", "b23", "u24", "u25", "src-port"), ports("Dst. Port", "b26", "u27", "u28", "dst-port")),
    tab("Action"), F("Copy To CPU", "bool", "b2"), F("Redirect To CPU", "bool", "b3"), F("Mirror", "bool", "b8", on="mirror_or_mirror1", **NARROW), LINE,
    many("Mirror Ports", "U43", None, PORTS, on="switch_mv88e6xxx", optid="b42"),
    F("Set New Dst. Ports", "bool", "be", "set-new-dst-ports", read=lambda row: text(row["action"] == "drop")),
    many("New Dst. Ports", "Uf", None, pair(WITH_CPU, static(n4294967295="all")), on="newports", width=150, **only(
        "", "A rule can drop frames, but it cannot send them to other ports")), LINE,
    pick("New VLAN ID", "b10", "number", "u11", max=4095), pick("New VLAN Priority", "b12", "number", "u13", max=7),
    {"type": "deck", "panes": [{"on": "crs_prestera", "c": [
        pick("New QoS Profile", "b45", "enm", "u46", values=PROFILES), F("Keep QoS Fields", "bool", "b47", on="new_qos"),
        pick("New VRF", "b4b", "enm", "u4c", values=dynamic(20, 101))]}]},
    ENABLE, BROKEN, REMARK, AUTOMATIC, ABOUT, cap("switch_mv88e6xxx", 62), when("newports", field_is("Set New Dst. Ports", "bool", 1), hidedynamicly=1),
    cap("crs_prestera", 53), when("new_qos", field_is("New QoS Profile", "bool", 1), hidedynamicly=1),
    cap("mirror_or_mirror1", any_of({"type": "syscap", "value": 61}, {"type": "syscap", "value": 63}))])
HOST = T("Host", "map", (20, 52), chip.HOST, name="Switch Host", nameval="MAC Address", rows=lambda: _addresses(chip.HOST),
         change=lambda *request: _replace(chip.HOST, "ports")(*request), c=[
    F("Switch", "enm", "u1", "switch", values=SWITCHES, width=80), F("MAC Address", "macaddr", "rc", "mac-address", width=120),
    many("Ports", "Ub", "ports", WITH_CPU, width=150), F("Timeout", "number", "u6", opt=1, postfix="s", ro=1, width=50), LINE,
    F("Copy To CPU", "bool", "b2"), F("Redirect To CPU", "bool", "b3"), F("Drop", "bool", "b7", **NARROW), F("Mirror", "bool", "b8", **NARROW), LINE,
    F("VLAN ID", "number", "ud", "vlan-id", **{"def": NONE}, max=4095, opt=1), F("Share VLAN Learned", "bool", "b3c"), AUTOMATIC, BROKEN])


# ---- L3HW ----
def _route_state(request, reply, row):
    state, names = asic.l3_status(), Names()
    values = {"state": "Net Failure" if state["offload-failed"] else "OK",
              **{key: state[key] for key in ("ipv4-offloaded", "ipv6-offloaded") if isinstance(state[key], int)}}
    for node in ROUTES:
        if node.get("_key") in values:
            encode(node, str(values[node["_key"]]), reply, names)


def figure(name, id, key=None, *, kind="number", **attrs):
    return F(name, kind, id, key, ro=1, **attrs)


OLD = {"on": "notpresteraac3"}
ROUTES = [
    figure("Error Code", "uc93"), figure("State", "uc93", "state", kind="enm", values=static(
        n0="OK", n1="Stopping", n2="Starting", n3="FIB Failure", n4="Net Failure", n5="Switch Failure", n6="FastTrack Failure",
        n4294967284="OUt Of Memory")), LINE,
    *(node for family, base in ((4, 0xbb8), (6, 0xc1c)) for node in (
        *(figure(f"IPv{family} {word}", f"u{base + n:x}", f"ipv{family}-offloaded" if n == 1 else None)
          for n, word in enumerate(("Routes Total", "Routes HW", "Routes CPU", "Shortest HW Prefix", "Hosts"))), LINE)),
    figure("Route Queue Size", "uc80"), figure("Route Queue Rate", "uc81"), figure("Route Process Rate", "uc82"), LINE,
    figure("Nexthop Cap", "uc91"), figure("Nexthop Usage", "uc92"), {**LINE, **OLD}, figure("VXLAN MTU Drop Packet", "ud48", **OLD), {**LINE, **OLD},
    figure("FastTrack IPv4 Conns", "ubbd", **OLD),
    *(figure("FastTrack " + word, f"u{0xc83 + n:x}", **OLD) for n, word in enumerate((
        "Queue Size", "Queue Rate", "Process Rate", "HW Min Speed", "HW Offloaded", "HW Unloaded"))), {**LINE, **OLD},
    figure("LPM Cap", "uc89", **OLD), figure("LPM Usage", "uc8a", **OLD), figure("LPM Bank Cap", "uc8b", **OLD),
    F("LPM Bank Usage", "multinumber", "Uc8c", c=[F("", "number")], ro=1, **OLD), {**LINE, **OLD},
    figure("PBR Cap", "uc8d", **OLD), figure("PBR Usage", "uc8e", **OLD), figure("PBR LPM Bank", "uc8f", **OLD), figure("NAT Usage", "uc90", **OLD),
    ABOUT, cap("notpresteraac3", 71, True)]
L3 = board.SWITCH_L3
def _l3():
    """What Linux does for a switch chip that routes. A packet that needs an ICMP error always goes to the processor."""
    row = asic.l3_status()
    return [{**row, "ipv6-hw": row.get("ipv6-offloaded") not in (0, "unavailable"), "fasttrack-hw": False, "autorestart": False,
             "supports-fasttrack-hw": False, "icmp-reply-on-error": True}]


L3HW = T("L3 Hw Settings", "item", (20, 17), L3, rows=_l3,
         change=refuse("Linux decides itself which routes it gives to the switch chip"), c=[
    tab("General"), F("Autorestart", "bool", "b72", "autorestart"), F("Fasttrack Hw", "bool", "b64", "fasttrack-hw", on="notpresteraac3set"),
    F("IPv6 Hw", "bool", "b65", "ipv6-hw"), F("ICMP Reply On Error", "bool", "b66", "icmp-reply-on-error"), LINE,
    F("Supports Fasttrack Hw", "bool", "b67", "supports-fasttrack-hw", ro=1), tab("Advanced"),
    F("Route Queue Limit High", "number", "u69", "route-queue-limit-high"), F("Route Queue Limit Low", "number", "u68", "route-queue-limit-low"),
    F("SHWP Reset Counter", "number", "u6a"), F("Partial Offload Chunk", "number", "u6b", max=65535, min=16, on="presterabc2"),
    F("Route Index Delay Max", "interval", "u6d", scale=100), F("Route Index Delay Min", "interval", "u6c", scale=100),
    F("Neighbour Keepalive Interval", "interval", "u6e", max=65535, min=500, scale=100),
    F("Neighbour Discovery Interval", "interval", "u6f", max=65535, min=3000, scale=100), F("Neighbour Discovery Burst Limit", "number", "u70"),
    F("Neighbour Discovery Burst Delay", "interval", "u71", max=65535, min=1, scale=100), F("Neighbour Dump Retries", "number", "u73", max=255),
    tab("Monitor"), {"type": "status", "path": [20, 51], "cmd": 3, "c": ROUTES}, cap("presterabc2", 72), cap("notpresteraac3set", 71, True)])


# ---- first family: QoS ----
def _queue_boards():
    """The boards with a small packet buffer, among those with this kind of chip."""
    def boards(*names):
        return any_of(*({"type": "board", "re": 0, "value": name} for name in names))
    small = any_of(boards("CRS504-4XQ", "CRS510-8XS-2XQ", "CRS518-16XS-2XQ"), boards("CCR2216-1G-12XS-2XQ", "RDS2216-2XG-4S+4XS-2XQ"))
    chip72, chip71 = {"type": "syscap", "value": 72}, {"type": "syscap", "value": 71}

    def both(first, second):
        return none_of(any_of(none_of(first), none_of(second)))
    aldrin = both(none_of(any_of(none_of(small), none_of(chip72))), none_of(chip71))
    return aldrin, both(none_of(aldrin), chip72)


def _pause_of_port(value, attrs):
    raise ValueError("Pause settings belong to one port here. Change them in the Priority Flow Control table")


def _counters():
    """The local ports with what they have carried."""
    paused = {entry["interface"]: entry["name"] for entry in _pauses() if "interface" in entry and not entry.get("disabled")}
    return [{**row, "name": row["port"], "queues": True, "running": True, "pfc": paused.get(row["port"], NO_PAUSE)}
            for row in sections.read(chip.STATS)]


def sizes(name, on, kind, *parts):
    """Numbers of one queue side by side. Three of them are a pair inside a pair, as in the reference."""
    inner = [F(title, kind, id, ro=1) for title, id in parts]
    if len(inner) == 3:
        inner[1:] = [F("", "tuple", c=inner[1:], ro=1, separate=1)]
    return F(name, "tuple", c=inner, on=on, ro=1, separate=1)


def carried(what, tx, drop, kind, sent=None, dropped=None, space="", **attrs):
    def values(title, id, key):
        return F(title, "multibignumber", id, key, [F("", kind)], hideonempty=1, ro=1, **attrs)
    plural = "s" if what == "Byte" else ""
    return F(f"Tx/Drop {what}{plural}", "tuple", c=[values(f"Tx {what}{space}", tx, sent), values(f"Drop {what}", drop, dropped)],
             on="non_mgmt", ro=1, separate=1)


def _usage(kind, unit, first, use, most):
    """The table of what every queue may hold and holds, in the four forms that depend on the chip."""
    result = []
    for on, wanted in (("not_aldrin2_but_bc2", "Shared Cap Use"), ("aldrin2", "Shared Cap" if unit == "Packet" else "Shared Cap Max"),
                       ("prestera_ac3", "Cap Use"), *(() if unit == "Packet" else (("prestera_cpss", "Use Max"),))):
        for n in range(8):
            queue = f"Queue{n}"
            parts = {"Shared": (f"{queue} Shared {unit} Cap", f"u{first + 1 + 6 * n:x}"), "Cap": (f"{queue} {unit} Cap", f"u{first + 6 * n:x}"),
                     "Use": (f"{queue} {unit} Use", f"u{use + 2 * n:x}"), "Max": (f"{queue} {unit} Max", f"u{most + 2 * n:x}")}
            result.append(sizes(f"{queue} {unit} " + wanted.replace(" ", "/"), on, kind, *(parts[word] for word in wanted.split())))
    return result


def _pause_figures():
    result = []
    for n in range(8):
        base = 0xfe5 + 3 * n
        result.append(sizes(f"PFC{n} Pause/Resume/Use", "prestera_bc2", "number", (f"PFC{n} Pause Threshold", f"u{base:x}"),
                            (f"PFC{n} Resume Threshold", f"u{base + 1:x}"), (f"PFC{n} Use", f"u{base + 2:x}")))
    return [*result, *(F(f"PFC{n} Use", "bytes", f"u{0xfe7 + 3 * n:x}", on="prestera_cpss", opt=1, ro=1) for n in range(8))]


SMALL, LARGE = _queue_boards()
AC3, BC2, CPSS = {"on": "not_prestera_ac3"}, {"on": "prestera_bc2"}, {"on": "not_prestera_cpss"}
NOT_AC3, IS_AC3 = cap("not_prestera_ac3", 71, True), cap("prestera_ac3", 71)
IS_BC2, IS_CPSS, NOT_CPSS = cap("prestera_bc2", 72), cap("prestera_cpss", 73), cap("not_prestera_cpss", 73, True)
MARKS = [F("Inactive", "flag", "bfe0008", "inactive", hint="I"), F("HW Offloaded", "flag", "bfe0029", "hw-offloaded", hint="H")]
PRESET, HUNDRED = {"type": "preset"}, {"width": 100}
TRUST = static("Ignore", "Trust", "Keep")
QOS_PORT = T("Port", "map", PORT_PATH, BASE + "/qos/port", name="Port", autorefresh=1000, nameval="Name", nonaddable=1, refreshfilter=524298,
             ident="interface", rows=_counters, change=refuse("Only a switch chip has these queues"), run={
                 SET: _parts, 4: refuse("Reset the counters of the interface in the Interfaces window")}, c=[
    tab("General"), F("Name", "string", "sfe0010", "name", min=1, ro=1, width=100),
    F("Switch", "enm", "u1", "switch", values=SWITCHES, ro=1, width=100), F("Profile", "enm", "u19", values=PROFILES, width=100),
    F("Map", "enm", "u1a", values=MAPS, width=100), F("Trust L2", "enm", "u1b", values=TRUST, width=100), F("Trust L3", "enm", "u1c", values=TRUST, width=100),
    F("Tx Manager", "enm", "u1f", values=MANAGERS, width=100), F("PFC", "enm", "u30", values=PAUSES, **AC3, width=100, read=lambda row: row["pfc"],
      write=_pause_of_port),
    F("Inactive", "flag", "bfe0008", hint="I"), F("Running", "flag", "b1000e", "running", hint="R"),
    *(pick(f"Egress Rate Queue{n}", f"b{0x20 + n:x}", "bigunit", f"q{0x28 + n:x}") for n in range(8)),
    tab("Stats"), {"type": "deck", "panes": [{"on": "qstats", "c": [
        carried("Packet", "Q480", "Q4a1", "bignumber", "tx-packets", "tx-dropped", " ", width=100),
        carried("Byte", "Q469", "Q4a2", "bigbytes", "tx-bytes", width=100), {**LINE, "on": "non_mgmt"},
        *(carried(f"Queue{n} Packet", f"Q{0x491 + 2 * n:x}", f"Q{0x4b8 + 2 * n:x}", "bignumber") for n in range(8)), {**LINE, "on": "non_mgmt"},
        *(carried(f"Queue{n} Byte", f"Q{0x492 + 2 * n:x}", f"Q{0x4b9 + 2 * n:x}", "bigbytes") for n in range(8))]}]},
    F("hastxqueuestats", "bool", "b41f", "queues", nonpublic=1, ro=1),
    tab("Usage"), F("Packet Use", "number", "ufd3", **CPSS, ro=1, width=100), F("Byte Use", "bytes", "ufd4", ro=1, width=100),
    F("Byte Max", "bytes", "u1000", on="aldrin2", ro=1), {**LINE, **CPSS}, *_usage("number", "Packet", 0xfa3, 0xfd5, 0), LINE,
    *_usage("bytes", "Byte", 0xfa6, 0xfd6, 0x1002),
    tab("PFC", **AC3), F("PFC Unknown", "multibignumber", "Q470", c=[F("", "bignumber")], hideonempty=1, **BC2, ro=1),
    F("PFC Tx/Rx", "tuple", c=[F("PFC Tx", "number", "uffe", ro=1), F("PFC Rx", "multibignumber", "Q46a", c=[F("", "bignumber")], hideonempty=1, ro=1)],
      **BC2, separate=1),
    F("PFC Tx/Rx", "tuple", c=[F(f"PFC {way}", "multibignumber", id, c=[F("", "bignumber")], hideonempty=1, ro=1) for way, id in (("Tx", "Q45e"), ("Rx", "Q44d"))],
      on="prestera_cpss", separate=1),
    F("PFC Paused TC", "multinumber", "Uffd", c=[F("", "number")], **BC2, opt=1, ro=1), *_pause_figures(),
    button("Reset Counters", 4, icon=100), ABOUT, when("non_mgmt", field_is("hastxqueuestats", "bool", 1), hidedynamicly=1),
    NOT_AC3, IS_AC3, IS_BC2, IS_CPSS, NOT_CPSS, cap("aldrin2", SMALL), cap("not_aldrin2_but_bc2", LARGE),
    cap("extrastats", {"type": "board", "re": 0, "value": "x86"}, True), cap("qstats", any_of({"type": "syscap", "value": 53}, {"type": "syscap", "value": 42}))])
AUTO = static(n255="auto")


def _buffers():
    """Without shared buffers that the driver lets Linux set, their division is the chip's own."""
    try:
        return [] if sections.read(BASE + "/qos/settings") else [{"shares": "auto"}]
    except ValueError:
        return [{"shares": "auto"}]


def buffers(name, id, high=90, low=1, **attrs):
    return F(name, "number", id, "shares", max=high, **({"min": low} if low else {}), postfix="%", values=AUTO, width=100, **attrs)


def use(name, kind, *parts, on=None):
    return F(name, "tuple", c=[F(title, kind, id, ro=1) for title, id in parts], **({"on": on} if on else {}), ro=1, separate=1)


def held(what, first, packet_on, byte_on, short=None, single=None):
    """How much of a buffer is allowed and used, in packets and in bytes."""
    short = short or what
    packets = use(f"{what} Packet Cap/Use", "number", *((f"{short} Packet {word}", f"u{first + n:x}") for n, word in enumerate(("Cap", "Use"))), on=packet_on)
    octets = use(f"{what} Byte Cap/Use", "bytes", *((f"{short} Byte {word}", f"u{first + 2 + n:x}") for n, word in enumerate(("Cap", "Use"))), on=byte_on)
    return packets, octets


LOSSY, LOSSLESS = (held(f"{word} Shared Pool", first, "prestera_bc2", "not_prestera_ac3", f"Shared Pool{n}")
                   for word, first, n in (("Lossy", 0xcf0, 0), ("Lossless", 0xcf8, 2)))
QOS_SETTINGS = T("Settings", "item", (20, 122), BASE + "/qos/settings", name="Settings", rows=_buffers, c=[
    buffers("Multicast Buffers", "u121"), buffers("Mirror Buffers", "u12f"), F("Mirror Profile", "enm", "u130", values=PROFILES, width=100),
    buffers("Shared Buffers", "u122", low=0), buffers("Lossless Shared Buffers", "u131", 100, 0, **AC3),
    F("Lossless Traffic Class", "multinumber", "U132", "shares", c=[F("", "enm", values=static(**{f"n{n}": str(n) for n in range(8)}, n255="auto"))],
      max=7, **AC3, width=100),
    F("WRED Threshold", "enm", "u11", values=static("", "Low", "Medium", "High"), **AC3, sortbyvalue=1), ABOUT, NOT_AC3, IS_BC2, IS_CPSS],
    change=refuse("Set the shared buffers of a switch chip in the console"))
QOS_MONITOR = T("QoS Monitor", "item", (20, 51), BASE + "/qos/qos-monitor", rows=lambda: [], autorefresh=1000, getcmd=4, ro=1, run={
    3: _route_state, 4: lambda request, reply, row: None}, c=[
    *held("Total", 0xce4, "not_prestera_cpss", None), *held("Multicast", 0xcec, "not_prestera_cpss", "prestera_bc2"),
    F("Multicast Byte Cap", "bytes", "ucee", on="prestera_cpss", opt=1, ro=1, width=100),
    *held("Ingress Mirror", 0xd14, "not_prestera_cpss", "prestera_bc2"), *held("Egress Mirror", 0xd18, "not_prestera_cpss", "prestera_bc2"),
    *held("Shared", 0xce8, "prestera_ac3", "prestera_ac3"), {**LINE, **AC3}, LOSSY[0], LOSSLESS[0], {**LINE, **BC2}, LOSSY[1], LOSSLESS[1], {**LINE, **BC2},
    F("WRED Packet Cap", "number", "ud10", **BC2, opt=1, ro=1, width=100), F("WRED Byte Cap", "bytes", "ud11", **BC2, opt=1, ro=1, width=100), ABOUT,
    NOT_AC3, IS_AC3, IS_BC2, IS_CPSS, NOT_CPSS])


def _shares(value, attrs):
    """A part of the buffers. The console takes a percentage and no size in bytes."""
    if value not in ("", "auto") and int(value) > 100:
        raise ValueError("Give the buffers as a percentage")
    attrs["queue-buffers"] = value + "%" if value.isdecimal() else value


def queue_buffers(*order):
    kinds = {"%": F("", "number", "u1f", max=100, postfix="%"), "B": F("", "number", "u1e", max=67108864, min=1536, values=AUTO)}
    return F("Queue Buffers", "union", None, "queue-buffers", [kinds[kind] for kind in order], single=1, width=100, write=_shares)


def named(title, key):
    return {"name": title, "type": "contextmenu", "autostart": 1, "group": "Switch", "link": [], "open": "QoS", "tab": key}


def mapping(title, number, menu, field, top):
    return T(title, "map", (20, number), BASE + "/qos/" + menu, name=title, nameval="Map", c=[
        F("Map", "enm", "u6", "map", values=MAPS, width=100), F(field, "numberrangelist", "U22", field.lower(), max=top, width=50),
        *([F("DEI Only", "bool", "b5", "dei-only")] if field == "PCP" else []), F("Profile", "enm", "u4", "profile", values=PROFILES, width=100),
        REMARK, PRESET, AUTOMATIC, *MARKS, named("Maps", "Maps"), ENABLE])


def threshold(name, plain, percent):
    return F(name, "union", c=[F("", "number", plain, min=1536, values=AUTO), F("", "number", percent, max=100, postfix="%")], single=1, width=100,
             **only("auto", "The switch chip sets the thresholds itself"))


NO_PAUSE = "disabled"


def _pauses():
    """The pause settings of each port, after the entry that stands for every port without any."""
    return [{".id": _entry("pfc", NO_PAUSE), "name": NO_PAUSE, "rx": False, "tx": False, "disabled": False, "builtin": True,
             "inactive": False, "hw-offloaded": False},
            *({**row, "name": row.get("name") or row["interface"]} for row in sections.read(rules.PFC))]


def _pause(verb, attrs, row):
    if row and row.get("builtin"):
        raise ValueError("This entry stands for ports without pause settings and cannot be changed")
    if verb == "add":
        raise ValueError("Pause settings belong to one port here. Add them in the console")
    return change(rules.PFC, verb, attrs, row)


QOS = window(
    "QoS", 53, QOS_PORT, QOS_SETTINGS, QOS_MONITOR,
    T("Profile", "map", (20, 114), BASE + "/qos/profile", name="Profile", autorefresh=1000, nameval="Name", c=[
        F("Name", "string", "sfe0010", "name", min=1, width=100), F("PCP", "number", "u1", "pcp", max=7, width=50),
        F("DSCP", "number", "u2", "dscp", max=63, width=50), F("Traffic Class", "number", "u7", "traffic-class", max=7, width=50),
        F("Automap", "bool", "b23", "automap"), REMARK, ENABLE, PRESET, *MARKS, NOT_AC3, IS_BC2, IS_CPSS]),
    mapping("VLAN PCP Mapping", 116, "vlan-pcp-mapping", "PCP", 7), mapping("IP DSCP Mapping", 117, "ip-dscp-mapping", "DSCP", 63),
    T("Maps", "map", (20, 115), BASE + "/qos/maps", name="Maps", hide=1, nameval="Name", c=[
        F("Name", "string", "sfe0010", "name", min=1, width=100), REMARK, PRESET, *MARKS]),
    T("Priority Flow Control", "map", (20, 126), rules.PFC, name="Priority Flow Control", nameval="Name", change=_pause,
      pred=none_of({"type": "syscap", "value": 71}), rows=_pauses, c=[
        F("Name", "string", "sfe0010", "name", min=1, width=100),
        F("Traffic Class", "multinumber", "U1a", "traffic-class", [F("", "enm", values=static(*map(str, range(8))))], max=7, width=100),
        F("RX", "bool", "b18", "rx", width=100), F("TX", "bool", "b19", "tx", width=100), threshold("Pause Threshold", "u15", "u1c"),
        threshold("Resume Threshold", "u16", "u1d"), REMARK, builtin("builtin"), ENABLE, ABOUT, *MARKS]),
    T("Tx Queue", "map", (20, 121), BASE + "/qos/tx-queue", name="Tx Queue", autorefresh=1000, nameval="Tx Manager", nonaddable=1, c=[
        F("Tx Manager", "enm", "u9", "tx-manager", values=MANAGERS, ro=1, width=100), F("Traffic Class", "number", "u7", "traffic-class", ro=1, width=100),
        F("Schedule", "enm", "ua", "schedule", values=static("Strict", "Low", "High"), sortbyvalue=1, width=100, alias={
            "strict-priority": "Strict", "low-priority-group": "Low", "high-priority-group": "High"}),
        F("Weight", "number", "ub", "weight", max=255, width=100), queue_buffers("%", "B"),
        F("Use Shared Buffers", "bool", "bd", "use-shared-buffers", **CPSS, width=50),
        F("WRED", "bool", "bf", "wred", **AC3, width=50), F("ECN", "bool", "b13", "ecn", **AC3, width=50),
        F("WRED Actual", "bool", "b20", "wred-actual", **AC3, ro=1, width=50), F("ECN Actual", "bool", "b21", "ecn-actual", **AC3, ro=1, width=50),
        PRESET, REMARK, *MARKS, ABOUT, named("Tx Manager", "Tx Manager"), NOT_AC3, IS_BC2, IS_CPSS, NOT_CPSS]),
    T("Tx Manager", "map", (20, 120), BASE + "/qos/tx-manager", name="Tx Manager", autorefresh=1000, hide=1, nameval="Name", c=[
        F("Name", "string", "sfe0010", "name", min=1, width=100), queue_buffers("B", "%"), REMARK, PRESET, *MARKS, ABOUT]))


# ---- second family: the switch and its ports ----
def _bridge():
    """The one bridge that the settings of a switch belong to."""
    rows = [row for row in links.view()[0] if row["kind"] == "bridge"]
    return rows[0] if len(rows) == 1 else None


def _bridge_rows():
    row = _bridge() or {}
    return [{**row, **({"ageing-time": round(seconds(text(row["ageing-time"])))} if row.get("ageing-time") else {})}]


def _bridge_save(verb, attrs, row):
    found = _bridge()
    if found is None:
        raise ValueError("These settings need exactly one bridge")
    links.change("bridge", "set", found["name"], attrs)


def to_port(name, port, form, words):
    return (F(name + " To Port", "enm", port, values=default(NONE, "none", MEMBERS), **NO_MIRROR),
            F(name + " Format", "enm", form, values=static(*words)))


NO_MIRROR = only("none", "Mirror a port in the Switch Mirror menu of the console")
RATIO = static(*(f"1:{1 << n}" for n in range(16)))
MIRRORS = static(n0="mirror 0", n1="mirror 1", n4294967295="none")
TRAFFIC = static("PPPoE Discovery", "ND", "ARP", "MLD", "IGMP", "DHCPv6", "DHCPv4", "RIPv1", "EAPoL")
IN_FORMS, OUT_FORMS = ("unmodified", "configured"), ("modified", "configured", "original")
NEW_SETTINGS = T("Switch Settings", "item", (20, 51), chip.SWSET, rows=_bridge_rows, change=_bridge_save, c=[
    tab("General"), F("Type", "enm", "u1", values=static(n9="QCA 8513L", n11="QCA 8519", n12="QCA 8511"), ro=1, width=100),
    F("Bridge Type", "enm", "u5dd", "ether-type", values=static("customer vlan bridge", "service vlan bridge"), width=100, alias={
        "0x8100": "customer vlan bridge", "0x88a8": "service vlan bridge"}), LINE,
    F("MAC Level Isolation", "bool", "b646"), LINE, F("Use SVID in 1:1 VLAN Lookup", "bool", "b622"), F("Use CVID in 1:1 VLAN Lookup", "bool", "b623"), LINE,
    F("IPv4 Multicast Lookup Mode", "enm", "u645", values=static("dst mac and vid always", "dst ip and vid for ipv4")), LINE,
    F("Unicast FDB Timeout", "number", "u644", "ageing-time", postfix="s"),
    tab("VLAN"), many("Drop If VLAN Not Set On Ports", "U604", None, MEMBERS), many("Drop If Invalid VLAN On Ports", "U618", None, NEW_PORTS),
    F("Invalid VLAN Lookup Mode", "enm", "b610", values=static("IVL", "SVL"), compact=1, radio=1), F("Forward Invalid VLAN", "bool", "b60f"),
    tab("Exceptions"), *(F(name + " For", "set", id, values=TRAFFIC) for name, id in (
        ("Bypass VLAN Ingress Filter", "u686"), ("Bypass Ingress Port Policing", "u688"), ("Bypass L2 Security Check", "u68a"))),
    tab("Mirror"), *to_port("Ingress Mirror 0", "u673", "u6af", IN_FORMS), *to_port("Ingress Mirror 1", "u675", "u6ae", IN_FORMS),
    F("Ingress Mirror Ratio", "enm", "u6b9", values=RATIO), LINE, *to_port("Egress Mirror 0", "u677", "u6ad", OUT_FORMS),
    *to_port("Egress Mirror 1", "u679", "u6ac", OUT_FORMS), F("Egress Mirror Ratio", "enm", "u6b8", values=RATIO), LINE,
    F("Mirror Egress If Ingress Mirrored", "bool", "b6a4"), F("Mirror Tx On Mirror Port", "bool", "b6a5"), LINE,
    F("Mirrored Packet QoS Priority", "number", "u6a6", max=7), F("Mirrored Packet Drop Precedence", "enm", "b6a5", values=COLORS), LINE,
    F("FDB Uses", "enm", "u67c", values=MIRRORS, **NO_MIRROR), F("VLAN Uses", "enm", "u67d", values=MIRRORS, **NO_MIRROR)])


def _isolated(value, attrs):
    if value not in ("", "promiscuous", "isolated"):
        raise ValueError("A port of a bridge is promiscuous or isolated")
    attrs["isolated"] = text(value == "isolated")


def _new_port(verb, attrs, row):
    if verb != "set":
        raise ValueError("Add ports in the Bridge window")
    if attrs.get("learning") == "":
        attrs["learning"] = "true"
    return _settle(chip.PORT, attrs, row, chip.LINUX_DEFAULT)


def qos_map(name, id, child):
    return F(name, "multi", id, c=[F("", "tuple", c=[F("", "numberrange", "u1", highid="u2", max=15), child], sep=":")])


def tag(name, id):
    return F(name, "number", id, **{"def": NONE}, opt=1, radix=16, ro=1)


def own_tag(name, flag, id):
    return [pick(f"Override {name} TPID", flag, "number", id, max=65536, radix=16)]


PROFILE_WORDS = static("promiscuous", "isolated")
QUEUE_DROPS = static(**{f"n{n}": f"queue {n}" for n in range(8)}, n12="red", n13="yellow", n14="green")
NEW_PORT = T("Ports", "map", (20, 74), None, name="Switch Port", nameval="Name", nonaddable=1, ident="interface", rows=lambda: sections.read(chip.PORT),
             change=_new_port, c=[
    tab("General"), F("Name", "string", "sfe0010", "name", ro=1, width=100),
    F("VLAN Type", "enm", "u3ed", values=static("edge port", "network port"), width=80), LINE,
    F("Isolation Profile", "number", "u41c", "isolated", read=lambda row: "isolated" if row["isolated"] else "promiscuous", values=PROFILE_WORDS, ro=1, width=100),
    pick("Isolation Profile Override", "b422", "number", "u423", "isolated", max=31, values=PROFILE_WORDS, outer={
        "read": lambda row: "isolated" if row["isolated"] else None, "write": _isolated}), LINE,
    F("Learning", "bool", "b40d", "learning", ro=1), pick("Learning Override", "b40b", "bool", "b40c", "learning"),
    pick("Learning Limit", "b416", "number", "u418", max=1023, min=1), LINE,
    F("Allow Unicast FDB Drop", "bool", "b419"), F("Allow Unicast Loopback", "bool", "b420", "hairpin"), F("Allow Multicast Loopback", "bool", "b421"), LINE,
    F("Action On Static Station Move", "enm", "u41a", values=static("forward", "redirect to cpu", "copy to cpu", "drop")),
    F("Drop Secure Static MAC Move", "bool", "b414"), F("Drop Dynamic MAC Move", "bool", "b415"),
    tab("Ingress VLAN"), F("MAC Based VLAN Translate", "bool", "b41f", width=80), F("MAC Based Service VLAN For", "enm", "u404", values=FRAMES),
    F("MAC Based Customer VLAN For", "enm", "u405", values=FRAMES), LINE, F("Default Customer PCP", "number", "u3fc", max=7),
    F("Default Service PCP", "number", "u3fd", max=7), F("PCP Propagation For Initial PCP", "bool", "b400"), LINE,
    F("Filter Untagged Frame", "bool", "b401"), F("Filter Priority Tagged Frame", "bool", "b402"), F("Filter Tagged Frame", "bool", "b403"),
    tab("Egress VLAN"), F("Egress VLAN Lookup", "enm", "u407", values=static("according-to-egress-vlan-type", "according-to-bridge-type")),
    F("Egress VLAN Mode", "enm", "u409", values=static("untagged", "tagged", "unmodified"), width=100), F("Egress PCP Propagation", "bool", "b408"),
    tab("Mirroring"), F("Ingress Mirror To", "enm", "u427", values=MIRRORS, **NO_MIRROR), F("Ingress Mirroring By VLAN", "bool", "b425"), LINE,
    F("Egress Mirror To", "enm", "u43a", values=MIRRORS, **NO_MIRROR),
    tab("QoS"), many("QoS Scheme Precedence", "U45b", None, static(
        "pcp based", "vlan based", "protocol based", "da based", "sa based", "dscp based", "ingress acl based")),
    F("Change DEI", "bool", "b458"), F("Change PCP", "bool", "b459"), F("Change DSCP", "bool", "b45a"), LINE,
    F("DSCP Based DSCP to DSCP Mapping", "bool", "b457"), LINE, qos_map("PCP&DEI Map Drop Precedence", "M460", F("", "enm", "u3", values=COLORS)),
    *(qos_map("PCP&DEI Map " + word, id, F("", "number", "u3", max=top)) for word, id, top in (
        ("DSCP", "M461", 63), ("Dei", "M462", 1), ("PCP", "M463", 63), ("Priority", "M464", 15))),
    tab("Queues"), F("Priority To Queue", "multi", "M46b", c=[F("", "tuple", c=[
        F("", "numberrange", "u1", highid="u2", max=15), F("", "number", "u3", max=7)], sep=":", separate=1)]),
    F("Per Queue Scheduling", "multi", "M469", c=[F("", "tuple", c=[
        F("", "enm", "u1", values=static("strict priority", "wrr group 0", "wrr group 1")), F("", "number", "u2", max=255, opt=1)], sep=":", separate=1)], max=8),
    tab("TPIDs"), tag("Ingress Customer TPID", "u3e9"), tag("Egress Customer TPID", "u3f3"), LINE, tag("Ingress Service TPID", "u3e8"),
    tag("Egress Service TPID", "u3f2"), LINE, *own_tag("Ingress Customer", "b3f1", "u3ef"), *own_tag("Egress Customer", "b3f7", "u3f5"), LINE,
    *own_tag("Ingress Service", "b3f0", "u3ee"), *own_tag("Egress Service", "b3f6", "u3f4"),
    tab("Counters"), F("Custom Drop Counter Includes", "set", "u44d", values=static(
        n1="device loopback", n2="fdb hash violation", n3="exceeded port learn limitation", n4="dynamic station move", n5="static station move",
        n8="ufdb source drop", n9="host source drop", n11="unknown host", n18="ingress vlan filtered")),
    *(F(f"Queue Custom Drop Counters {n} Includes", "set", id, values=QUEUE_DROPS) for n, id in ((0, "u46f"), (1, "u470"))),
    F("Policy Drop Counter Includes", "set", "u471", values=static(
        n0="egress acl", n1="egress policing", n2="ingress acl", n3="ingress policing"))])


def _steady(path, attrs, row):
    """Change an entry that has to be off while it changes. When the kernel refuses the new form, the old one comes back."""
    if row.get("disabled"):
        return change(path, "set", attrs, row)
    change(path, "disable", {}, row)
    try:
        result = change(path, "set", attrs, row)
        change(path, "enable", {}, row)
        return result
    except Exception:
        change(path, "set", {key: text(row.get(key)) for key in attrs}, row)
        change(path, "enable", {}, row)
        raise


def _trunk(verb, attrs, row):
    """The addresses that the ports were made with keep the trunk on these ports."""
    if "member-ports" in attrs:
        attrs["member-macs"] = ",".join(
            next((path.read_text().strip() for path in (Path("/sys/class/net") / port / name for name in ("bonding_slave/perm_hwaddr", "address"))
                  if path.exists()), "") for port in attrs["member-ports"].split(",") if port)
    if verb == "add":
        attrs["disabled"] = "false"
    return _steady(trunks.TRUNK, attrs, row) if verb == "set" else change(trunks.TRUNK, verb, attrs, row)


KINDS = {"columns": 3, "def": 896}
SCOPE = (F("Ports", "multinumber", "U514", "ports", [F("", "enm", values=MEMBERS)], width=120),
         F("Type", "enm", "u515", compact=1, radio=1, values=static("src", "dst"), width=60),
         F("Forwarding Type", "set", "u516", **{"def": 96}, values=static(n5="routed", n6="bridged"), width=80),
         F("Traffic Type", "set", "u517", "traffic-type", **KINDS, values=static(n7="broadcast", n8="multicast", n9="unicast"), width=100),
         F("Registration Status", "set", "u518", **{"def": 3072}, values=static(n10="unknown", n11="known"), width=80),
         F("Protocol Type", "set", "u519", **{"def": 31}, values=static("RIPv1", "DHCPv6", "DHCPv4", "ND", "ARP"), width=100), LINE,
         pick("MAC Profile", "b524", "enm", "u527", values=ISOLATIONS, outer={"width": 80}),
         pick("Port Profile", "b524", "number", "u528", max=63, outer={"width": 80}),
         pick("VLAN Profile", "b525", "enm", "u529", values=ISOLATIONS, outer={"width": 80}), ENABLE)
NEW_PORTS_WINDOW = window(
    "Ports", 42, NEW_PORT,
    T("Trunk", "map", (20, 81), trunks.TRUNK, name="Switch Trunk", nameval="Name", prefix="trunk", change=_trunk, c=[
        F("Name", "string", "sfe0010", "name", min=1, width=100), many("Member Ports", "U546", "member-ports", NEW_PORTS, width=200), REMARK]),
    T("Port Isolation", "map", (20, 78), None, name="Switch Port Isolation", nameval="Ports", ordered=1, rows=lambda: [],
      change=refuse("Linux isolates one port from another, not kinds of traffic. Use Isolation Profile Override of the port"), c=[*SCOPE, AUTOMATIC, REMARK]),
    T("Port Leakage", "map", (20, 79), trunks.LEAK, name="Switch Port Leakage", nameval="Ports", ordered=1,
      change=refuse("Choose the protocols that may leak in the console"), c=[*SCOPE, REMARK]))


# ---- second family: VLAN ----
def tagged_only(name, id, first):
    """Which frames a VLAN number is looked up for. Linux compares the number of a tagged frame."""
    def write(value, attrs):
        if value not in ("tagged", first):
            raise ValueError(f"{name} can only be tagged")
        attrs["_lookup"] = value
    return F(name, "enm", id, read=lambda row: "tagged", write=write, values=LOOKUPS, width=80, **({"def": 3} if first == "any" else {}))


def _translate(path):
    def save(verb, attrs, row):
        if verb not in ("add", "set"):
            return change(path, verb, attrs, row)
        if attrs.pop("_lookup", "tagged") != "tagged" and verb == "set":
            raise ValueError("A VLAN translation can only look at tagged frames")
        now = {**{key: text(value) for key, value in (row or {}).items() if key.endswith("-vid")}, **attrs}
        for kind, other in (("service", "customer"), ("customer", "service")):
            if attrs.get(f"new-{kind}-vid") == f"{other}-vid":
                if not now.get(f"{other}-vid"):
                    raise ValueError(f"Match a {other} VID to copy it")
                attrs[f"new-{kind}-vid"] = now[f"{other}-vid"]
        push = now.get("new-service-vid") and not now.get("service-vid") and not now.get("new-customer-vid")
        attrs["action"] = "push" if push else "replace"
        if verb == "set":
            return _steady(path, attrs, row)
        return change(path, "add", {**attrs, "order": _next_order(path)})
    return save


def translation(title, number, path, name, ingress):
    first = "any" if ingress else "untagged-or-tagged"

    def matched(word, lookup, *ids):
        vid, vid_id, pcp, pcp_id, dei, dei_id = ids
        low = word.lower()
        return (tagged_only(f"{word} VLAN Lookup For", lookup, first),
                pick(f"{word} VID", vid, "number", vid_id, f"{low}-vid", max=4095, outer={"width": 80}),
                pick(f"{word} PCP", pcp, "number", pcp_id, f"{low}-pcp", max=7), pick(f"{word} DEI", dei, "number", dei_id, max=1), LINE)
    protocol = [ethertype("Protocol", "b259", "u25a", "protocol", outer={"width": 60, "write": _hex}, limits=False)] if ingress else []
    return T(title, "map", (20, number), path, name=name, nameval="Ports", change=_translate(path), c=[
        many("Ports", "U258", "ports", MEMBERS, width=100), *protocol, LINE,
        *matched("Service", "u25e", "b260", "u26c", "b261", "u26a", "b262", "u26b"),
        *matched("Customer", "u25f", "b265", "u26f", "b266", "u26d", "b267", "u26e"),
        pick("New Service VID", "b263", "number", "u264", "new-service-vid", max=4095, values=static(n4096="customer vid"), outer={"width": 80}),
        pick("New Customer VID", "b268", "number", "u269", "new-customer-vid", max=4095, values=static(n4096="service vid"), outer={"width": 80}), LINE,
        F("PCP Propagation", "bool", "b25b", "pcp-propagation"),
        *([F("SA Learning", "bool", "b25c", **{"def": 1}, **only("true", "Linux always learns the source address"))] if ingress else []),
        ENABLE, BROKEN, AUTOMATIC, REMARK])


def new_vid(name, id, key, width):
    """A VLAN number of which 0 says that there is none."""
    def write(value, attrs):
        attrs[key] = "" if value == "0" else value
    return F(name, "number", id, key, max=4095, write=write, width=width)


def qos_group(id, **attrs):
    def write(value, out):
        out["qos-group"] = "" if value == "none" else value
    return F("QoS Group", "enm", id, "qos-group", values=GROUP, read=lambda row: row.get("qos-group") or "none", write=write, **attrs)


def frames(name, id, key, **attrs):
    def write(value, out):
        if value == "tagged-frames-only":
            raise ValueError(f"{name} cannot leave out untagged frames")
        out[key] = value
    return F(name, "enm", id, key, values=FRAMES, alias=FRAME_WORDS, write=write, **attrs)


def _egress_tag(verb, attrs, row):
    if verb == "add":
        attrs["switch"] = _switch_of(attrs.get("tagged-ports", ""))
    return change(rules.EG_TAG, verb, attrs, row)


def _by_address(verb, attrs, row):
    if verb == "add":
        attrs.update(ports=_every_port()[1], order=_next_order(rules.MAC))
    return _steady(rules.MAC, attrs, row) if verb == "set" else change(rules.MAC, verb, attrs, row)


def _by_protocol(verb, attrs, row):
    for scope, value in (("set-service-vid-for", "new-service-vid"), ("set-customer-vid-for", "new-customer-vid"), ("set-qos-for", "qos-group")):
        if attrs.get(scope) == "none" and (row or {}).get(value):
            attrs[value] = ""
    if verb == "add":
        attrs["order"] = _next_order(rules.PROTO)
    return _steady(rules.PROTO, attrs, row) if verb == "set" else change(rules.PROTO, verb, attrs, row)


def _one_to_one(verb, attrs, row):
    if verb == "add":
        attrs["order"] = _next_order(rules.PAIR)
    return _steady(rules.PAIR, attrs, row) if verb == "set" else change(rules.PAIR, verb, attrs, row)


NEW_VLAN = window(
    "VLAN", 42,
    T("VLAN", "map", (20, 67), None, name="Switch VLAN", nameval="VLAN ID", rows=lambda: sections.read(chip.VLAN), change=_vlan, c=[
        F("VLAN ID", "number", "u19a", "vlan-id", max=4095, width=80), many("Ports", "U199", "ports", MEMBERS, width=120),
        F("SVL", "bool", "b190", **NARROW, **_learning("true")), F("SA Learning", "bool", "b192", **{"def": 1}, width=60, **only("true", "Linux always learns the source address")),
        F("Flood", "bool", "b193", width=60), F("Ingress Mirror", "bool", "b194", width=60), no_group("u197"),
        ENABLE, BROKEN, AUTOMATIC, REMARK]),
    T("Eg. VLAN Tag", "map", (20, 68), rules.EG_TAG, name="Switch Egress Tag VLAN", nameval="VLAN ID", change=_egress_tag, c=[
        F("VLAN ID", "number", "u1f4", "vlan-id", max=4095, width=60), many("Tagged Ports", "U1f5", "tagged-ports", MEMBERS, width=120),
        ENABLE, BROKEN, AUTOMATIC, REMARK]),
    translation("In. VLAN Tran.", 69, rules.IN, "Ingress VLAN Translation", True), translation("Eg. VLAN Tran.", 70, rules.OUT, "Egress VLAN Translation", False),
    T("1:1 VLAN Switching", "map", (20, 72), rules.PAIR, name="Switch 1:1 VLAN", nameval="Dst. Port", change=_one_to_one, c=[
        F("Dst. Port", "enm", "u321", "dst-port", values=MEMBERS, width=100), F("Service VID", "number", "u322", "service-vid", max=4095, width=120),
        F("Customer VID", "number", "u323", "customer-vid", max=4095, width=120), ENABLE, BROKEN, REMARK]),
    T("MAC Based VLAN", "map", (20, 71), rules.MAC, name="Switch MAC Based VLAN", nameval="Src. MAC Address", change=_by_address, c=[
        F("Src. MAC Address", "macaddr", "r2be", "src-mac-address", width=120), new_vid("New Service VID", "u2bc", "new-service-vid", 120),
        new_vid("New Customer VID", "u2bd", "new-customer-vid", 120), ENABLE, BROKEN, REMARK]),
    T("Protocol Based VLAN", "map", (20, 73), rules.PROTO, name="Switch Protocol Based VLAN", nameval="Protocol", change=_by_protocol, c=[
        F("Frame Type", "enm", "u384", "frame-type", values=static("ethernet", "rfc 1042", "llc"), alias={"ethernet-ii": "ethernet"}, width=50),
        F("Protocol", "number", "u385", "protocol", radix=16, values=ETHERTYPE, write=_hex, width=50),
        F("Ports", "multinumber", "U386", "ports", [F("", "enm", values=MEMBERS)], min=1, width=80), LINE,
        frames("Set Service VID For", "u38d", "set-service-vid-for", width=80), new_vid("New Service VID", "u38c", "new-service-vid", 60), LINE,
        frames("Set Customer VID For", "u38f", "set-customer-vid-for", width=80), new_vid("New Customer VID", "u38e", "new-customer-vid", 60), LINE,
        frames("Set QoS For", "u38a", "set-qos-for"), qos_group("u38b"), ENABLE, BROKEN, REMARK]))


# ---- second family: forwarding tables ----
def _replace(path, place):
    """A static address is one entry of the kernel. Changing it means a new one in its place."""
    def save(verb, attrs, row):
        if "," in attrs.get(place, ""):
            raise ValueError("One address can only be behind one port")
        def add(values):
            new = change(path, "add", {key: value for key, value in values.items() if value != ""})
            return {".id": _entry(new["switch"], new["mac-address"], new.get("vlan-id") or 0)}
        if verb == "add":
            return add({"switch": attrs.get("switch") or _switch_of(attrs.get(place, "")), **attrs})
        if not row.get("managed"):
            raise ValueError("The switch learned this address and will forget it. Add a static entry for it instead")
        if verb != "set":
            return change(path, verb, attrs, row["_row"])
        old = {key: text(row[key]) for key in ("switch", place, "mac-address", "vlan-id", "comment") if row.get(key) not in (None, "", 0)}
        change(path, "remove", {}, row["_row"])
        try:
            return add({**old, **attrs})
        except Exception:
            add(old)
            raise
    return save


def _memberships():
    """The kernel keeps one entry for each port of a group, the window shows the group with its ports. Its address
    field holds no IPv6, so the console alone lists such groups."""
    found = {}
    for row in sections.read(chip.MDB):
        if ":" in row["address"] and len(row["address"].split(":")) != 6:
            continue
        key = _entry(row["switch"], row["address"], row.get("vlan-id") or 0)
        entry = found.setdefault(key, {**row, ".id": key, "dynamic": not row.get("managed"), "_members": []})
        entry["_members"].append(row)
        entry["port"] = ",".join(member["port"] for member in entry["_members"])
    return list(found.values())


def _join(verb, attrs, row):
    def add(values):
        done = []
        try:
            for port in values["port"].split(","):
                done.append(change(chip.MDB, "add", {key: value for key, value in {**values, "port": port}.items() if value != ""}))
        except Exception:
            drop(done)
            raise
        return {".id": _entry(done[0]["switch"], done[0]["address"], done[0].get("vlan-id") or 0)}

    def drop(rows):
        for member in rows:
            change(chip.MDB, "remove", {}, member)
    if verb == "add":
        if not attrs.get("port"):
            raise ValueError("Choose the ports of the group")
        return add({"switch": _switch_of(attrs["port"]), **attrs})
    if row["dynamic"]:
        raise ValueError("The switch learned this group and will forget it. Add a static entry for it instead")
    if verb == "remove":
        return drop(row["_members"])
    if verb != "set":
        raise ValueError("A group cannot be disabled. Remove it instead")
    old = {key: text(row[key]) for key in ("switch", "port", "address", "vlan-id", "comment") if row.get(key) not in (None, "", 0)}
    if attrs.get("port") == "":
        raise ValueError("Choose the ports of the group")
    drop(row["_members"])
    try:
        return add({**old, **attrs})
    except Exception:
        add(old)
        raise


def _reserve(verb, attrs, row):
    if verb == "add":
        switch, ports = _every_port()
        attrs.update(switch=switch, ports=ports)
    return change(rules.FDB, verb, attrs, row)


def _flush(request, reply, row):
    chip.flush()


FDBS = window(
    "FDBs", 42,
    T("Unicast FDB", "map", (20, 64), chip.FDB, name="Switch FDB Entry", nameval="MAC Address", rows=lambda: _addresses(chip.FDB),
      change=_replace(chip.FDB, "port"), run={1: _flush}, c=[
        F("MAC Address", "macaddr", "r71", "mac-address", width=120, zeroinvalid=1), F("Port", "enm", "u6d", "port", values=MEMBERS, width=100),
        F("VLAN ID", "number", "u70", "vlan-id", max=4095, width=60), LINE, F("Action", "enm", "u6b", values=static(
            "forward", "src. drop", "dst. drop", "src. and dst. drop", "ingress port policing bypass", "src. redirect to cpu", "dst. redirect to cpu",
            "src. and dst. redirect to cpu"), width=60), F("Mirror", "bool", "b6c", **NARROW), LINE,
        F("Isolation Profile", "enm", "u65", values=ISOLATIONS, width=80), no_group("u6f", width=80), F("SVL", "bool", "b68", **NARROW), LINE,
        F("Age", "number", "u64", ro=1, width=60), button("Flush", 1, **{"global": 1}), AUTOMATIC, ENABLE, BROKEN, REMARK]),
    T("Multicast FDB", "map", (20, 65), chip.MDB, name="Switch Multicast FDB Entry", nameval="Address", rows=_memberships, change=_join, c=[
        F("Address", "union", None, "address", [F("MAC Address", "macaddr", "rcf"), F("IP Address", "ipaddr", "ud0")], single=1, width=120),
        many("Port", "Uc8", "port", MEMBERS, width=120), F("VLAN ID", "number", "uce", "vlan-id", max=4095, width=60),
        no_group("ucd", width=80), F("SVL", "bool", "bc9", **NARROW), F("Bypass VLAN Filter", "bool", "bcb", width=60),
        ENABLE, BROKEN, REMARK]),
    T("Reserved FDB", "map", (20, 66), rules.FDB, name="Switch Reserved FDB Entry", nameval="MAC Address", change=_reserve, c=[
        F("MAC Address", "macaddr", "r132", "mac-address", width=120), F("Action", "enm", "u12f", "action", values=static(
            "forward", "redirect to cpu", "copy to cpu", "drop"), width=100), F("Bypass VLAN Filter", "bool", "b12c", width=100),
        F("Bypass Ingress Port Policing", "bool", "b12e", "bypass-ingress-port-policing", width=100), qos_group("u131", width=100), ENABLE, BROKEN, REMARK]))


# ---- second family: QoS ----
METER = {"compact": 1, "radio": 1, "values": static("bit", "packet")}
LENGTH = {"compact": 1, "radio": 1, "values": static("layer 1", "layer 2", "layer 3")}
ON_COLOR = static("drop", "forward", "remark")


def recolored(color, last, *spots):
    remap = static(n4294967295="remap")
    return [pick(f"New {name} For {color}", flag, "number", id, f"new-{name.lower()}-for-{color.lower()}", max=top, values=remap)
            for name, top, flag, id in zip(("DEI", "PCP", "DSCP"), (1, 7, 63), spots, last)]


def _port_policer(verb, attrs, row):
    for key in ("rate", "burst"):
        if attrs.get(key):
            attrs[key] = _kib(attrs[key])
    if verb == "add":
        attrs["disabled"] = "false"
    return change(chip.POLICE, verb, attrs, row)


def _mark_group(verb, attrs, row):
    """RouterOS keeps a value for each mark. The one of a mark that is off is not used."""
    if verb == "add":
        attrs.setdefault("priority", "0")
    for mark in ("dscp", "pcp", "dei"):
        if attrs.get("change-" + mark) == "true" and mark not in attrs and (row or {}).get(mark) is None:
            attrs[mark] = "0"
    return change(rules.GROUP, verb, attrs, row)


def _dscp_rows():
    """RouterOS lists all 64 values. Those without an entry here pass as they came."""
    try:
        switch, _ = _every_port()
    except ValueError:
        return []
    entries = {row["original-dscp"]: row for row in sections.read(rules.DSCP) if row["switch"] == switch and not row["disabled"]}
    return [{"new-dscp": dscp, **{key: value for key, value in entries.get(dscp, {}).items() if key != ".id"}, "original-dscp": dscp,
             ".id": f"*{dscp + 1:X}", "_entry": entries.get(dscp)} for dscp in range(64)]


def _dscp_save(verb, attrs, row):
    if verb != "set":
        raise ValueError("The table always holds all 64 values")
    entry, original = row["_entry"], str(row["original-dscp"])
    if entry is None:
        switch, ports = _every_port()
        return change(rules.DSCP, "add", {"switch": switch, "ports": ports, "original-dscp": original, "disabled": "false", **attrs})
    rest = {key: entry[key] for key in ("priority", "pcp", "dei", "qos-group") if entry.get(key) not in (None, "")}
    if attrs == {"new-dscp": original} and not rest:
        return change(rules.DSCP, "remove", {}, entry)
    return change(rules.DSCP, "set", attrs, entry)


def _policers():
    result = []
    for row in sections.read(rules.POLICE):
        factor = 1 if row.get("meter-unit") == "pps" else 8192
        result.append({**row, "meter": "packet" if factor == 1 else "bit", **{key: row[key] * factor for key in RATES if key in row}})
    return result


RATES = ("yellow-rate", "yellow-burst", "red-rate", "red-burst")


def _police(verb, attrs, row):
    """A policer works on ports here and not for a rule, so a new one stays off until it is enabled in the console."""
    if verb == "add":
        switch, ports = _every_port()
        attrs.update(switch=switch, ports=ports, disabled="true")
    if "remap" in attrs.values():
        raise ValueError("A policer writes one value here. It has no map from old values to new ones")
    if "meter" in attrs or attrs.keys() & set(RATES):
        unit = attrs.pop("meter", (row or {}).get("meter", "bit"))
        attrs["meter-unit"] = "pps" if unit == "packet" else "KiB/s"
        for key in RATES:
            value = text(attrs.get(key, (row or {}).get(key)))
            if value in ("", "0"):
                attrs.pop(key, None)
            else:
                attrs[key] = value if unit == "packet" else _kib(value)
    return change(rules.POLICE, verb, attrs, row)


NEW_QOS = window(
    "QoS", 42,
    T("Shaper", "map", (20, 77), chip.SHAPE, name="Switch Shaper", nameval="Port", c=[
        F("Port", "enm", "u4e2", "port", values=NEW_PORTS, width=120),
        F("Target", "enm", "u4e3", values=static(*(f"queue {n}" for n in range(8)), "wrr group 0", "wrr group 1", "port"), width=100,
          **only("port", "Only a whole port can be shaped. Choose port as the target")), LINE,
        F("Meter Unit", "enm", "u4e4", **METER, width=60), F("Rate", "bigunit", "q4e5", "rate", width=80), F("Burst", "bigunit", "q4e6", width=80), ENABLE, REMARK]),
    T("Ingress Port Policer", "map", (20, 83), chip.POLICE, name="Switch Ingress Policer", nameval="Port", change=_port_policer, rows=lambda: [
        {**row, "rate": row["rate"] * 8192, "burst": row["burst"] * 8192} for row in sections.read(chip.POLICE)], c=[
        F("Port", "enm", "u510", "port", values=NEW_PORTS, width=100), F("Rate", "bigunit", "q4ec", "rate", width=100),
        F("Burst", "bigunit", "q4ed", "burst", **{"def": 100000}, width=100), LINE, F("Meter Unit", "enm", "u4f0", **METER, **NARROW), LINE,
        F("Meter Length", "enm", "u4f1", **LENGTH), F("Packet Types", "set", "u50f", **{"def": 127}, values=static(
            "known unicast", "unknown unicast", "registered multicast", "unregistered multicast", "broadcast", "tcp control", "arp or nd")), LINE,
        F("Yellow Action", "enm", "u4f6", values=ON_COLOR, width=80),
        *(pick(f"New {name} For Yellow", flag, "number", id, max=top, values=static(n4294967295="remap")) for name, flag, id, top in (
            ("DEI", "b4fa", "u4f7", 1), ("PCP", "b4fb", "u4f8", 7), ("DSCP", "b4fc", "u4f9", 63)))]),
    T("QoS Groups", "map", (20, 76), rules.GROUP, name="Switch QoS Group", nameval="Name", prefix="group", change=_mark_group, c=[
        F("Name", "string", "sfe0010", "name", min=1, width=100), F("Change DEI", "bool", "b4bc", "change-dei", width=80),
        F("Change PCP", "bool", "b4bb", "change-pcp", width=80), F("Change DSCP", "bool", "b4ba", "change-dscp", width=80), LINE,
        F("DEI", "number", "u4bf", "dei", max=1), F("PCP", "number", "u4c0", "pcp", max=7), F("DSCP", "number", "u4be", "dscp", max=63), LINE,
        F("Priority", "number", "u4c1", "priority", max=15, width=80), F("Drop Precedence", "enm", "u4bd", values=COLORS, width=80)]),
    T("QoS DSCP Map", "map", (20, 75), rules.DSCP, name="Switch QoS DSCP", nameval="Original DSCP", nonaddable=1, rows=_dscp_rows, change=_dscp_save, c=[
        F("Original DSCP", "number", "u4b0", "original-dscp", ro=1, width=100), F("New DSCP", "number", "u4b1", "new-dscp", max=63, width=80), LINE,
        F("Drop Precedence", "enm", "u4b2", values=COLORS, width=80), LINE, F("DEI", "number", "u4b3", "dei", max=1, width=60),
        F("PCP", "number", "u4b4", "pcp", max=7, width=60), F("Priority", "number", "u4b5", "priority", max=15, width=60)]),
    T("Policer QoS Map", "map", (20, 84), None, name="Switch Policer QoS", nameval="Priority", nonaddable=1, rows=lambda: [],
      change=refuse("The maps of a policer have names here. Change them in the console"), c=[
        F("Priority", "number", "u511", ro=1, width=80), LINE,
        *(F(f"{name} For {color}", "number", id, max=top, width=80) for color, ids in (("Yellow", ("u4f7", "u4f8", "u4f9")),)
          for name, id, top in zip(("DEI", "PCP", "DSCP"), ids, (1, 7, 63))), LINE,
        *(F(f"{name} For Red", "number", id, max=top, width=80) for name, id, top in (("DEI", "u501", 1), ("PCP", "u502", 7), ("DSCP", "u503", 63))), BROKEN]))


# ---- second family: ACL ----
def _acl(verb, attrs, row):
    if verb in ("add", "set"):
        for key in ("src-mac-address", "dst-mac-address"):
            mask = attrs.pop("_" + key, None)
            old, _, old_mask = (row or {}).get(key, "").partition("/")
            if key in attrs or mask is not None:
                address, mask = attrs.get(key, old), old_mask if mask is None else mask
                attrs[key] = address + "/" + mask if address and mask and mask != EXACT[1:] else address
    if verb == "add":
        named = ",".join(filter(None, (attrs.get("src-ports"), attrs.get("dst-ports"))))
        attrs["switch"] = _switch_of(named) if named else _every_port()[0]
    return change(chip.ACL, verb, attrs, row)


def masked_mac(name, flag, address, mask, key):
    def off(value, attrs):
        if value == "false":
            attrs[key] = ""

    def write_mask(value, attrs):
        attrs["_" + key] = value
    return group(name, F(name, "macaddr", address, key, read=lambda row: row.get(key, "").partition("/")[0], width=100),
                 F(name.replace("Address", "Mask"), "opt", None, None, [F("", "macaddr", mask)], read=lambda row: row.get(key, "").partition("/")[2], write=write_mask),
                 id=flag, read=lambda row: text(bool(row.get(key))), write=off)


def one_port(name, flag, inverted, first, last, key):
    def write(value, attrs):
        if value.startswith("!") or "-" in value:
            raise ValueError(f"{name} takes one port. Ranges are available in a switch rule")
        attrs[key] = value
    return optional(name, flag, F("", "not", inverted, c=[F("", "numberrange", first, highid=last, max=65535)]), key, write=write)


def _layer_four(value, attrs):
    if value == "other":
        raise ValueError("Choose tcp, udp or udp-lite")
    attrs["ip-protocol"] = "136" if value == "udp-lite" else value


def vids(name, flag, inverted, first, last):
    return optional(name, flag, F("", "not", inverted, c=[F("", "numberrange", first, highid=last, max=4095)]))


def small(name, flag, id, top):
    return pick(name, flag, "number", id, max=top)


TAGGED = static("untagged", "priority tagged", "tagged", "tagged or priority tagged")
ACL = window(
    "ACL", 42,
    T("ACL", "map", (20, 80), chip.ACL, name="Switch ACL Rule", ordered=1, change=_acl,
      nameval={"type": "concat", "first": "Src. Ports", "second": "Dst. Ports", "sep": "->"}, c=[
        tab("MAC"), F("Table", "enm", "u708", values=static("ingress", "egress"), width=80), F("Invert Match", "bool", "b70b", width=40),
        many("Src. Ports", "U709", "src-ports", MEMBERS, optid="b76c", width=100), many("Dst. Ports", "U70a", "dst-ports", MEMBERS, optid="b76d", width=100),
        masked_mac("Src. MAC Address", "b778", "r722", "r723", "src-mac-address"), masked_mac("Dst. MAC Address", "b779", "r724", "r725", "dst-mac-address"),
        pick("Dst. Addr. Registered", "b774", "bool", "b71e"), ethertype("MAC Protocol", "b77a", "u726", "mac-protocol"), LINE,
        pick("Drop Precedence", "b773", "enm", "u71d", values=COLORS),
        F("Custom Fields", "multi", "M71a", c=[F("", "not", "b6", c=[F("", "tuple", c=[
            F("", "tuple", c=[F("", "enm", "u1", values=static("l2 frame", "l3 frame", "l4 frame")), F("", "number", "u2", max=127)], sep=":", separate=1),
            F("", "tuple", c=[F("", "numberrange", "u3", highid="u4", max=65535), F("", "number", "u5", max=65535, radix=16)], sep="/", separate=1)],
            sep=":", separate=1)])]),
        tab("VLAN"), pick("Lookup VID", "b780", "number", "u73a", "lookup-vid", max=4095), LINE,
        vids("Service VID", "b76e", "b72b", "u712", "u713"), small("Service PCP", "b77b", "u727", 7), small("Service DEI", "b77c", "u728", 1),
        pick("Service Tag", "b776", "enm", "u720", values=TAGGED), LINE,
        vids("Customer VID", "b76f", "b72c", "u714", "u715"), small("Customer PCP", "b77d", "u729", 7), small("Customer DEI", "b77e", "u72a", 1),
        pick("Customer Tag", "b777", "enm", "u721", values=TAGGED), LINE, small("Priority", "b772", "u71c", 15),
        tab("IP"), optional("IP Src.", "b786", F("", "network", "u741", maskid="u742"), "ip-src"), optional("IP Dst.", "b785", F("", "network", "u73f", maskid="u740"), "ip-dst"),
        pick("IP Protocol", "b781", "enm", "u73b", "ip-protocol", values=static("tcp", "udp", "udp-lite", "other"), outer={
            "read": lambda row: {"tcp": "tcp", "udp": "udp", "136": "udp-lite", "": None}.get(row.get("ip-protocol", ""), "other"), "write": _layer_four}), LINE,
        one_port("Src. Port", "b770", "b72d", "u716", "u717", "src-port"), one_port("Dst. Port", "b771", "b72e", "u718", "u719", "dst-port"), LINE,
        pick("TTL", "b784", "enm", "u73e", values=static("0", "1", "max", "other")), small("DSCP", "b787", "u743", 63), small("ECN", "b788", "u744", 3), LINE,
        pick("Fragmented", "b782", "bool", "b73c"), pick("First Fragment", "b783", "bool", "b73d"), LINE,
        optional("IP6 Src.", "b78b", F("", "network6", "a750", deflen=0, maskid="u751"), "ip6-src"),
        optional("IP6 Dst.", "b78a", F("", "network6", "a74e", deflen=0, maskid="u74f"), "ip6-dst"),
        pick("MAC Isolation Profile", "b78c", "enm", "u758", values=ISOLATIONS),
        pick("Src. MAC Addr. State", "b78e", "enm", "u75a", values=static("SA found", "SA not found", "dynamic station move", "static station move")),
        small("Flow ID", "b78f", "u75b", 63),
        tab("Action"), F("Action", "enm", "u79e", "action", values=static(
            "forward", "redirect to cpu", "copy to cpu", "send to new dst ports", "", "", "", "drop"), alias={"accept": "forward", "trap": "redirect to cpu"}, width=60),
        many("New Dst. Ports", "U7a0", None, MEMBERS, on="redirect", width=100),
        pick("Mirror To", "b7b7", "enm", "u7b8", values=static(n0="mirror 0", n1="mirror 1"), outer={"width": 60}),
        pick("Policer", "b7cb", "enm", "u7ce", values=dynamic(20, 82)), pick("Learn SA", "b7ad", "bool", "b7ae"), LINE,
        small("New Service VID", "b7b9", "u7bc", 4095), small("New Service PCP", "b7c3", "u7bf", 7), small("New Service DEI", "b7c4", "u7c0", 1), LINE,
        small("New Customer VID", "b7ba", "u7bd", 4095), small("New Customer PCP", "b7c5", "u7c1", 7), small("New Customer DEI", "b7c6", "u7c2", 1), LINE,
        small("New DSCP", "b7c7", "u7be", 63), small("New Priority", "b7c8", "u7cd", 15), pick("New Drop Precedence", "b7c9", "enm", "u7cc", values=COLORS), LINE,
        pick("New Registered State", "b774", "bool", "b71e"), small("New Flow ID", "b7a2", "u7a4", 63),
        tab("Bypass"), F("Bypass Attack Filter", "bool", "b7a5"), F("Bypass Ingress VLAN Filter", "bool", "b7a6"), F("Bypass Egress VLAN FIlter", "bool", "b7a9"),
        F("Bypass Isolation Filter", "bool", "b7aa"), F("Bypass Egresss VLAN Translation", "bool", "b7bb"), ENABLE, BROKEN, REMARK,
        when("redirect", field_is("Action", "number", [3]), hidedynamicly=1)]),
    T("Policer", "map", (20, 82), rules.POLICE, name="Switch Policer", autorefresh=3000, nameval="Name", prefix="policer", refreshfilter=2,
      rows=_policers, change=_police, c=[
        F("Name", "string", "sfe0010", "name", min=1, width=100), F("Yellow Rate", "bigunit", "q4ec", "yellow-rate", width=100),
        F("Yellow Burst", "bigunit", "q4ed", "yellow-burst", width=100), F("Red Rate", "bigunit", "q4ee", "red-rate", width=100),
        F("Red Burst", "bigunit", "q4ef", "red-burst", width=100), LINE, F("Meter Unit", "enm", "u4f0", "meter", **METER, **NARROW), LINE,
        F("Meter Length", "enm", "u4f1", **LENGTH), LINE, F("Color Awareness", "bool", "b4f2", "color-awareness"), F("Bucket Coupling", "bool", "b4f3"), LINE,
        F("Yellow Action", "enm", "u4f6", "yellow-action", values=ON_COLOR, alias={"pass": "forward", "mark": "remark"}, width=80),
        *recolored("Yellow", ("u4f7", "u4f8", "u4f9"), "b4fa", "b4fb", "b4fc"), LINE,
        F("Red Action", "enm", "u500", "red-action", values=ON_COLOR, alias={"pass": "forward", "mark": "remark"}, width=80),
        *recolored("Red", ("u501", "u502", "u503"), "b504", "b505", "b506"), LINE,
        *(F(f"{color} Counter", "number", id, f"{color.lower()}-counter", ro=1, width=80) for color, id in (("Green", "u50a"), ("Yellow", "u50b"), ("Red", "u50c")))]))

WINDOWS = [
    W("Settings", [SWITCH], "Switch", pred={"type": "syscap", "value": 34}, prio=101, groupIcon=24, title="Switch"),
    window("Ports", 34, PORT), window("VLAN", 52, VLAN), window("Rule", 34, RULE), window("Host", 52, HOST), window("Port Isolation", 34, ISOLATED),
    window("L3HW", 53, L3HW), QOS, window("Settings", 42, NEW_SETTINGS, groupIcon=24), NEW_PORTS_WINDOW, NEW_VLAN, FDBS, NEW_QOS, ACL]
