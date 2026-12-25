# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The Wireless window of the older driver: its profiles, its lists and its radio tools.

A radio of a Linux router is a WiFi interface, so the tabs for the chips of that driver stay empty. The profiles
and lists are the ones the WiFi window shows, in the words of this window. The tools work with any radio.
"""
from __future__ import annotations

import base64
from collections import deque
import json
import os
from pathlib import Path
import re
import time

import openros_wifi_monitor as monitor
import openros_winbox_forms as forms
from openros_winbox_forms import (ABOUT, ENABLE, F, INTERFACES, LINE, REMARK, T, W, command, default, dynamic, pair, seconds,
                                  static, tab, text)
from openros_winbox_wireless_quickset import bands, bits, channel_widths, isnot, number, opens, refused, slot, truth, when, widths
from openros_winbox_wireless_wifi import (BRIDGES, COUNTRY_NAME, IPV4, IPV6, OWN_CERTIFICATES, SECURITY, VENUE_LIST,
                                          NETWORKS, VENUE_NAMES, access_point, clock, country_rows, fixed, forget, grace, in_range,
                                          limit, login, logins, named, numbered, observed, printed, realm, realms, saves, scan,
                                          selected, settled, timed, watch, weekdays, whole, words)

OLD = "interface/wireless"
# The frames of the last capture: interface, seconds since its start, frame, and the bytes that are kept.
CAPTURED = deque()
# They wait here for the other programs of the router, as each command of a console runs in one of its own.
KEPT = Path("/run/openros-wifi/captured")
RULES, STATIONS, CONNECT, PROFILES, CHANNELS, INTERWORKING, SNOOPER, W60G = (
    OLD + "/" + name for name in ("access-list", "registration-table", "connect-list", "security-profiles", "channels",
                                  "interworking-profiles", "wireless-snooper", "w60g"))
# 35 is an interface of the older driver, 68 one of the driver OpenROS radios stand for.
RADIOS = dynamic(20, 0, pred=slot("type", number(35, 68)))
WLANS = dynamic(20, 0, pred=slot("type", number(35)))
TOOLS = dynamic(20, 0, pred=slot("caps", bits(2048, 2048)))
SIXTY = dynamic(20, 0, pred=slot("type", number(62)))
PARENTS = dynamic(20, 0, pred=slot("type", number(12, 46)))
READ = {"opt": 1, "ro": 1}
DBM = {"postfix": "dBm", "ro": 1}


def never(reason):
    """A button, or a new item, for something Linux does not have."""
    def refuse(*_):
        raise ValueError(reason)
    return refuse


def only(name, id, **attrs):
    return F(name, "number", id, nonpublic=1, **attrs)


def enum(name, id, *names, **attrs):
    numbers = {key: attrs.pop(key) for key in [key for key in attrs if re.fullmatch(r"n\d+", key)]}
    return F(name, "enm", id, values=static(*names, **numbers), **attrs)


def both(name, first, second, **attrs):
    return F(name, "tuple", None, None, [first, second], **attrs)


def value(kind, id, name="", key=None, **attrs):
    return F(name, kind, id, key, **{**READ, **attrs})


def not_number(*values):
    return isnot(number(*values))


# ---- what a radio of the older driver can do ----
MODES = {"n0": "station", "n1": "ap bridge", "n2": "bridge", "n3": "alignment only", "n4": "nstreme dual slave", "n5": "wds slave",
         "n6": "station wds", "n8": "station pseudobridge", "n9": "station pseudobridge clone", "n10": "station bridge"}
STATION_MODES, AP_MODES = [0, 6, 8, 9, 10], [1, 5, 2]
RATES = {**{n: name for n, name in enumerate(("1Mbps", "2Mbps", "5.5Mbps", "11Mbps"))},
         **{8 + n: name for n, name in enumerate(("6Mbps", "9Mbps", "12Mbps", "18Mbps", "24Mbps", "36Mbps", "48Mbps", "54Mbps"))}}
RATES_B, RATES_G = static(*[RATES[n] for n in range(4)]), static(*[RATES[n] for n in range(8, 16)])
ALL_RATES = static(**{f"n{n}": name for n, name in RATES.items()},
                   **{f"n{16 + 8 * wide + n}": f"HT{size}-{n}" for wide, size in enumerate((20, 40)) for n in range(8)})
RATES_BY_SPEED = {float(name[:-4]): name for name in RATES.values()}
SSID_SOURCES = "none", "association discussion", "probe response", "beacon"
MCS = {"type": "enumfilter", "filters": [
    {"id": n, **({"pred": slot("hwtype", number(9, 11, 12, 13, 14) if n < 24 else number(13))} if n > 15 else {})} for n in range(32)],
    "values": static(*[f"MCS {n}" for n in range(32)])}
VHT = static("none", "MCS 0-7", "MCS 0-8", "MCS 0-9")
PHYS = {0: 0x20000, 3: 2, 1: 0x40000, 2: 0x60000, 4: 8, 5: 10, 6: 0x100000, 7: 0x160000, 10: 0x140000, 8: 0x2A, 9: 0x20, 11: 0x20}
WIDE = {0x600: 0x200050, 1 << 29: 0x80, 1 << 30: 0x100, 20: 0x80004}
BAND_LIST = bands("wphymodes")
BAND_LIST["filters"] = [{"id": item["id"], "pred": slot("wphymodes", bits(PHYS[item["id"]], PHYS[item["id"]]))}
                        for item in BAND_LIST["filters"]]
BAND_NAMES = BAND_LIST["values"]
WIDTH_LIST, WIDTH_NEEDS = channel_widths("wphymodes"), widths()[1]
WIDTH_LIST["filters"].insert(5, WIDTH_LIST["filters"].pop(4))
WIDTH_LIST["filters"] = [{"id": item["id"], **({"pred": slot("wphymodes", isnot(bits(WIDE[WIDTH_NEEDS[item["id"]]], 0)))}
                                              if "pred" in item else {})} for item in WIDTH_LIST["filters"]]
WIDTH_NAMES = WIDTH_LIST["values"]
FREQUENCY = {"type": "offsetenum", "slot": "freqoffset", "values": {
    "type": "queryenum", "path": [88, 3], "bvaluesid": "U5", "cmd": 6, "valuesid": "U4",
    "params": [{"id": "u1"}, *({"name": name, "id": id} for name, id in (
        ("Band", "u81a"), ("Channel Width", "u81b"), ("Country", "u8ad"), ("Frequency Mode", "u8ac"), ("Installation", "u917")))]}}
PROTOCOLS = ("any", "802.11", "nstreme", "nv2")
ARP = F("ARP", "enm", "u3ea", values=static("disabled", "enabled", "proxy-arp", "reply-only", "local-proxy-arp"), width=50, **{"def": 1})
ARP_TIME = F("ARP Timeout", "interval", "u1003b", opt=1)


def mtu(largest=1600, limit=2290):
    return [F("MTU", "number", "u10064", min=32, max=2290, override=1, **{"def": 1500}),
            F("L2 MTU", "number", "u10065", min=32, max=limit, override=1, **{"def": largest})]


def disabled_or(values):
    return default(forms.NONE, "disabled", values)


SPLIT, MORE = {"type": "buttonsep", "id": 1000}, {"type": "buttonsep"}
TOGGLE = {"name": "umode", "type": "toggle", "id": 1001, "modes": ["Simple Mode", "Advanced Mode"]}
STATE = [{"type": "statusbar", "c": [
    enum("", "uc1c", n0="disabled", n1="searching for network", n2="connected to ess", n3="initializing", n100="searching for frequency",
         n101="detecting radar", n102="running ap", n103="tkip countermeasures", n200="nstreme-dual slave", **READ, **{"def": 4}),
    value("string", "sc5a")]}]
WPS = {"n0": "disabled", "n1": "push button", "n2": "virtual push button only", "n3": "push button 5s"}
TAGS = {"n0": "no tag", "n1": "use tag", "n2": "use service tag"}
HELPERS = static("default", "disabled", "full", "dhcp")
FRAMING = ("none", "", "best fit", "exact size", "dynamic size")
SECURITY_PROFILES, INTERWORKING_PROFILES = dynamic(88, 14), disabled_or(dynamic(88, 25))
HERE = [{"dst": "Interface"}]


def show(name, page, **attrs):
    return opens(name, "Wireless", page, HERE, group="Wireless", **attrs)


def wlan():
    """What every interface of the older driver has."""
    radio, any_ = {"on": "hw"}, {"on": "hw,vap"}
    return T("WiFi Interfaces", "map", None, None, [
        only("hwtype", "u7d1", ro=1, **{"def": 0}), only("wcaps", "u8fd"), only("wphymodes", "u906"), only("freqoffset", "u8fe"),
        tab("General", combine=1), LINE, *mtu(), F("MAC Address", "macaddr", "r3e9", width=105), ARP, ARP_TIME,
        tab("Wireless", **any_), F("Mode", "enm", "u7d2", values=static(**MODES), width=45, **any_, **{"def": 1}),
        F("Band", "enm", "u81a", values=BAND_LIST, sortbyvalue=1, width=45, **radio),
        F("Channel Width", "enm", "u81b", values=WIDTH_LIST, sortbyvalue=1, width=45, **radio),
        F("Frequency", "union", None, None, [F("", "enm", "u902", values=default(0, "auto", dynamic(88, 22))),
                                             F("", "enm", "u7d4", None, [F("", "number")], values=FREQUENCY)],
          postfix="MHz", single=1, strict=1, width=55, **radio),
        F("Secondary Channel", "multinumber", "U916", None, [F("", "enm", None, None, [F("", "number")], values=static(n4294967295="auto"))],
          on="80mhz"),
        F("SSID", "string", "s7d3", opt=1, width=60, **any_),
        when("hw", ("type", number(35)), ("hwtype", not_number(0)), live=False, hide=1), when("hw,vap", ("type", number(35))),
        when("80mhz", ("Channel Width", {"type": "or", "pred": [number(n) for n in (103, 104, 105, 106, 116)]}))],
        generic="wlan", inherit="iface", nonaddable=1, typeon="type", typevalue=forms.NONE)


def chains():
    parts = [F(f"{way}-ht-{what}", kind, id, None, [F("", child)], nonpublic=1) for way, what, kind, child, id in (
        ("tx", "chains", "multinumber", "number", "U90a"), ("tx", "chain-names", "multistring", "string", "S90b"),
        ("rx", "chains", "multinumber", "number", "U90c"), ("rx", "chain-names", "multistring", "string", "S90d"))]
    return T("Wireless", "map", None, None, [tab("General", combine=1), *parts], generic="ath", inherit="wlan", hide=1, nonaddable=1,
             nonpublic=1, typeon="hwtype", typevalue=35)


def advanced(name, fields, **attrs):
    """Fields the window shows in its advanced mode."""
    return F(name, "deck", selon="umode", panes=[{"vals": [1], "c": fields}], **attrs)


def wireless_page():
    adv, ap, ap_adv = {"on": "adv"}, {"on": "ap"}, {"on": "ap-adv"}
    return [
        tab("Wireless", combine=1), F("Radio Name", "string", "s89a", **adv),
        F("Scan List", "multi", "M81e", None, [F("", "union", None, None, [
            F("", "tuple", None, None, [F("", "numberrange", "u1", highid="u2", min=1, max=7000, deflow=5200, defhigh=5300),
                                        F("", "number", "u4", opt=1)], sep=":"),
            F("", "enm", "u1", values=static("default")), F("", "string", "s3", strict=1, values=pair(dynamic(88, 23), dynamic(88, 22)))],
            single=1)], **adv),
        enum("Skip DFS Channels", "u91a", n0="disabled", n1="all", n2="10min CAC", **adv),
        enum("Wireless Protocol", "u8e2", "unspecified", "any", "802.11", "nstreme", "nv2", "nv2 nstreme 802.11", "nv2 nstreme", **adv),
        F("Security Profile", "enm", "u8b1", values=SECURITY_PROFILES, on="no-nv2"),
        F("Interworking Profile", "enm", "u904", values=INTERWORKING_PROFILES, **ap_adv), enum("WPS Mode", "u911", on="no-nv2-ap", **WPS),
        dict(LINE, **adv), F("Frequency Mode", "enm", "u8ac", values=dynamic(88, 28)), F("Country", "enm", "u8ad", values=dynamic(88, 27)),
        enum("Installation", "u917", n0="any", n1="indoor", n2="outdoor"), antenna("nonN"),
        F("Antenna Gain", "number", "u8ae", on="extant", postfix="dBi"), only("defantennagain", "u919", ro=1), LINE,
        enum("Prism Cardtype", "u8a2", "200mW", "100mW", "30mW", on="prism-adv"),
        enum("WMM Support", "u841", "disabled", "enabled", "required", on="802-ath-adv"),
        enum("Bridge Mode", "u81c", n0="enabled", n1="disabled", **ap_adv),
        enum("Station Roaming", "u912", n0="disabled", n1="enabled", on="sta-adv"), dict(LINE, **adv),
        enum("VLAN Mode", "u7fa", **TAGS, **ap_adv), F("VLAN ID", "number", "u7fb", min=1, max=4095, **ap_adv), dict(LINE, **ap_adv),
        F("Default AP Tx Limit", "unit", "u83d", opt=1, postfix="bps", **ap),
        F("Default Client Tx Limit", "unit", "u83e", opt=1, postfix="bps", **ap), dict(LINE, **ap),
        F("Default Authenticate", "bool", "b7ee"), F("Default Forward", "bool", "b7ef", **ap), F("Hide SSID", "bool", "b802", on="no-nv2-ap"),
        F("Compression", "bool", "b8b4", on="compr"), dict(LINE, **adv), *casts(**adv)]


def antenna(on):
    return enum("Antenna Mode", "u834", "", "antenna a", "antenna b", "tx-a/rx-b", "rx-a/tx-b", on=on)


def casts(**on):
    return [F("Multicast Helper", "enm", "u903", values=HELPERS, **on), F("Multicast Buffering", "bool", "b905", inv=1, **on),
            F("Keepalive Frames", "bool", "b910", inv=1, **on)]


def rates_page():
    four = {"columns": 4}
    return advanced("Data Rates", [
        enum("Rate", "u838", "default", "configured", radio=1), F("Supported Rates B", "set", "u7d8", values=RATES_B, on="bmode", **four),
        F("Supported Rates A/G", "set", "u7da", values=RATES_G, on="agmode", band=1, **four),
        F("Basic Rates B", "set", "u7d9", values=RATES_B, on="bmode", band=1, **four),
        F("Basic Rates A/G", "set", "u7db", values=RATES_G, on="agmode", band=1, **four), dict(LINE, on="acmode"),
        F("VHT Supported MCS", "multinumber", "U90e", None, [F("", "enm", values=VHT)], on="acmode"),
        F("VHT Basic MCS", "multinumber", "U90f", None, [F("", "enm", values=VHT)], on="acmode")])


def advanced_page():
    new, plain, ath = {"on": "802-ath"}, {"on": "no-nv2"}, {"on": "athpci"}
    return advanced("Advanced", [
        F("Area", "string", "s8b2", opt=1, on="ap"), F("Max Station Count", "number", "u7f9", min=1, max=2007, on="ap"),
        F("Distance", "enm", "u818", None, [F("", "number")], values=static(n0="indoors", n4294967295="dynamic"), postfix="km", **new),
        F("Noise Floor Threshold", "integer", "u816", min=4294967168, max=127, opt=1, optval=5555, on="noisefloor", **{"def": 4294967186}),
        F("Burst Time", "number", "u836", opt=1, postfix="us", on="ath"), F("Hw. Retries", "number", "u8d6", max=15, **ath),
        F("Hw. Fragmentation Threshold", "number", "u8db", min=256, max=3000, opt=1, **new, **{"def": 0}),
        enum("Hw. Protection Mode", "u8dd", "none", "rts cts", "cts to self", **new),
        F("Hw. Protection Threshold", "number", "u8dc", max=65535, **new),
        F("Frame Lifetime", "fixedpoint", "u8d8", postfix="s", scale=100, **new),
        enum("Adaptive Noise Immunity", "u8da", "none", "client mode", "ap and client mode", **ath), dict(LINE, **plain),
        enum("Preamble Mode", "u83c", "long", "short", "both", compact=1, radio=1, on="no-nv2-athpci"),
        F("Allow Shared Key", "bool", "b8c0", **plain), F("Station Bridge Clone MAC", "macaddr", "r8c2", opt=1, on="stab"),
        dict(LINE, on="no-nv2-pci"), F("Disconnect Timeout", "interval", "u83a", scale=100, on="no-nv2-pci"),
        F("On Fail Retry Time", "fixedpoint", "u83b", low=10, high=100, postfix="s", scale=100, on="no-nv2-pci", **{"def": 10}),
        dict(LINE, **plain),
        F("Update Stats Interval", "number", "u89b", min=10, max=18000, opt=1, postfix="s", **plain, **{"def": 0})])


def ht_pages():
    n_ac, chained = {"on": "athn-Nmode+AC"}, {"compact": 1, "on": "athn"}
    ways = [F(f"{label} Chains", "set", id, values={"type": "slotenum", "names": f"{way}-ht-chain-names", "values": f"{way}-ht-chains"},
              **chained) for label, way, id in (("Tx", "tx", "u8d4"), ("Rx", "rx", "u8d5"))]
    return [tab("HT", on="N"), *ways, dict(LINE, on="athn"), antenna("Nant"), F("AMSDU Limit", "number", "u8de", max=8192, **n_ac),
            F("AMSDU Threshold", "number", "u8df", max=8192, **n_ac), dict(LINE, **n_ac),
            enum("Guard Interval", "u8cf", "any", "long", on="Nmode+AC"),
            F("AMPDU Priorities", "set", "u8ce", values=static(*"01234567"), columns=4, on="Nmode+AC"),
            F("HT MCS", "deck", selon="Band", panes=[{"vals": [6, 7, 10, 4, 5, 9, 8, 11], "c": [
                F("HT Supported MCS", "set", "u8d1", values=MCS, columns=4, on="rate"),
                F("HT Basic MCS", "set", "u8d2", values=MCS, columns=4, on="rate")]}])]


def wds_page():
    adv = {"on": "adv"}
    return [tab("WDS"), enum("WDS Mode", "u804", "disabled", "static", "dynamic", "static mesh", "dynamic mesh"),
            F("WDS Default Bridge", "enm", "u805", values=default(forms.NONE, "none", PARENTS)), dict(LINE, **adv),
            F("WDS Default Cost", "number", "u80a", min=1, max=200000000, **adv),
            F("WDS Cost Range", "numberrange", "u80b", highid="u80c", min=1, max=200000000, deflow=50, defhigh=150, **adv), LINE,
            F("WDS Ignore SSID", "bool", "b808")]


def own_protocols():
    ap, two, two_ap = {"on": "athpci-ap"}, {"on": "nv2"}, {"on": "nv2-ap"}
    return [tab("Nstreme", on="athpci"), F("Enable Nstreme", "bool", "b807", on="athpci"), F("Enable Polling", "bool", "b809", **ap),
            F("Disable CSMA", "bool", "b817", **ap), enum("Framer Policy", "u89c", n0="none", n2="best fit", n3="exact size",
                                                         n4="dynamic size", **ap),
            F("Framer Limit", "number", "u89d", min=100, max=4000, **ap),
            tab("NV2", **two), enum("TDMA Period Size", "u8e8", "auto", *[f"{n}ms" for n in range(1, 11)], **two_ap),
            F("Cell Radius", "number", "u8eb", min=10, max=200, postfix="km", **two_ap), F("Security", "bool", "u8ec", **two),
            F("Preshared Key", "secret", "s8ed", **two), LINE,
            enum("Mode", "u913", n0="dynamic downlink", n1="fixed downlink", n2="sync master", n3="sync slave", **two_ap),
            F("Downlink Ratio", "number", "u914", min=20, max=80, postfix="%", **two_ap), F("Sync Secret", "string", "s915", **two_ap),
            dict(LINE, **two_ap), F("Queue Count", "number", "u8e9", min=2, max=8, **two_ap),
            enum("QoS", "u8ea", "default", "frame priority", **two_ap)]


def power_pages():
    dbm = {"postfix": "dBm"}
    return [advanced("Tx Power", [
                enum("Tx Power Mode", "u8af", "default", "all rates fixed", "card rates", "manual"),
                F("Tx Power", "integer", "u7d7", min=4294967266, max=40, on="fixpower", **dbm),
                F("Tx Powers", "gridmultinumber", "U8b0", None, [F("", "integer", min=4294967266, max=40)], values=ALL_RATES, maxsize=32,
                  on="manpower", **dbm)]),
            advanced("Current Tx Power", [F("Current Tx Powers", "numbertable", "Uc4e", None, [
                F("Rate", "enm", "u0", values=ALL_RATES, sortbyvalue=1, width=55), F("Tx Power", "integer", "u1", inlinepostfix=1, width=60, **dbm),
                F("Real Tx Power", "integer", "u2", inlinepostfix=1, **dbm),
                F("Total Tx Power", "integer", "u3", inlinepostfix=1, width=60, **dbm)], on="regwir")])]


def strength(chains=4):
    """The level at both ends, over all antennas and for each one."""
    ids = (("", "uc44", "uc21"), (" Ch0", "uc2c", "uc29"), (" Ch1", "uc2d", "uc2a"), (" Ch2", "uc2e", "uc2b"), (" Ch3", "uc30", "uc2f"))
    return [both("Tx/Rx Signal Strength" + name, value("integer", tx), value("integer", rx), **({"opt": 1} if name else {}), **DBM)
            for name, tx, rx in ids[:chains + 1]]


def quality(name, tx, rx, **attrs):
    per_cent = {"postfix": "%"}
    return both(name, value("number", tx, "Tx CCQ", **per_cent), value("number", rx, "Rx CCQ", **per_cent), separate=1, **attrs)


OVERALL = value("number", "uc4b", "Overall Tx CCQ", postfix="%")
FAR = value("number", "uc28", "Distance", postfix="km")
NOISE = value("integer", "uc55", "Noise Floor", postfix="dBm")
CLIENTS = [value("number", "uc26", "Registered Clients"), value("number", "uc52", "Authenticated Clients")]
FRAMER = {"vals": STATION_MODES, "c": [
    enum("Framing Mode", "uc46", *FRAMING, **READ), value("number", "uc47", "Framing Limit"), value("number", "uc4c", "Framing Current Size"),
    LINE, value("bool", "bc3b", "Nstreme enabled"), value("bool", "bc4d", "Polling"), value("bool", "bc57", "CSMA Disabled")]}


def link(whole_radio):
    """What a station knows about its access point."""
    return [*([value("string", "sc8b", "Channel")] if whole_radio else []), enum("Wireless Protocol", "uc24", *PROTOCOLS, **READ),
            F("Tx Rate", "string", "sc1e", ro=1), F("Rx Rate", "string", "sc22", ro=1), value("string", "sc1f", "SSID"),
            value("macaddr", "rc20", "BSSID"), value("string", "sc3d", "Radio Name", on="adv"), *strength(4 if whole_radio else 3),
            *([NOISE] if whole_radio else []), value("integer", "uc56", "Signal To Noise", postfix="dB"),
            quality("Tx/Rx CCQ", "uc49", "uc4a", ro=1), *([OVERALL, FAR] if whole_radio else []),
            value("version", "sc3e", "RouterOS Version"), LINE, value("ipaddr", "uc45", "Last IP"), value("bool", "bc48", "WDS Link"),
            value("bool", "bc50", "Compression", **({"on": "pci"} if whole_radio else {})),
            *([value("bool", "bc86", "WMM Enabled")] if whole_radio else [])]


def status_pages():
    return [tab("Status", combine=1), F("", "deck", selon="Mode", panes=[
                {"vals": STATION_MODES, "c": link(True)},
                {"vals": AP_MODES, "c": [value("string", "sc8b", "Channel"), *CLIENTS, LINE, OVERALL, FAR, LINE, NOISE]}]),
            F("Advanced Status", "deck", selon="Mode", panes=[FRAMER])]


def compressed():
    on = {"on": "compr"}
    result = [tab("Compression Status", **on)]
    for span, what, kind, tx, rx, share, id in (
            ("1s", "Frames", "decimal", "ubb9", "ubb8", "1s Compressed Frames", "ubc2"),
            ("1s", "Bytes", "bytes", "ubbb", "ubba", "1s Length Of Original", "ubc3"),
            ("Total", "Frames", "bigdecimal", "qbbd", "qbbc", "Total Compressed Frames", "ubc4"),
            ("Total", "Bytes", "bigbytes", "qbbf", "qbbe", "Total Length Of Original", "ubc5")):
        result += [both(f"{span} {what}", value(kind, tx), value(kind, rx), **on, **READ), value("number", id, share, postfix="%", **on)]
    return result


def conditions():
    """When a field makes sense: the mode of the window, the role, the chip and the protocol."""
    station, serving, advanced_ = not_number(1, 2, 5), number(1, 2, 5), ("umode", number(1))
    n_chip, not_n = isnot(bits(0x100008, 0)), bits(0x100008, 0)
    ac_or_n = {"type": "or", "pred": [number(6, 7, 10), number(4, 5, 11, 8, 9)]}
    prism, usb, neither, ours = not_number(4), not_number(8), not_number(4, 8), number(1, 4, 5, 6)
    chip, protocol, classic = "hwtype", "Wireless Protocol", not_number(4)

    def fixed_(name, *tests, **attrs):
        return when(name, *tests, live=False, hide=1, **attrs)

    return [when("extant", ("defantennagain", truth(0))), when("fixpower", (["Tx Power", "Tx Power Mode"], number(1, 2))),
            when("manpower", (["Tx Power", "Tx Power Mode"], number(3))),
            when("regwir", ("Mode", {"type": "or", "pred": [number(0, 6, 8, 9), number(10, 1, 5, 2)]})), when("adv", advanced_),
            when("sta-adv", advanced_, ("Mode", station)), when("ap", ("Mode", serving)), when("ap-adv", advanced_, ("Mode", serving)),
            when("stab", ("Mode", number(9)), (protocol, classic)), when("reg", ("Frequency Mode", number(2)), live=False),
            when("rate", ("Rate", number(1)), live=False), fixed_("bmode", ("wphymodes", bits(0x20000, 0x20000)), oron="rate"),
            fixed_("agmode", ("wphymodes", isnot(bits(0x40002, 0))), oron="rate"),
            when("acmode", ("Band", number(8, 9, 11)), ("Rate", number(1))), fixed_("compr", ("wcaps", bits(512, 512))),
            fixed_("noisefloor", ("wcaps", bits(16, 16))), fixed_("nonN", ("wphymodes", not_n)), fixed_("N", ("wphymodes", n_chip)),
            fixed_("Nant", ("wphymodes", n_chip), ("wcaps", bits(0x10000, 0))), when("Nmode", ("Band", number(6, 7, 4, 5))),
            when("Nmode+AC", ("Band", ac_or_n)), fixed_("ath", (chip, prism)), fixed_("athpci", (chip, neither)), fixed_("pci", (chip, usb)),
            fixed_("athn", ("wphymodes", n_chip), (chip, usb)), fixed_("athpci-ap", (chip, neither), oron="ap"),
            when("ath-adv", (chip, prism), advanced_), fixed_("prism", (chip, number(4))), when("prism-adv", (chip, number(4)), advanced_),
            *(fixed_(f"athn-{name}", ("wphymodes", isnot(bits(0x100008, 0x100008))), (chip, usb), oron=name) for name in ("Nmode", "Nmode+AC")),
            when("802-ath", (chip, prism), (protocol, not_number(3, 4))),
            when("802-ath-adv", (chip, prism), (protocol, not_number(3, 4)), advanced_), when("no-nv2", (protocol, classic)),
            when("no-nv2-athpci", (protocol, classic), (chip, neither)), when("no-nv2-pci", (protocol, classic), (chip, usb)),
            when("no-nv2-ap", (protocol, classic), ("Mode", serving)), when("nv2", (chip, neither), (protocol, ours)),
            when("nv2-ap", (chip, neither), (protocol, ours), ("Mode", serving))]


def hardware():
    lost = "Resetting an interface removes all of its wireless settings. Reset it?"
    return T("Wireless (Hardware)", "map", None, None, [
        tab("General", combine=1), SPLIT, TOGGLE, LINE, F("PCI Info", "string", "s909", ro=1, on="adv"),
        *wireless_page(), rates_page(), advanced_page(), *ht_pages(), *wds_page(), *own_protocols(), *power_pages(), *STATE,
        *status_pages(), *compressed(), F("WPS Accept", "doit", cmd=4, path=[88, 0]), show("WPS Client", "WPS Client"),
        show("Setup Repeater", "Setup Repeater"), MORE, show("Scan...", "Scanner"), show("Freq. Usage...", "Freq. Usage"),
        show("Align...", "Alignment"), show("Sniff...", "Wireless Sniffer"), show("Snooper...", "Wireless Snooper"), MORE,
        F("Reset Configuration", "doit", cmd=0xFE0016, confirm=lost), F("Reset MAC Address", "doit", cmd=14, nonglobal=1, on="hw"),
        *conditions()], generic="athhw", inherit="ath", hide=1, nonaddable=1, nonpublic=1, typeon="hwtype", typevalue=forms.NONE)


CHIPS = {1: "Atheros AR5212", 2: "Atheros AR5211", 4: "Prism", 5: "Atheros AR5213", 6: "Atheros AR5413", 7: "Atheros 11N",
         8: "Atheros AR9271", 9: "Atheros AR9300", 10: "Atheros AR92xx", 11: "Atheros AR9888", 12: "IPQ4019", 13: "QCA9984", 14: "QCA9888"}


def chips():
    return [T(f"Wireless ({name})", "map", None, None, inherit="athhw", hide=1, nonaddable=1, nonpublic=1, typevalue=n)
            for n, name in CHIPS.items()]


def virtual():
    adv, ap = {"on": "adv"}, {"on": "ap"}
    bps = {"opt": 1, "postfix": "bps"}
    return T("Virtual", "map", None, None, [
        tab("Wireless", combine=1), F("Master Interface", "enm", "u803", values=TOOLS), F("Area", "string", "s8b2", opt=1, on="apadv"),
        F("Security Profile", "enm", "u8b1", values=SECURITY_PROFILES), F("Interworking Profile", "enm", "u904", values=INTERWORKING_PROFILES),
        enum("WPS Mode", "u911", **WPS, **ap), dict(LINE, **adv),
        F("Max Station Count", "number", "u7f9", min=1, max=2007, on="apadv", **{"def": 2007}),
        F("Station Bridge Clone MAC", "macaddr", "r8c2", opt=1, on="stab"),
        enum("WMM Support", "u841", "disabled", "enabled", "required", **adv), dict(LINE, **ap), enum("VLAN Mode", "u7fa", **TAGS, **ap),
        F("VLAN ID", "number", "u7fb", min=1, max=4095, **ap), dict(LINE, **ap), F("Default AP Tx Rate", "unit", "u83d", **bps, **ap),
        F("Default Client Tx Rate", "unit", "u83e", **bps, **ap), LINE, *casts(**adv), dict(LINE, **adv),
        F("Default Authenticate", "bool", "b7ee", **{"def": 1}), F("Default Forward", "bool", "b7ef", **ap, **{"def": 1}),
        F("Hide SSID", "bool", "b802", **ap), *wds_page(), SPLIT, TOGGLE, *STATE, tab("Status", combine=1),
        F("", "deck", selon="Mode", panes=[{"vals": STATION_MODES, "c": link(False)}, {"vals": AP_MODES, "c": [
            *CLIENTS, F("Advanced Status", "deck", selon="Mode", panes=[FRAMER])]}]),
        when("adv", ("umode", number(1))), when("ap", ("Mode", number(1, 2, 5))),
        when("apadv", ("umode", number(1)), ("Mode", number(1, 2, 5))), when("stab", ("Mode", number(9)))],
        name="Interface", inherit="ath", hide=1, icons={"0": 82}, nonpublic=1, prefix="wlan", treeon="Master Interface", typevalue=0,
        rows=list, change=never("Add another network to a radio in the WiFi window, with a master interface"))


NO_MAC = F("MAC Address", "macaddr", "r3e9", opt=1, override=1, ro=1)
WDS = T("WDS", "map", None, None, [
    NO_MAC, tab("WDS"), F("Master Interface", "enm", "u7d2", values=TOOLS), F("WDS Address", "macaddr", "r7d1"),
    F("active", "flag", "b7d3", hint="A")], name="Interface", inherit="wlan", hide=1, icons={"0": 82}, nonpublic=1, prefix="wds",
    treeon="Master Interface", typevalue=36, rows=list,
    change=never("Set the WDS peer in a WiFi datapath. OpenROS bridges the radio itself and needs no interface for it"))


# ---- radio tools ----
def listed(key):
    """A list without entries is sent as one."""
    return {"read": lambda row: row.get(key) or ","}


CAP = T("CAP", "item", (88, 24), OLD + "/cap", [
    F("Enabled", "bool", "b3", "enabled"), F("Interfaces", "multinumber", "U1", "interfaces", [F("", "enm", values=RADIOS)], **listed("interfaces")),
    F("Certificate", "enm", "u2", values=default(0, "request", default(forms.NONE, "none", OWN_CERTIFICATES)),
      read=lambda row: row.get("certificate") or "none",
      write=lambda new, attrs: attrs.__setitem__("certificate", {"request": "auto", "none": ""}.get(new, new))),
    F("Discovery Interfaces", "multinumber", "U4", None, [F("", "enm", values=INTERFACES)],
      **refused(",", "A CAP finds its manager by the address, not by a broadcast. Enter the CAPsMAN addresses")),
    F("Lock To CAPsMAN", "bool", "ba", **refused("no", "Name the manager under CAPsMAN Certificate Common Names to accept no other one")), LINE,
    F("CAPsMAN Addresses", "multiip6addr", "A6", "capsman-addresses", [F("", "ip6addr", allowipv4=1)], **listed("capsman-addresses")),
    F("CAPsMAN Names", "multistring", "S7", "capsman-names", [F("", "string", min=1)], **listed("capsman-names")),
    F("CAPsMAN Certificate Common Names", "multistring", "S8", "capsman-certificate-common-names", [F("", "string", min=1)],
      **listed("capsman-certificate-common-names")),
    F("Bridge", "enm", "u5", "bridge", values=default(forms.NONE, "none", BRIDGES), read=lambda row: row.get("bridge") or "none",
      write=lambda new, attrs: attrs.__setitem__("bridge", "" if new == "none" else new)),
    F("Static Virtual", "bool", "bc", **refused("no", "The manager gives its further networks new interfaces")), LINE, F("Requested Certificate", "enm", "u9", values=dynamic(19, 1), **READ),
    F("Locked CAPsMAN Common Name", "string", "sb", "locked-capsman-common-name", **READ), ABOUT], icons={"0": 116},
    change=lambda verb, attrs, row: access_point(verb, attrs, row, OLD + "/cap"))


# A radio of OpenROS is of type 68, and its capabilities do not name the tools.
ANY_RADIOS = dynamic(20, 0, pred={"type": "or", "pred": [slot("caps", bits(2048, 2048)), slot("type", number(68))]})


def on_radio(values=ANY_RADIOS):
    return F("Interface", "enm", "ufe0001", "interface", values=values)


def number_in(row, key):
    """The number a value such as "-60 dBm" or "12.5%" starts with."""
    found = re.match(r"-?\d+(\.\d+)?", text(row.get(key)))
    return found and found[0]


def reads(key, scale=1):
    def read(row):
        found = number_in(row, key)
        return found and f"{float(found) / scale:g}"
    return {"read": read}


def pushed(task):
    selected(task)
    raise ValueError("OpenROS does not take keys at the push of a button. Add the network to the Connect List")


def repeater(task):
    selected(task)
    raise ValueError("Add the network to the Connect List, then turn on its access point under WiFi")


def capture(task):
    """Collect frames as the settings say, and count what became of them."""
    name, set_, wait = selected(task), settings_of("sniffer")[0], time.monotonic
    tight, limit, size = set_["only-headers"], set_["memory-limit"] << 10, 0
    stream = monitor.Stream(set_["streaming-server"], set_["streaming-max-rate"]) if set_["streaming-enabled"] else None
    output = monitor.create(set_["file-name"]) if set_["file-name"] else None
    room = min(monitor.room(), set_["file-limit"] << 10) if output else 0
    CAPTURED.clear()
    KEPT.unlink(missing_ok=True)
    seen = task.answer = {"processed": 0, "memory-size": 0, "memory-saved": 0, "memory-over": 0, "file-size": 0, "file-saved": 0,
                          "file-over": 0, "dropped": 0, "sent": 0, "file-limit": set_["file-limit"], "memory-limit": set_["memory-limit"]}
    try:
        with monitor.listen(name, set_["receive-errors"]) as radio:
            start, turn = time.time(), wait()
            while not task.stopped.is_set():
                for frame in radio.frames(.2):
                    if frame.bad and not set_["receive-errors"]:
                        continue
                    data = monitor.head(frame) if tight else frame.data
                    seen["processed"] += 1
                    if size + len(data) <= limit:
                        CAPTURED.append((name, frame.time - start, frame, data))
                        size += len(data)
                        seen.update({"memory-size": size, "memory-saved": len(CAPTURED)})
                    else:
                        seen["memory-over"] += 1
                    if output and seen["file-size"] + len(data) + 16 <= room:
                        output.write(monitor.record(frame, data))
                        seen["file-size"] += len(data) + 16
                        seen["file-saved"] += 1
                    elif output:
                        seen["file-over"] += 1
                    if stream:
                        stream.send(frame, data)
                        seen.update({"sent": stream.sent, "dropped": stream.dropped})
                if set_["multiple-channels"] and wait() - turn >= set_["channel-time"] / 1000 and radio.channels:
                    radio.move()
                    turn = wait()
    finally:
        if output:
            output.close()
        store()


def store():
    """Hand the frames in memory to the other programs."""
    KEPT.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fresh = KEPT.with_name(f"{KEPT.name}.{os.getpid()}")
    with os.fdopen(os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "w", encoding="ascii") as output:
        for name, moment, frame, data in CAPTURED:
            fields = {**frame._asdict(), "data": base64.b64encode(frame.data).decode()}
            output.write(json.dumps([name, moment, fields, base64.b64encode(data).decode()]) + "\n")
    os.replace(fresh, KEPT)
    CAPTURED.clear()


def frames():
    """The frames of the capture that runs in this program, or of the last one."""
    if CAPTURED:
        return list(CAPTURED)
    try:
        lines = KEPT.read_text(encoding="ascii").splitlines()
    except OSError:
        return []
    return [(name, moment, monitor.Frame(**{**fields, "data": base64.b64decode(fields["data"])}), base64.b64decode(data))
            for name, moment, fields, data in map(json.loads, lines)]


def captured():
    """The frames in memory, oldest first."""
    rows = []
    for number_, (name, moment, frame, _) in enumerate(frames(), 1):
        source, target = frame.ends
        rows.append({".id": f"*{number_:X}", "interface": name, "time": f"{max(0, moment):.3f}", "channel": frame.frequency, "signal": frame.signal,
                     "rate": f"{frame.rate:g}Mbps" if frame.rate else None, "src": source, "dst": target, "error": frame.bad,
                     "kind": FRAMES.get(frame.kind if frame.kind < 40 else frame.kind - 8)})
    return rows


def keep(request, reply, row):
    """Write the frames in memory to a file."""
    write(request.one(forms.S, 6, b"").decode("utf-8", "replace"))


def write(name):
    kept = frames()
    if not kept:
        raise ValueError("There are no captured packets")
    with monitor.create(name) as output:
        for _, _, frame, data in kept:
            output.write(monitor.record(frame, data))


def usage(task):
    name = selected(task)
    watch(task, lambda: [(row["frequency"], row) for row in observed(OLD + "/freq-usage", name)])


def align(task):
    """Measure the peers of a radio, and let other routers measure this one."""
    name, set_ = selected(task), settings_of("align")[0]
    radio = next((row for row in printed("interface/wifi/radio") if row.get("interface") == name), {})
    kind, known, notes, number_ = 1 if radio.get("mode") == "managed" else 0, {}, {}, 0
    ssid = next((row["ssid"] for row in printed("interface/wifi/flat-snoop") if row.get("interface") == name and row.get("ssid")), "")
    rate, due, shown = set_["frames-per-second"], time.monotonic(), 0

    def show(address, values):
        if not set_["filter-mac"] or address == set_["filter-mac"]:
            old = task.rows.get(known.setdefault(address, len(known) + 1), {})
            task.row({**old, **{key: value_ for key, value_ in values.items() if value_ not in (None, "")}, "address": address}, known[address])

    with monitor.listen(name) as ear:
        while not task.stopped.is_set():
            if set_["active-mode"] and time.monotonic() >= due:
                number_, due = number_ + 1, max(due + 1 / rate, time.monotonic() - .5)
                levels = {mac: round(note["level"]) for mac, note in list(notes.items())[-20:]}
                ear.send(monitor.aligner(radio["radio-mac"], ssid, number_, rate, levels, set_["frame-size"]))
            for frame in ear.frames(max(0, min(.2, due - time.monotonic() if set_["active-mode"] else .2))):
                note, sender = monitor.aligned(frame), frame.by
                if frame.signal is None or not monitor.person(sender) or note and note["ssid"] != ssid and not set_["ssid-all"]:
                    continue
                if note or set_["receive-all"]:
                    seen = notes.setdefault(sender, {"level": frame.signal, "first": note and note["n"], "got": 0})
                    seen["level"] += (frame.signal - seen["level"]) / 8
                    values = {"rx-quality": frame.signal, "avg-rx-quality": round(seen["level"]), "heard": time.monotonic(),
                              "kind": int(frame.kind in (8, 5))}
                    if note:
                        seen["got"] += 1
                        if seen["first"] is None or note["n"] < seen["first"]:
                            seen.update(first=note["n"], got=1)
                        values.update({"ssid": note["ssid"], "tx-quality": note["heard"].get(radio["radio-mac"]), "told": time.monotonic(),
                                       "correct": min(100, round(100 * seen["got"] / (note["n"] - seen["first"] + 1))), "kind": kind})
                    show(sender, values)
            if time.monotonic() - shown >= 1:
                shown = time.monotonic()
                for row in observed(OLD + "/alignment", name):
                    show(row["address"], {**{key: number_in(row, key) for key in ("rx-quality", "avg-rx-quality", "tx-quality")}, "ssid": row.get("ssid"),
                                          "kind": kind, "last-rx": row.get("last-rx"), "last-tx": row.get("last-tx")})
                for row in task.rows.values():
                    for key, since in (("last-rx", "heard"), ("last-tx", "told")):
                        if since in row:
                            row[key] = f"{1000 * (shown - row[since]):.0f}"


def settings_of(name):
    import openros_wireless_status as status
    return status.DB.read(OLD + "/" + name)


def tool(name):
    """The settings of a radio tool."""
    def change(verb, attrs, row):
        import openros_wireless_status as status
        return status.choose(OLD + "/" + name, attrs)
    return {"rows": lambda: settings_of(name), "change": change}


def lower(key):
    return lambda new, attrs: attrs.__setitem__(key, new.lower())


def milliseconds(new, attrs):
    attrs["channel-time"] = str(round(float(seconds(new or "0")) * 1000))


FACTS = {"privacy": ("b7", "P"), "routeros network": ("ba", "R"), "nstreme": ("bb", "N"), "tdma": ("b10", "T"), "wds": ("b14", "W"),
         "bridge": ("b15", "B")}
FRAMES = {0: "assoc request", 1: "assoc response", 2: "reassoc request", 3: "reassoc respone", 4: "probe request", 5: "probe response",
          8: "beacon", 9: "atim", 10: "disassociation", 11: "authentication", 12: "deauthentication", 26: "ps poll", 27: "rts", 28: "cts",
          29: "ack", 30: "cf end", 31: "cf endack", 32: "data", 33: "data cfack", 34: "data cfpoll", 35: "data cfackpoll", 36: "data null",
          37: "nondata cfack", 38: "nondata cfpoll", 39: "nondata cfackpoll"}


def heard():
    """The networks a scan found."""
    return [F("Interface", "enm", "u11", "interface", values=INTERFACES), F("Address", "macaddr", "r1", "address", width=100),
            F("SSID", "string", "s2", "ssid", width=60)]


def tools():
    quick, short = {"start": 1, "cancel": 2}, {"opt": 1, "width": 55}
    settings = {"autostart": 1, "group": "Wireless"}
    kib = {"postfix": "KiB"}
    return [
        command("WPS Client", "action", (88, 30), pushed, [
            on_radio(WLANS), F("SSID", "string", "s1", "ssid", opt=1), F("MAC Address", "macaddr", "r2", "mac-address", opt=1),
            F("Create Profile", "string", "s3", "profile", opt=1, **{"def": "wps-profile"})], [
            LINE, {"type": "statusbar", "c": [F("", "string", "s64")]}, F("SSID", "string", "s1", opt=1), F("MAC Address", "macaddr", "r2", opt=1),
            LINE, F("Passphrase", "string", "s65", opt=1), F("Authentication", "string", "s66", opt=1), F("Encryption", "string", "s67", opt=1)]),
        command("Setup Repeater", "action", (88, 30), repeater, [
            on_radio(WLANS), F("Address", "macaddr", "rc9", "address", opt=1), F("SSID", "string", "sc8", "ssid", opt=1),
            F("Passphrase", "secret", "scb", "passphrase"), F("Country", "enm", "ucc", "country", values=dynamic(88, 27))],
            [LINE, {"type": "statusbar", "c": [F("", "string", "s64")]}], poll=3, **quick),
        command("Scanner", "query", (88, 6), scan, [on_radio(), F("Background Scan", "bool", "b65", "background")], [
            *heard(), F("Channel", "string", "s16", "channel", width=50), F("Signal Strength", "integer", "u6", "signal", width=40),
            F("Noise Floor", "integer", "u8", width=40), F("Signal To Noise", "integer", "u9", width=40),
            F("Radio Name", "string", "sd", width=90), F("RouterOS Version", "version", "se", width=55),
            F("active", "flag", "bf", "active", hint="A"), F("privacy", "flag", "b7", "privacy", hint="P"),
            *(F(name, "flag", id, hint=letter, **({"band": 1} if name in ("nstreme", "tdma") else {}))
              for name, (id, letter) in list(FACTS.items())[1:]),
            opens("Connect", "Wireless", "Connect", [{"src": "Interface", "dst": "Interface"}, {"dst": "id"}], group="Wireless",
                  autoclose=1, autostart=1, globalbutton=1)], name="Wireless AP", nameval="Address", **quick),
        command("Freq. Usage", "query", (88, 8), usage, [on_radio()], [
            F("Frequency", "number", "u1", "frequency", postfix="MHz", width=100),
            F("Usage", "fixedpoint", "u2", max=1000, scale=10, width=100, **reads("usage")),
            F("Noise Floor", "integer", "u3", "noise-floor", width=50)], **quick),
        command("Alignment", "query", (88, 5), align, [
            on_radio(), opens("Wireless Alignment Settings", "Wireless", "Wireless Alignment Settings", **settings)], [
            F("Address", "macaddr", "r64", "address", width=100), F("SSID", "string", "s65", "ssid", width=60),
            F("Rx Quality", "integer", "u66", **{**short, "width": 45}, **reads("rx-quality")),
            F("Avg. Rx Quality", "integer", "u68", **short, **reads("avg-rx-quality")),
            F("Last Rx", "fixedpoint", "u67", scale=100, **short, **reads("last-rx", 1000)),
            F("Tx Quality", "integer", "u6a", **{**short, "width": 45}, **reads("tx-quality")),
            F("Last Tx", "fixedpoint", "u6b", scale=100, **short, **reads("last-tx", 1000)), F("Correct", "number", "u69", "correct", postfix="%", width=50),
            F("access point", "flag", "b6c", hint="A", read=lambda row: bool(row["kind"])), only("Type", "b6c")],
            iconon="Type", icons={"0": 105, "1": 106}, **quick),
        T("Wireless Alignment Settings", "item", (88, 5), None, [
            F("Frame Size", "number", "u1", "frame-size", min=200, max=1500), F("Active Mode", "bool", "b2", "active-mode"),
            F("Receive All", "bool", "b3", "receive-all"), F("Filter MAC Address", "macaddr", "r5", "filter-mac", write=lower("filter-mac")),
            F("SSID All", "bool", "b6", "ssid-all"), F("Frames per Second", "number", "u7", "frames-per-second", min=1, max=100), LINE,
            F("Audio Monitor", "macaddr", "r4", **fixed("", "OpenROS does not beep with the signal")),
            F("Audio Min", "integer", "u8", **fixed("-100", "OpenROS does not beep with the signal")),
            F("Audio Max", "integer", "u9", **fixed("-20", "OpenROS does not beep with the signal"))], hide=1, **tool("align")),
        command("Wireless Sniffer", "action", (88, 9), capture, [
            on_radio(), opens("Settings", "Wireless", "Wireless Sniffer Settings", **settings)], [
            F("Processed Packets", "number", "u1", "processed"), LINE, F("Memory Size", "bytes", "u5", "memory-size"),
            F("Memory Saved Packets", "number", "u6", "memory-saved"), F("Memory Over Limit Packets", "number", "u7", "memory-over"), LINE,
            F("File Size", "bytes", "u2", "file-size"), F("File Saved Packets", "number", "u3", "file-saved"),
            F("File Overlimit Packets", "number", "u4", "file-over"), LINE, F("Stream Dropped Packets", "number", "u8", "dropped"),
            F("Stream Sent Packets", "number", "u9", "sent"), LINE, F("File Limit", "number", "ua", "file-limit", **kib),
            F("Memory Limit", "number", "ub", "memory-limit", **kib),
            F("Save...", "doit", None, None, [F("File Name", "string", "s6", "file-name", min=1)], cmd=5, **{"global": 1}, ok="Save",
              title="Save Sniffed Packets"),
            opens("Sniffed Packets", "Wireless", "Wireless Sniffed Packets", **settings)], poll=4, **quick),
        T("Wireless Sniffer Settings", "item", (88, 9), None, [
            F("Multiple Channels", "bool", "b1", "multiple-channels"), F("Only Headers", "bool", "b3", "only-headers"),
            F("Receive Errors", "bool", "ba", "receive-errors"),
            F("Channel Time", "interval", "u2", postfix="s", scale=100, read=lambda row: f"{row['channel-time'] / 1000:g}", write=milliseconds), LINE,
            F("Memory Limit", "number", "u4", "memory-limit", **kib), LINE, F("File Name", "string", "s6", "file-name", opt=1),
            F("File Limit", "number", "u7", "file-limit", **kib), LINE, F("Streaming Enabled", "bool", "b8", "streaming-enabled"),
            F("Streaming Server", "ipaddr", "u9", "streaming-server", on="stream"),
            F("Streaming Max. Rate", "number", "ub", "streaming-max-rate", opt=1, on="stream", postfix="p/s"),
            when("stream", ("Streaming Enabled", truth()), live=False)], hide=1, run={5: keep}, **tool("sniffer")),
        T("Wireless Sniffed Packets", "map", (88, 9), None, [
            F("Time", "fixedpoint", "ub", "time", postfix="s", scale=1000, width=60),
            F("Interface", "enm", "u2", "interface", values=INTERFACES, width=45), F("Channel", "string", "sc", "channel", width=60),
            F("Signal Strength", "integer", "u6", "signal", postfix="dBm", width=45), F("Rate", "string", "s5", "rate", width=50),
            F("Dst.", "macaddr", "r8", "dst", width=115), F("Src.", "macaddr", "r7", "src", width=115),
            enum("Type", "u9", width=65, key="kind", **{f"n{n}": name for n, name in FRAMES.items()}), F("crc error", "flag", "b1", "error", hint="E")],
          autorefresh=5000, hide=1, ro=1, rows=captured),
        *snooper(settings, quick)]


# ---- what is on the air ----
CAPABLE = static("ess", "ibss", "cf-pollable", "cf-pollreq", "privacy", "short-preamble", "pbcc", "channel-agility")
EXTRAS = static("nstreme", "fast-frames", "doing-wds", "without-polling", "dynamic-packing-size")
INACTIVE = {"colors": [{"color": "#808080", "on": "inact"}], "hide": 1, "inherit": "snoop", "nameval": "Address", "nonpublic": 1, "ro": 1}


def share(name, id, key=None, **attrs):
    return F(name, "fixedpoint", id, max=1000, postfix="%", scale=10, **attrs, **(reads(key) if key else {}))


def air():
    """Rows of the snooper: one for a frequency, one for a network and one for a station, each with its own fields."""
    ours = {"override": 1}
    networks = [
        only("Parent", "u6f", key="net-parent", **ours), F("Channel", "string", "s8", "channel", **ours),
        F("Address", "macaddr", "r64", "net-address", **ours), F("SSID", "string", "s6e", "ssid", **ours),
        share("Of Freq.", "u71", "of-freq", **ours), share("Of Traf.", "u72", "of-traf", **ours),
        F("Bandwidth", "bitrate", "u74", "bandwidth", **ours),
        F("Stations", "number", "u73", "net-stations", **ours), LINE,
        enum("SSID source", "u6d", *SSID_SOURCES, key="ssid-source"),
        F("Supported Rates", "set", "u6b", "rates", values=ALL_RATES), F("Basic Rates", "set", "u6c", "basic-rates", values=ALL_RATES),
        F("Capabilities", "set", "u6a", "capabilities", values=CAPABLE), tab("Beacon"), F("Beacon Seen", "bool", "b65", "beacon"),
        F("Beacon Hides SSID", "bool", "b76", "hides"), F("Beacon Interval", "number", "u69", "beacon-interval"),
        F("Beacon Rate", "string", "s77", "beacon-rate"), F("Beacon Strength", "integer", "u70", "beacon-signal", postfix="dBm"),
        F("Last Beacon", "interval", "u66", "last-beacon", scale=100), tab("Mikrotik"), F("MT Network", "bool", "b78"),
        F("Info", "set", "u79", values=EXTRAS),
        F("Name", "string", "s7a"), F("MRU", "number", "u7c", opt=1), enum("Framing Mode", "u7d", *FRAMING),
        F("Active", "bool", "b75", "net-active", nonpublic=1), when("inact", ("Active", truth(0)), live=False)]
    stations = [
        only("Parent", "uc9", key="sta-parent", **ours), F("Channel", "string", "s8", "channel", **ours),
        F("Address", "macaddr", "rc8", "sta-address", **ours), F("SSID", "string", "s6e", "ssid", **ours),
        F("Signal", "integer", "ucd", **ours, **reads("signal")), share("Of Freq.", "uce", "of-freq", **ours),
        share("Of Traf.", "ucf", "of-traf", **ours), F("Bandwidth", "bitrate", "ud0", "bandwidth", **ours), LINE, F("Network", "macaddr", "r64", "sta-network", opt=1),
        enum("Frequency Source", "ucc", "seen frame on freq.", "network on freq.", read=lambda row: "seen frame on freq."),
        enum("Network Source", "uca", "none", "seen data frame", "seen successful auth.", "seen successful assoc.", "forms network",
             key="source"),
        F("Seen WEP", "bool", "bdf", "wep"), F("Rates", "set", "ud7", "rates", values=ALL_RATES), F("Capabilities", "set", "ud8", values=CAPABLE),
        F("Assoc. Cap.", "set", "udd", "capabilities", values=CAPABLE), F("Assoc. Id", "number", "ude", "number"), LINE,
        F("Last Seen", "interval", "ue0", "last-seen", scale=100),
        tab("Mikrotik"), F("MT Station", "bool", "bd2"), F("Info", "set", "ud3", values=EXTRAS), F("Assoc. Info", "set", "ue1", values=EXTRAS),
        F("Name", "string", "sd4"), F("RouterOS Version", "version", "sd5"), F("MRU", "number", "ud6", opt=1), LINE,
        F("AP Tx. Limit", "number", "ud9", opt=1), F("Client Tx. Limit", "number", "uda", opt=1), LINE, enum("Framing Mode", "udb", *FRAMING),
        F("Framing Limit", "number", "udc", opt=1), F("access point", "flag", "uca", hint="N", val=4),
        F("Active", "bool", "bd1", "sta-active", nonpublic=1), when("inact", ("Active", truth(0)), live=False)]
    return networks, stations


def about(kind, nodes):
    """Fields that only rows of one kind have."""
    def only_there(node):
        read = node.get("_read") or (lambda row: row.get(node["_key"]))
        return {**node, "_read": lambda row: read(row) if row["kind"] == kind else None}
    everywhere = "kind", "channel"
    return [only_there(node) if "_read" in node or "_key" in node and node["_key"] not in everywhere else node for node in nodes]


def snooper(settings, quick):
    networks, stations = air()
    kinds = {"freq": (11,), "net": (12,), "sta": (13,), "freq,net": (11, 12), "net,sta": (12, 13)}
    shown = {"freq": "frequencies", "net": "networks", "sta": "stations", "freq,net": "frequencies,networks", "net,sta": "networks,stations"}
    below = {"on": "net,sta"}
    page = command("Wireless Snooper", "query", (88, 10), snoop, [
        on_radio(), opens("Settings", "Wireless", "Wireless Snooper Settings", **settings)], [
        tab("General"), only("Type", "u2711", width=50, key="kind"), only("Parent", "uffffffff", **{"def": forms.NONE}),
        F("Channel", "string", "s8", "channel", width=70), F("Address", "macaddr", "rffffffff", width=105, **below),
        F("SSID", "string", "sffffffff", width=65, **below), F("Signal", "integer", "uffffffff", width=60, on="sta"), LINE,
        share("Of Freq.", "u3", "of-freq", width=80), share("Of Traf.", "uffffffff", width=80, **below),
        F("Bandwidth", "bitrate", "u6", "bandwidth", width=70), F("Networks", "number", "u4", "networks", width=35, on="freq"),
        F("Stations", "number", "u5", "stations", width=35, on="freq,net"),
        {"type": "filter", "conds": [{"name": name, "on": on} for on, name in shown.items()]},
        *(when(name, ("Type", number(*types)), live=False, hide=1) for name, types in kinds.items())],
        generic="snoop", refreshfilter=65541, treeon="Parent", typeon="Type", **quick)
    # A row carries the fields of its own kind, so the answer knows the fields of all three.
    page["_all"] = {**page, "c": [*about(11, page["c"]), *about(12, networks), *about(13, stations)]}
    return [page,
            untitled("Wireless Frequency", [], icons={"0": 108}, hide=1, inherit="snoop", nonpublic=1, ro=1, typevalue=11),
            untitled("Wireless Network", networks, icons={"0": 107}, typevalue=12, **INACTIVE),
            untitled("Wireless Station", stations, iconon="Network Source", icons={str(n): 106 if n == 4 else 105 for n in range(5)},
                     typevalue=13, **INACTIVE),
            T("Wireless Snooper Settings", "item", (88, 10), SNOOPER + "-settings", [
                F("Multiple Channels", "bool", "b1", "multiple-channels"),
                F("Channel Time", "number", "u2", postfix="ms", scale=10, read=lambda row: row["channel-time"] // 10,
                  write=lambda new, attrs: attrs.__setitem__("channel-time", new and str(int(new) * 10))), LINE,
                F("Receive Errors", "bool", "b3", "receive-errors")], hide=1)]


def untitled(name, fields, **attrs):
    page = T("", "map", None, None, fields, name=name, **attrs)
    del page["title"]
    return page


def snoop(task):
    """How much of the air each frequency, network and station uses. A radio that is not in service visits every channel."""
    name, set_ = selected(task), printed(SNOOPER + "-settings")[0]
    task.page, air, known, errors = task.page["_all"], monitor.Air(), {}, {}

    def show(mark, values):
        known.setdefault(mark, len(known) + 1)
        task.row(values, known[mark])

    def used(row):
        return {"of-freq": row["of-time"], "of-traf": row["of-traffic"], "bandwidth": str(row["bandwidth"])}

    def told(row):
        names = [RATES_BY_SPEED[rate] for rate in row.get("rates", ()) if rate in RATES_BY_SPEED]
        basic = [RATES_BY_SPEED[rate] for rate in row.get("basic-rates", ()) if rate in RATES_BY_SPEED]
        able = row.get("capabilities")
        return {"rates": ",".join(names) or None, "basic-rates": ",".join(basic) or None, "capabilities": words(able, CAPABLE)}
    with monitor.listen(name, set_["receive-errors"]) as radio:
        while not task.stopped.is_set():
            end = time.monotonic() + (set_["channel-time"] / 1000 if set_["multiple-channels"] and radio.channels else 1)
            while (left := end - time.monotonic()) > 0 and not task.stopped.is_set():
                for frame in radio.frames(min(.2, left)):
                    if not frame.bad or set_["receive-errors"]:
                        air.add(frame)
            now = time.time()
            air.channels.setdefault(radio.frequency, {"first": now, "last": now, "frames": 0, "airtime": 0, "bits": 0})
            air.shares()
            here = radio.frequency
            for mhz in [here] if radio.channels else list(air.channels):
                row = air.channels[mhz]
                members = [(mark, item) for mark, item in air.stations.items() if mark[0] == mhz]
                homes = [(mark, item) for mark, item in air.networks.items() if mark[0] == mhz]
                channel = str(mhz)
                show(mhz, {"kind": 11, "channel": channel, **used(row), "networks": len(homes), "stations": len(members)})
                for (_, address), item in homes:
                    inside = sum(station.get("network") == address for _, station in members)
                    show((mhz, address), {
                        "kind": 12, "net-parent": known[mhz], "channel": channel, "net-address": address, "ssid": item.get("ssid"),
                        **used(item), "net-stations": inside, **told(item), "ssid-source": SSID_SOURCES[item.get("source", 0)],
                        "beacon": "beacon" in item, "hides": item.get("hides"), "beacon-interval": item.get("interval"),
                        "beacon-rate": item.get("beacon-rate") and f"{item['beacon-rate']:g}Mbps", "beacon-signal": item.get("beacon-signal"),
                        "last-beacon": item.get("beacon") and f"{now - item['beacon']:.2f}", "net-active": now - item["last"] < 10})
                for (_, address), item in members:
                    home = item.get("network")
                    show((mhz, home, address, 0), {
                        "kind": 13, "sta-parent": known.get((mhz, home), known[mhz]), "channel": channel, "sta-address": address,
                        "ssid": air.networks.get((mhz, home), {}).get("ssid"), "signal": item.get("signal"), **used(item), "sta-network": home,
                        "source": item["source"], "wep": item.get("wep", False), **told(item), "number": item.get("number"),
                        "last-seen": f"{now - item['last']:.2f}", "sta-active": now - item["last"] < 10})
            if set_["multiple-channels"] and radio.channels:
                radio.move()


def sixty():
    channels = {f"n{mhz}": str(mhz) for mhz in (58320, 60480, 62640, 64800, 66000, 66960)}
    regions = {"no region set": "", "usa": "US", "canada": "CA", "japan": "JP", "australia": "AU", "china": "CN"}

    def region(new, attrs):
        wanted = next((code for label, code in regions.items() if forms.slug(label) == new), None)
        if new and wanted is None:
            raise ValueError("Choose a single country. OpenROS uses the radio rules of one country")
        attrs["region"] = wanted or ""

    def mode(new, attrs):
        attrs["mode"] = {"ap-bridge": "ap", "bridge": "ap", "station-bridge": "station"}.get(new, new)

    def frequency(new, attrs):
        if new == "auto":
            raise ValueError("Choose a frequency. OpenROS does not search for a free channel by itself")
        attrs["frequency"] = new

    def about(row, **attrs):
        return {"read": lambda found: found.get(row) if found.get("connected") else None, **attrs}
    general = [tab("General", combine=1), LINE]
    level = [F("Signal", "multinumber", "Uc2e", None, [F("", "number")], **READ), F("MCS", "multinumber", "Uc2d", "mcs", [F("", "number")], **READ),
             F("PHY Rate", "multibignumber", "Qc32", None, [F("", "bigbitrate")], **READ),
             F("RSSI", "multinumber", "Uc34", None, [F("", "integer", postfix="dB")], **READ, **reads("rssi"))]
    sectors = [F("TX Sector", "multinumber", "Uc2f", None, [F("", "number")], **READ),
               F("TX Sector Info", "multistring", "Sc30", None, [F("", "string")], **READ)]
    distance = F("Distance", "multinumber", "Uc33", None, [F("", "fixedpoint", postfix="m", scale=100)], **READ)
    connected = [F("Connected", "bool", "bc1c", "connected", ro=1), value("number", "uc21", "Frequency", "frequency"),
                 value("macaddr", "rc1d", "Remote MAC", **about("remote-mac"))]
    boards = {"type": "or", "pred": [{"type": "board", "re": 1, "value": f".*60{kind}.*"} for kind in ("ad", "ay")]}
    radio = T("W60G", "map", None, W60G, [
        *general, *mtu(limit=7882), F("MAC Address", "macaddr", "r3e9", "mac-address", width=105,
                                     write=never("A radio on OpenROS always uses the address from its factory")), ARP, ARP_TIME,
        tab("Wireless"), enum("Mode", "u7d0", n0="ap bridge", n1="station bridge", n3="bridge", write=mode,
                              read=lambda row: {"ap": "ap bridge", "station": "station bridge"}.get(row.get("mode"))),
        enum("Frequency", "u7d2", n0="auto", **channels, on="master", postfix="MHz", key="frequency", write=frequency),
        F("SSID", "string", "s7d1", "ssid"), F("Password", "secret", "s7d5"),
        enum("Region", "u7f8", **{f"n{n}": name for n, name in enumerate(
            ("no region set", "usa", "canada", "asia", "eu", "japan", "australia", "china"))}, write=region,
             read=lambda row: next((label for label, code in regions.items() if code == (row.get("region") or "")), None)), LINE,
        F("Scan List", "multinumber", "U7f3", "scan-list", [F("", "enm", values=static(**channels))], on="notmaster", optid="b7f2"),
        F("Put Stations In Bridge", "enm", "u7df", "put-stations-in-bridge", values=BRIDGES, opt=1, on="master"),
        F("Isolate Stations", "bool", "b7e1", "isolate-stations", on="master"), tab("Status", combine=1), *connected, LINE,
        *level, LINE, *sectors, F("RX Sector", "multinumber", "Uc31", None, [F("", "number")], **READ), distance,
        show("Scan...", "W60G Scanner"), show("Align...", "Align"), when("master", ("Mode", number(0, 3))),
        when("notmaster", ("Mode", not_number(0, 3)))], inherit="iface", nonaddable=1, pred=boards, typevalue=62, ident="interface")
    shown = [{key: value_ for key, value_ in node.items() if key not in ("opt", "ro")} for node in (*connected, LINE, *level)]
    plain = [{key: value_ for key, value_ in node.items() if key not in ("opt", "ro")} for node in (*sectors, distance)]
    aim = command("Align", "action", (88, 29), aligned, [on_radio(SIXTY)], [
        *shown, F("10s Avg. RSSI", "multinumber", "Uc38", None, [F("", "fixedpoint", postfix="dB", scale=10)]), LINE, *plain[:2],
        F("TX Packet Error Rate", "number", "uc36", postfix="%"), plain[2]], start=1001, poll=65537, cancel=1002, autorefresh=100)
    finder = command("W60G Scanner", "query", (88, 33), scan, [on_radio(SIXTY)], [
        *heard(), F("Channel", "string", "s16", "frequency", postfix="MHz", width=50), F("Signal", "integer", "u6", "signal", width=40),
        F("routeros network", "flag", "ba", hint="R")], start=1, cancel=2, name="Wireless Master", hide=1, nameval="Address", nonpublic=1)
    parent = default(forms.NONE, "parent", BRIDGES)
    station = T("W60G Station", "map", None, None, [
        *general, mtu()[0], F("MAC Address", "macaddr", "r3e9", width=105), ARP, ARP_TIME, LINE,
        F("Put In Bridge", "enm", "u7df", values=parent, opt=1), tab("Status", combine=1), F("Connected", "bool", "bc1c", ro=1),
        value("macaddr", "rc1d", "Remote MAC"), LINE, value("number", "uc20", "Signal"), value("number", "uc1e", "MCS")],
        inherit="iface", typevalue=64, rows=list,
        change=never("A 60 GHz access point of OpenROS serves its stations itself. They have no interface of their own"))
    return [radio, aim, finder, station]


def aligned(task):
    name = task.attrs.get("interface")
    while True:
        row = next((row for row in printed(W60G) if row["name"] == name), None)
        if row is None:
            raise ValueError("Select a 60 GHz interface")
        task.answer = row
        if task.wait(1):
            return


def nstreme():
    def remap(master):
        return {"type": "remapenum", "path": [20, 0], "master": master, "values": BAND_LIST}
    dual = dynamic(20, 0, pred=slot("caps", bits(4096, 4096)))
    fields = [NO_MAC, tab("Nstreme Dual"), F("Tx Radio", "enm", "u7d1", values=dual), F("Rx Radio", "enm", "u7d2", values=dual),
              F("Remote MAC", "macaddr", "r7d7"), LINE]
    for way, band, width, mhz, more in (("Tx", "u7e2", "u7e3", "u7d4", {"postfix": "MHz"}), ("Rx", "u7e4", "u7e5", "u7d6", {})):
        fields += [F(way + " Band", "enm", band, values=remap(way + " Radio"), sortbyvalue=1, **{"def": 3}),
                   F(way + " Channel Width", "enm", width, values=WIDTH_NAMES), F(way + " Frequency", "number", mhz, **more, **{"def": 5180}), LINE]
    fields += [F("Disable CSMA", "bool", "b7dd"), enum("Framer Policy", "u7d9", "none", "best fit", "exact size"),
               F("Framer Limit", "number", "u7da", min=100, max=4000, **{"def": 2560}), tab("Data Rates"),
               F("Rates B", "set", "u7dc", values=RATES_B, columns=4, **{"def": 15}),
               F("Rates A/G", "set", "u7db", values=static(**{f"n{n}": RATES[n] for n in range(8, 16)}), columns=4, **{"def": 65280}),
               F("HT", "deck", selon="Tx Band", panes=[{"vals": [6, 7, 4, 5], "c": [
                   F("HT Rates", "set", "u7de", values=static(*"12345678"), columns=4, **{"def": 255}), LINE,
                   enum("HT Guard Interval", "u7df", "", "long", "short", "both", **{"def": 1}),
                   enum("HT Channel Width", "u7e0", "", "20MHz", "40MHz", "20/40MHz", **{"def": 1}),
                   enum("HT Streams", "u7e1", "", "single", "double", "both", **{"def": 1})]}]),
               tab("Status", combine=1), F("Rx Signal Strength", "integer", "u1", opt=1, **DBM),
               F("Tx Signal Strength", "integer", "u5", opt=1, **DBM), LINE, F("Rx Rate", "string", "s2", ro=1), F("Tx Rate", "string", "s3", ro=1),
               LINE]
    counted = ("Packets (Tx/Rx", "Bytes (Tx/Rx", "Frames (Tx/Rx", "Frame Bytes (Tx/Rx)", "Hw. Frames (Tx/Rx)", "Hw. Frame Bytes (Tx/Rx)")
    fields += [both(name, F("", "number", f"u{10 + n:x}"), F("", "number", f"u{16 + n:x}"), ro=1) for n, name in enumerate(counted)]
    fields += [LINE, *(F(name, "number", id, ro=1) for name, id in (("Tx Retries Timeout", "u16"), ("Tx Retries Lost", "u17"),
                                                                 ("Rx Bad Seqs", "u18"), ("Rx Duplicates", "u19"))),
               LINE, F("Connected", "bool", "b4", ro=1), F("Reset Counters", "doit", cmd=1, path=[88, 7])]
    return T("Nstreme Dual", "map", None, None, fields, name="Interface", inherit="wlan", icons={"0": 82}, prefix="nstreme", typevalue=38,
             rows=list, change=never("Nstreme is a protocol of MikroTik radios, and Linux does not have it"))


# ---- lists ----
ANY_LEVEL = "4294967176-120"


def level(key):
    """A range of signal strengths. The whole range means that the level does not matter."""
    def write(new, attrs):
        first, last = ((int(edge) + 0x80000000) % 0x100000000 - 0x80000000 for edge in (new.split("-") * 2)[:2]) if new else (-120, 120)
        attrs[key] = "" if (first, last) == (-120, 120) else f"{first}..{last}"

    def read(row):
        found = re.fullmatch(r"(-?\d+)\.\.(-?\d+)", str(row.get(key, "")))
        return "-".join(str(int(edge) % 0x100000000) for edge in found.groups()) if found else ANY_LEVEL
    return {"read": read, "write": write}


def levels(name, id, high, key, **attrs):
    return F(name, "integerrange", id, idhigh=high, low=4294967176, high=120, deflow=4294967176, defhigh=120, width=60, **level(key), **attrs)


LATE = {"key": "allow-signal-out-of-range", "write": grace, "values": static("always"), "def": 10}


def cipher(name, id, secret, **attrs):
    kinds = static("none", "40bit wep", "104 bit wep", "aes-ccm", "tkip")
    return F(name, "tuple", None, None, [F("", "enm", id, values=kinds), F("", "secret", secret, cols=10)], sep=" 0x", separate=1, **attrs)


def access_list():
    rate = {"opt": 1}
    vlan = default(forms.NONE, "default", static(**TAGS))
    return T("Access List", "map", (88, 2), RULES, [
        F("MAC Address", "macaddr", "r1", "mac-address", opt=1, width=115),
        F("Interface", "enm", "u4", width=100, values=default(0, "any", pair(RADIOS, dynamic(20, 90))),
          read=lambda row: "any" if row.get("interface") == "all" else row.get("interface"),
          write=lambda new, attrs: attrs.__setitem__("interface", "all" if new in ("", "any") else new)),
        levels("Signal Strength Range", "uf", "u10", "signal-range"), F("Allow Signal Out Of Range", "interval", "u14", **LATE), LINE,
        F("AP Tx Limit", "unit", "u8", **limit("ap-tx-limit"), **rate), F("Client Tx Limit", "unit", "u9", **limit("client-tx-limit"), **rate), LINE,
        F("Authentication", "bool", "b2", "authentication", width=100, **{"def": 1}),
        F("Forwarding", "bool", "b3", "forwarding", width=80, **{"def": 1}, read=lambda row: row.get("forwarding", True) is not False), LINE,
        F("VLAN Mode", "enm", "u12", values=vlan), F("VLAN ID", "number", "u13", min=1, max=4095), LINE,
        cipher("Private Key", "u7", "s5"), F("Private Pre Shared Key", "secret", "sa", "private-pre-shared-key"), F("Management Protection Key", "secret", "s11"),
        times("uc", "ud", "ub", "be"), ENABLE, REMARK], name="AP Access Rule", nameval="MAC Address", ordered=1, icons={"0": 64},
        change=timed(in_range("signal-range", station_rule)))


def times(start, end, days, flag=None):
    return F("Time", "group", flag, None, [
        F("Time", "tuple", None, None, [F("", "interval", start, max=86399), F("", "interval", end, max=86400, **{"def": 86400})], sep="-",
          separate=1, read=lambda row: clock(row) or "0s-1d", write=lambda new, attrs: attrs.__setitem__("clock", new)),
        F("Days", "set", days, small=1, values=static(**{f"n{n}": day for n, day in enumerate(("sun", "mon", "tue", "wed", "thu", "fri", "sat"))}),
          read=lambda row: weekdays(row) or "sun,mon,tue,wed,thu,fri,sat",
          write=lambda new, attrs: attrs.__setitem__("weekdays", new), **{"def": 127})])


def station_rule(verb, attrs, row):
    """The window always says whether a station may reach others. A rule for one station has no such setting."""
    kept = {**(row or {}), **attrs}
    if kept.get("mac-address") and str(kept.get("forwarding")).lower() == "true":
        attrs = {**attrs, "forwarding": ""} if row else {key: found for key, found in attrs.items() if key != "forwarding"}
    return ordered(RULES, interface="all", authentication="yes")(verb, attrs, row)


def ordered(menu, **defaults):
    """The rules are kept in the WiFi window's table, and only that one can move them."""
    change = saves(menu, **defaults)
    return lambda verb, attrs, row: (saves("interface/wifi/access-list") if verb == "move" else change)(verb, attrs, row)


KEYS = {"WPA PSK": "wpa-psk", "WPA2 PSK": "wpa2-psk", "WPA EAP": "wpa-eap", "WPA2 EAP": "wpa2-eap"}


def spans(row, key):
    found = number_in(row, key)
    return found and f"{found}ms" if "ms" in str(row.get(key)) else found and f"{found}s"


def rate_of(row, key):
    found = re.match(r"([\d.]+ [KMG]?)Bit/s", text(row.get(key)))
    return found and found[1].replace(" ", "") + "bps"


def again(request, reply, row):
    """Reset ends the connection, so the station has to register again. Its counters start over with that."""
    if row is None:
        raise ValueError("Select a station")
    forget("remove", {}, row)


def end(name, part):
    """One end of a pair of levels. Not every radio tells how strong the other side hears it."""
    key = "tx-rx-signal-strength" + name.strip().lower().replace("ch", "-ch")

    def read(row):
        pair_ = str(row.get(key) or "").split(",")
        return pair_[part] if len(pair_) == 2 else number_in(row, "signal") if part and not name else None
    return {"read": read}


def registration():
    encrypted = static("none", "40bit wep", "104 bit wep", "aes-ccm", "tkip")
    dbm = {"postfix": "dBm", "ro": 1}
    per_chain = (("", "u28", "u7", {"width": 80}), (" Ch0", "u58", "u55", {"opt": 1}), (" Ch1", "u59", "u56", {"opt": 1}),
                 (" Ch2", "u5a", "u57", {"opt": 1}), (" Ch3", "u79", "u78", {"opt": 1}))
    counters = []
    for n, (what, key) in enumerate((("Packets", "tx-rx-packets"), ("Bytes", "tx-rx-bytes"), ("Frames", None), ("Frame Bytes", None),
                                     ("Hw. Frames", None), ("Hw. Frame Bytes", None))):
        kind = "bigbytes" if n % 2 else "bigdecimal"
        counters += [*([LINE] if n in (2, 4) else []),
                     F("Tx/Rx " + what, "tuple", None, key, [F("", kind, f"q{0x96 + n:x}"), F("", kind, f"q{0xA0 + n:x}")], opt=1)]
    return T("Registration", "map", (88, 1), STATIONS, [
        tab("General"), F("Radio Name", "string", "s21", width=80), F("MAC Address", "macaddr", "r1", "mac-address", width=115),
        F("Interface", "enm", "u2", "interface", values=INTERFACES, width=65),
        F("Host Name", "lookup", path=[23, 1], src="MAC Address", dst="Active MAC Address", val="Active Host Name", width=120),
        F("Uptime", "interval", "ua", width=60, read=lambda row: spans(row, "uptime")), value("number", "ue", "Distance", postfix="km"),
        value("version", "s22", "RouterOS Version"), LINE, value("unit", "u4b", "AP Tx Limit"), value("unit", "u4c", "Client Tx Limit"), LINE,
        value("ipaddr", "u29", "Last IP"), LINE, F("AP", "bool", "b6e", width=45), F("WDS", "bool", "b6f", "wds", width=25),
        value("bool", "b70", "Compression"), F("WMM Enabled", "bool", "b54", "wmm-enabled"),
        tab("802.1x"), value("bool", "b53", "802.1x Port Enabled", "authorized"),
        F("Authentication Type", "enm", "u50", "authentication-type", values=static("WPA PSK", "WPA2 PSK", "WPA EAP", "WPA2 EAP"),
          **READ, **{"def": forms.NONE}), value("string", "saa", "EAP Identity"),
        F("Encryption", "enm", "u51", "encryption", values=encrypted, opt=1), value("enm", "u52", "Group Encryption", "group-encryption", values=encrypted),
        tab("Signal"), F("Last Activity", "fixedpoint", "uc", postfix="s", scale=1000, width=65, **reads("last-activity", 1000)),
        *(F("Tx/Rx Signal Strength" + name, "tuple", None, None, [value("integer", tx, **end(name, 0)), value("integer", rx, **end(name, 1))],
            **dbm, **attrs) for name, tx, rx, attrs in per_chain),
        value("integer", "u4e", "Signal To Noise", "signal-to-noise", postfix="dB"), quality("Tx/Rx CCQ", "u46", "u47"),
        value("number", "u4d", "P Throughput", postfix="kbps", **reads("p-throughput")),
        F("Signal Strengths", "numbertable", "U4a", None, [
            F("Strength", "fixedpoint", "u1", max=100, offset=100, width=forms.NONE), F("Rate", "enm", "u0", values=ALL_RATES, sortbyvalue=1, width=45),
            F("Strength", "columnalias", width=120), F("Last Measured", "interval", "u2", scale=100, width=80)]),
        tab("Nstreme"), enum("Framing Mode", "u2a", *FRAMING), value("number", "u2b", "Framing Limit"), value("number", "u48", "Framing Current Size"),
        value("bool", "b1f", "Nstreme"), tab("NV2"), value("integer", "u64", "TDMA Timing Offset", **{"def": 2147483648}),
        value("number", "u65", "TDMA Tx Size"), value("number", "u66", "TDMA Rx Size"), tab("Statistics"),
        F("Tx Rate", "string", "s9", ro=1, width=65, read=lambda row: rate_of(row, "tx-rate")),
        F("Rx Rate", "string", "s8", ro=1, width=65, read=lambda row: rate_of(row, "rx-rate")), *counters, REMARK,
        F("Reset", "doit", cmd=1, icon=100), *follow()], name="AP Client", nameval="MAC Address", autorefresh=1000, icons={"0": 64},
        refreshfilter=2, removable=1, ro=1, run={1: again}, change=forget)


def follow():
    """Other windows a station can be opened in."""
    mac = [{"src": "MAC Address", "dst": "MAC Address"}, {"src": "Interface", "dst": "Interface"}]
    tool = {"group": "Tools", "autostart": 1}

    def kind(n):
        return {"conv": "put", "dst": "Type", "val": n}
    return [*(opens("Copy to " + page, "Wireless", page, mac, group="Wireless", autostart=1) for page in ("Access List", "Connect List")),
            opens("Ping", "Ping", "Ping", [{"src": "Last IP", "dst": "Ping To"}], **tool),
            opens("MAC Ping", "Ping", "Ping", [{"src": "MAC Address", "dst": "Ping To"}], **tool),
            opens("Telnet", "Telnet", "Telnet", [kind(1), {"src": "Last IP", "dst": "Address"}], **tool),
            opens("MAC Telnet", "Telnet", "Telnet", [kind(3), mac[0]], **tool),
            opens("Torch", "Torch", "Torch", [mac[1], {"conv": "u32_network", "src": "Last IP", "dst": "Src. Address"},
                                              {"bool": 1, "conv": "put", "dst": "MAC Protocol ", "val": 0}], **tool)]


def spoken(new, attrs):
    if new not in ("", "any", "802.11"):
        raise ValueError("Linux has no Nstreme and no NV2")


def connect_list():
    def wanted(new, attrs):
        if new == "false":
            raise ValueError("OpenROS connects only to the networks on this list, so a network needs no rule to stay away from it")
    return T("Connect List", "map", (88, 15), CONNECT, [
        F("Interface", "enm", "u2", "interface", values=RADIOS, width=100), F("MAC Address", "macaddr", "r3", "mac-address", opt=1, width=115),
        F("Connect", "bool", "b1", width=45, read=lambda row: True, write=wanted, **{"def": 1}), LINE,
        F("SSID", "string", "s4", "ssid", opt=1), F("Area Prefix", "string", "s7", opt=1, width=60), LINE,
        levels("Signal Strength Range", "u5", "u8", "signal-strength-range"), F("Allow Signal Out Of Range", "interval", "u1e", **LATE),
        F("Wireless Protocol", "enm", "u9", values=static(*PROTOCOLS), read=lambda row: "802.11", write=spoken),
        F("Security Profile", "enm", "u6", "security-profile", values=default(forms.NONE, "none", SECURITY_PROFILES), width=60,
          **{"def": forms.NONE}), ENABLE, REMARK], name="Station Connect Rule", nameval="MAC Address", ordered=1, icons={"0": 64},
        change=in_range("signal-strength-range", connecting))


def connecting(verb, attrs, row):
    if verb == "move":
        raise ValueError("The order of this list does not matter. A radio has one entry in use")
    return saves(CONNECT)(verb, attrs, row) if attrs or verb != "set" else None


# ---- profiles ----
RADIUS_MAC = "The login of a station by its address is an access rule with the action query radius in the WiFi window"
INTERIM = "The time between two reports to a RADIUS server is set in an AAA profile of the WiFi window"


def security_profiles():
    dyn, eap, static_, inner = {"on": "dyn"}, {"on": "eap"}, {"on": "static"}, {"on": "mschapv2"}
    aes = {**fixed("aes-ccm", "OpenROS access points encrypt with CCMP"), "values": static(n3="aes ccm", n4="tkip"), "width": 80, "def": 8}
    methods = static(n13="EAP-TLS", n21="EAP TTLS MSCHAPv2", n25="PEAP", n4294967295="passthrough")
    names = {"eap-tls": "eap-tls", "eap-ttls": "eap-ttls-mschapv2", "eap-peap": "peap"}
    formats = [sep.join("X" * size for _ in range(12 // size)) for sep, size in ((":", 2), (":", 4), (":", 6), ("-", 2), ("-", 6), ("", 12), (" ", 2))]

    def mode(new, attrs):
        if new.startswith("static"):
            raise ValueError("Static keys are WEP, which is broken. Use dynamic keys, which are WPA2 and WPA3")
        attrs["open"] = new == "none"

    def method(new, attrs):
        attrs["eap-methods"] = {label: word for word, label in names.items()}.get(new, "" if new == "passthrough" else new)

    def checked(new, attrs):
        if new not in ("", "verify-certificate", "no-certificates"):
            raise ValueError("OpenROS always verifies the certificate of the server")

    def own(new, attrs):
        attrs["tls-certificate"] = "" if new == "none" else new
    keys = [cipher(f"Key {n}", f"u{7 + n:x}", f"s{0xB + n:x}", compact=1, right=1, **static_) for n in range(4)]
    return T("Security Profiles", "map", (88, 14), PROFILES, [
        tab("General"), F("Name", "string", "s2", "name", min=1, width=75),
        F("Mode", "enm", "u3", values=static("none", "static keys optional", "static keys required", "dynamic keys"), width=80,
          read=lambda row: "none" if row.get("mode") == "none" else "dynamic keys", write=mode, **{"def": 3}),
        F("Authentication Types", "set", "u14", "authentication-types", values=static(*KEYS), width=80, read=older_suites, **dyn, **{"def": 3}),
        F("Unicast Ciphers", "set", "u6", **aes, **dyn), F("Group Ciphers", "set", "u5", **aes, **dyn), LINE,
        F("WPA Pre-Shared Key", "secret", "s4", min=8, max=64, width=100, on="wpa"),
        F("WPA2 Pre-Shared Key", "secret", "s15", "passphrase", min=8, max=64, width=100, on="wpa2"), LINE,
        F("Supplicant Identity", "string", "s1e", "supplicant-identity", **eap), LINE,
        F("Group Key Update", "interval", "u13", "group-key-update", min=30, max=86400, **dyn, **whole("group-key-update"), **{"def": 300}), LINE,
        F("Management Protection", "enm", "u20", "management-protection", values=static("allowed", "required", "disabled"),
          read=lambda row: row.get("management-protection") or "disabled"),
        F("Management Protection Key", "secret", "s21", on="mgmtprot"), LINE, F("Disable PMKID", "bool", "b25", "disable-pmkid", read=lambda row: row.get("disable-pmkid") or "no"),
        tab("RADIUS"), F("MAC Authentication", "bool", "b12", **refused("no", RADIUS_MAC)),
        F("MAC Accounting", "bool", "b19", **refused("no", RADIUS_MAC)), F("EAP Accounting", "bool", "b1a", "eap-accounting", read=lambda row: row.get("eap-accounting") or "no"),
        F("Interim Update", "interval", "u1b", **refused("0s", INTERIM)),
        F("MAC Format", "enm", "u1c", values=static(*formats, *(word.lower() for word in formats)), **refused(formats[0], RADIUS_MAC)),
        F("MAC Mode", "enm", "u1d", values=static("as username", "as username and password"), **refused("as username", RADIUS_MAC)),
        F("Called ID Format", "enm", "u24", values=static(n0="mac:ssid", n1="mac", n2="ssid"), **refused("mac:ssid", RADIUS_MAC)), LINE,
        F("MAC Caching Time", "interval", "u1f", values=static("disabled"), **refused("disabled", RADIUS_MAC)), tab("EAP"),
        F("EAP Methods", "multinumber", "U16", None, [F("", "enm", values=methods, **{"def": forms.NONE})], defsize=1, **eap,
          read=lambda row: names.get(row.get("eap-methods"), "passthrough"), write=method),
        F("TLS Mode", "enm", "u17", values=static("verify certificate", "dont verify certificate", "no certificates", "verify certificate with crl"),
          read=lambda row: row.get("tls-mode") or "no certificates", write=checked, **eap, **{"def": 2}),
        F("TLS Certificate", "enm", "u18", values=default(forms.NONE, "none", OWN_CERTIFICATES),
          read=lambda row: row.get("tls-certificate") or "none", write=own, **eap, **{"def": forms.NONE}), dict(LINE, **eap),
        F("MSCHAPv2 Username", "string", "s22", "anonymous-identity", **inner), F("MSCHAPv2 Password", "secret", "s23", "eap-password", **inner),
        tab("Static Keys"), *keys, F("Transmit Key", "enm", "uf", values=static(*(f"key {n}" for n in range(4))), **static_,
                                     **refused("key 0", "Static keys are WEP, which is broken")), LINE,
        cipher("St. Private Key", "u10", "s11", compact=1, **static_), {"type": "preset"}, REMARK, *key_conditions()],
        name="Security Profile", nameval="Name", prefix="profile", change=keep_suites)


def key_conditions():
    mode, kinds = ("Mode", number(3)), "Authentication Types"
    enterprise = (kinds, isnot(bits(12, 0)))
    tunnel = {"type": "or", "pred": [{"type": "numarrayany", "value": n} for n in (21, 25)]}
    tests = {"static": [("Mode", number(1, 2))], "dyn": [mode], "wpa": [mode, (kinds, bits(1, 1))], "wpa2": [mode, (kinds, bits(2, 2))],
             "eap": [mode, enterprise], "mschapv2": [mode, enterprise, ("EAP Methods", tunnel)],
             "mgmtprot": [("Management Protection", number(0, 1))]}
    return [when(name, *found, live=False) for name, found in tests.items()]


def older_suites(row):
    """This window has no words for the key methods of WPA3."""
    return ",".join(word for word in str(row.get("authentication-types", "")).split(",") if word in KEYS.values()) or None


def suites_for(attrs, row):
    chosen_ = [word for word in attrs["authentication-types"].split(",") if word]
    if row is None and chosen_ == ["wpa-psk", "wpa2-psk"]:
        # The client selects both in a new form.
        chosen_ = ["wpa2-psk"]
    if any(word in chosen_ for word in ("wpa-psk", "wpa-eap")):
        raise ValueError("OpenROS does not offer the first WPA, which is broken. Use WPA2")
    kept = [word for word in str((row or {}).get("authentication-types", "")).split(",") if word and word not in KEYS.values()]
    return {**attrs, "authentication-types": ",".join([*chosen_, *(kept if chosen_ else [])])}


def keep_suites(verb, attrs, row):
    """This window has no word for WPA3. A profile that uses it keeps it when the rest of the choice stays the same."""
    attrs = dict(attrs)
    if attrs.pop("open", False):
        attrs = {**attrs, "authentication-types": "", "passphrase": ""} if row else {
            key: found for key, found in attrs.items() if key not in ("authentication-types", "passphrase")}
    elif "authentication-types" in attrs:
        attrs = suites_for(attrs, row)
    if "wpa2-eap" not in attrs.get("authentication-types", (row or {}).get("authentication-types", "")):
        # The fields of an enterprise network are hidden then, and the client still sends what they hold.
        attrs = {key: found for key, found in attrs.items() if key not in ("eap-methods", "tls-certificate") or row is not None}
    attrs = settled(attrs, row)
    return saves(SECURITY)(verb, attrs, row) if attrs or verb != "set" else None


OLD_BANDS = {"2ghz": "2ghz-b/g", "2ghz-g": "2ghz-b/g", "2ghz-n": "2ghz-b/g/n", "5ghz": "5ghz-a", "5ghz-a": "5ghz-a", "5ghz-n": "5ghz-a/n",
             "5ghz-ac": "5ghz-a/n/ac", **{band: band for band in ("2ghz-onlyg", "2ghz-g/n", "2ghz-onlyn", "5ghz-onlyn", "5ghz-n/ac", "5ghz-onlyac")}}


def band_choice(new, attrs):
    words = {label: word for word, label in OLD_BANDS.items()}
    if new and new not in words:
        raise ValueError(f"OpenROS has no networks of the band {new}. Choose one with 802.11g or later")
    attrs["band"] = words.get(new, "")


def extension(row):
    """Where the rest of a wide channel is. C is the control channel and each e is 20 MHz more."""
    first, second = row.get("frequency"), row.get("secondary-frequency")
    if not first or row.get("channel-width") == "20mhz":
        return "disabled"
    if row.get("channel-width") == "80mhz":
        place = (int(first) - (5745 if int(first) >= 5745 else 5180)) // 20 % 4
        return "e" * place + "C" + "e" * (3 - place)
    return "Ce" if second and int(second) > int(first) else "eC"


EXTENSIONS = ["disabled", "Ce", "eC", "Ceee", "eCee", "eeCe", "eeeC"]


def widen(new, attrs, row):
    """Set the width and the second half of a channel from the word for them."""
    base = int(attrs.get("frequency") or (row or {}).get("frequency") or 0)
    if new in ("", "disabled"):
        attrs.update({"channel-width": "20mhz" if new else "", "secondary-frequency": ""})
    elif not base:
        raise ValueError("Set a frequency before the extension channel")
    elif len(new) == 2:
        attrs["channel-width"] = "40mhz"
        attrs["secondary-frequency"] = "" if new == "xx" else str(base + (20 if new[0] == "c" else -20))
    elif len(new) == 4:
        attrs.update({"channel-width": "80mhz", "secondary-frequency": ""})
        fits = extension({"frequency": base, "channel-width": "80mhz"})
        if new not in ("xxxx", fits.lower()):
            raise ValueError(f"On {base} MHz the extension channel is {fits}")
    else:
        raise ValueError("OpenROS uses channels of up to 80 MHz")


def tuned(menu, **defaults):
    """Save a channel whose width is given as an extension channel."""
    def change(verb, attrs, row):
        attrs = dict(attrs)
        if "extension" in attrs:
            widen(attrs.pop("extension"), attrs, row)
        if row is None:
            attrs = {key: found for key, found in attrs.items() if found != ""}
        attrs = settled(attrs, row)
        return saves(menu, **defaults)(verb, attrs, row) if attrs or verb != "set" else None
    return change


def twenty(new, attrs):
    if new not in ("", "20", "20mhz"):
        raise ValueError("The control channel is 20 MHz wide. Use the extension channel for a wider one")


def whole_mhz(new, attrs):
    if new and not re.fullmatch(r"\d+", new):
        raise ValueError("Choose a frequency in whole MHz")
    attrs["frequency"] = new


def channels():
    mhz = {"postfix": "MHz", "scale": 1000}
    return T("Channels", "map", (88, 22), CHANNELS, [
        F("List", "string", "s4", "list", min=1, values=dynamic(88, 23), width=100), F("Name", "string", "sfe0010", "name", width=80),
        F("Frequency", "fixedpoint", "u1", "frequency", width=65, write=whole_mhz, **mhz, **{"def": 2412000}),
        F("Width", "fixedpoint", "u2", width=45, read=lambda row: "20", write=twenty, **mhz, **{"def": 20000}),
        F("Band", "enm", "u5", values=BAND_NAMES, width=65, read=lambda row: OLD_BANDS.get(row.get("band")), write=band_choice, **{"def": 7}),
        F("Extension Channel", "enm", "u3", values=static(**{f"n{n}": word for n, word in enumerate(EXTENSIONS)}), width=100, read=extension,
          write=lambda new, attrs: attrs.__setitem__("extension", new), **{"def": 0}), REMARK, ENABLE,
        {"type": "filter", "filteron": "List", "values": dynamic(88, 23)}], name="Wireless Channel", nameval="Name", ordered=1, prefix="ch",
        rows=channel_rows, change=channel_change)


def channel_rows():
    """The channels with the list each of them is in."""
    lists = {row["name"]: row.get("list") for row in printed(CHANNELS)}
    return [{**row, "list": lists.get(row["name"]) or "default"} for row in printed("interface/wifi/channel")]


def channel_change(verb, attrs, row):
    if verb == "move":
        raise ValueError("The order of channels does not matter. An access point uses the one its configuration names")
    attrs = dict(attrs)
    kept = settled({"list": attrs.pop("list")}, row or {"list": "default"}) if attrs.get("list") else {}
    # The older menu names the width differently and holds the list. Everything else is the WiFi channel.
    if row is None:
        made = tuned("interface/wifi/channel", disabled="no")("add", attrs, None)
        return saves(CHANNELS)("set", kept, made) if kept else made
    if attrs or verb != "set":
        tuned("interface/wifi/channel")(verb, attrs, row)
    return saves(CHANNELS)("set", kept, row) if kept else None


def interworking():
    word, half, wide = F("", "string"), {"width": 50}, {"width": 80}

    def many(name, id, key, inner, **attrs):
        return F(name, "multi", id, key, [F("", "tuple", None, None, inner, sep=attrs.pop("sep", ":"))], **attrs)
    state = enum("", "u3", "closed", "open", "unknown", alias=numbered(("closed", "open", "unknown")))
    return T("Interworking Profiles", "map", (88, 25), INTERWORKING, [
        tab("General"), F("Name", "string", "sfe0010", "name", width=60),
        F("Network Type", "enm", "u1", "network-type", values=static(**{f"n{n}": name for n, name in NETWORKS.items()}),
          alias=numbered(NETWORKS), **wide),
        F("Venue", "enm", "u6", "venue", values=VENUE_LIST, alias=VENUE_NAMES, **wide,
          write=lambda new, attrs: attrs.__setitem__("venue", "" if new == "disabled" else new)),
        F("HESSID", "macaddr", "r7", "hessid", opt=1, **half),
        *(F(name, "bool", id, name.lower(), **half) for name, id in (("Internet", "b2"), ("ASRA", "b3"), ("ESR", "b4"), ("UESA", "b5"))),
        tab("ANQP"), F("3GPP Raw", "string", "s10"),
        many("3GPP Info", "M1e", None, [F("", "string", "s1f", min=3, max=3), F("", "string", "s20", min=2, max=3)], sep="/"),
        many("Authentication Types", "Mc", None, [
            enum("", "u1", "terms and conditions", "online enrollment", "https redirection", "dns redirection"), F("", "string", "s2")],
            on="asra", read=logins, write=login, **wide),
        many("Connection Capabilities", "M1b", "connection-capabilities", [
            F("", "number", "u1"), F("", "tuple", None, None, [F("", "number", "u2"), state], sep=":")], width=100),
        F("Domain Names", "multistring", "S11", "domain-names", [word]),
        F("IPv4 Availability", "enm", "ud", "ipv4-availability", values=static(*IPV4), alias=numbered(IPV4), **wide),
        F("IPv6 Availability", "enm", "ue", "ipv6-availability", values=static(*IPV6), alias=numbered(IPV6), **wide),
        many("Realms", "Mf", None, [F("", "string", "s1"), enum("", "u2", "not specified", "eap sim", "eap tls", "eap aka")],
             read=realms, write=realm),
        F("Realms Raw", "multistring", "S1d", None, [word]), F("Roaming OIS", "multistring", "Sa", "roaming-ois", [word]),
        F("Venue Names", "multi", "Mb", "venue-names", named(), _sep="|"), tab("Hotspot 2.0"),
        F("Hotspot 2.0", "bool", "b8", "hotspot-2-0", **half), F("DGAF", "bool", "b9", "dgaf"),
        F("Operational Classes", "multinumber", "U1c", "operational-classes", [F("", "number")]),
        F("Operator Names", "multi", "M12", "operator-names", named(), _sep="|"),
        *(F("WAN " + name, kind, id, "wan-" + name.lower().replace(" ", "-")) for name, kind, id in (
            ("At Capacity", "bool", "b15"), ("Symmetric", "bool", "b14"), ("Downlink", "number", "u16"), ("Downlink Load", "number", "u18"),
            ("Uplink", "number", "u17"), ("Uplink Load", "number", "u19"), ("Measurement Duration", "number", "u1a"))),
        F("WAN Status", "enm", "u13", "wan-status", values=static("reserved", "up", "down", "test")), REMARK,
        when("asra", ("ASRA", truth()), live=False)], name="Interworking Profile", nameval="Name", prefix="iw",
        change=saves("interface/wifi/interworking", disabled="no"))


# ---- lookups ----
def names_only(title, path, rows):
    return dict(T(title, "map", path, None, [COUNTRY_NAME], nameval="Name", hide=1, nonpublic=1, ro=1, rows=rows), name="")


def lists():
    found = sorted({row["list"] for row in channel_rows()})
    return [{".id": "*%X" % (n + 1), "name": name} for n, name in enumerate(found)]


def old_countries():
    return [{".id": "*0", "name": "no_country_set"}, *({**row, "name": row["name"].lower()} for row in country_rows())]


def modes():
    return [{".id": f"*{n}", "name": name} for n, name in enumerate(("superchannel", "manual-txpower", "regulatory-domain"))]


def window():
    return W("Wireless", [
        wlan(), CAP, chains(), hardware(), *chips(), virtual(), WDS, *tools(), *sixty(), nstreme(), access_list(), registration(),
        connect_list(), security_profiles(), channels(), interworking(), names_only("Channel Lists", (88, 23), lists),
        names_only("Countries", (88, 27), country_rows), names_only("All Countries", (88, 35), old_countries),
        names_only("Freq. Modes", (88, 28), modes),
        T("Connect", "doit", (88, 6), None, [F("Interface", "enm", "u1", values=INTERFACES), F("id", "number", "ufe0001")], cmd=7, hide=1,
          run={7: never("Add the network to the Connect List, with the security profile that holds its key")})], group="Wireless")
