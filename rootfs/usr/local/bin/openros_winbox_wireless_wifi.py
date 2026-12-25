# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The WiFi window: access points, clients, their profiles and the radio tools.

A profile, a configuration and an interface show the same settings. Each group of settings is
one function here, and its first argument holds what differs between those places.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
import re
import struct
import time

import openros_wifi_access as access
import openros_wifi_monitor as monitor
import openros_winbox_forms as forms
from openros_winbox_forms import (ABOUT, ENABLE, F, INTERFACES, LINE, REMARK, T, W, command, default, dynamic, pair, seconds,
                                  static, tab)
from openros_winbox_wireless_quickset import bits, isnot, number, opens, slot, truth, when

REGULATORY, COUNTRIES = Path("/lib/firmware/regulatory.db"), Path("/usr/share/zoneinfo/iso3166.tab")


@lru_cache(maxsize=1)
def countries():
    """{two-letter code: name} of every country the kernel has radio rules for."""
    try:
        raw, listed = REGULATORY.read_bytes(), COUNTRIES.read_text(encoding="utf-8")
    except OSError:
        return {}
    names = dict(line.split("\t")[:2] for line in listed.splitlines() if line and not line.startswith("#"))
    codes, spot = [], 8
    while raw[:4] == b"RGDB" and spot + 4 <= len(raw):
        code, rules = struct.unpack_from(">2sH", raw, spot)
        if not rules:
            break
        codes.append(code.decode("latin-1"))
        spot += 4
    return {code: names[code] for code in codes if code in names}


def country_rows():
    return [{".id": "*%X" % ((ord(code[0]) - 64) * 32 + ord(code[1]) - 64), "code": code, "name": name}
            for code, name in sorted(countries().items(), key=lambda pair: pair[1])]


def country_name(code):
    return countries().get(str(code or "").upper())


def country_code(name):
    if not name or name.lower() == "none":
        return ""
    code = next((code for code, full in countries().items() if full == name), name.upper())
    if code not in countries():
        raise ValueError("Unknown country")
    return code


COUNTRY_NAME = F("Name", "string", "sfe0010", "name")
ALL_COUNTRIES, OLD_COUNTRIES = (dict(T("Countries", "map", path, None, [COUNTRY_NAME], nameval="Name", hide=1, nonpublic=1, ro=1,
                                       rows=country_rows), name="") for path in ((138, 6), (88, 27)))

BASE = "interface/wifi"
CONFIG, CHANNEL, SECURITY, AAA, DATAPATH, INTERWORKING, STEERING, KEYS, GROUPS, RULES, PROVISIONING = (
    BASE + "/" + name for name in ("configuration", "channel", "security", "aaa", "datapath", "interworking", "steering",
                                   "security/multi-passphrase", "neighbor-group", "access-list", "provisioning"))
RADIOS = dynamic(20, 0, pred=slot("type", number(68)))
BRIDGES = dynamic(20, 0, pred=slot("type", number(12)))
OWN_CERTIFICATES = dynamic(19, 1, pred=slot("type", number(1)))
PORTS_AND_LISTS = pair(dynamic(20, 0), dynamic(20, 90))
NAME = F("Name", "string", "sfe0010", "name", width=60)


# ---- pieces ----
def opt(name, child, key=None, **attrs):
    """A value that can be left out."""
    return F(name, "opt", None, key, [child], **attrs)


def printed(menu, **query):
    from openros_management import execute
    return execute(menu + "/print", query, encrypted=True)[0]


def fixed(value, text):
    """A field with the one value OpenROS has for it. Another one is refused with the reason. An interface does not
    show it, as it shows only what it sets itself."""
    def write(new, attrs):
        if forms.slug(new) not in ("", value):
            raise ValueError(text)
    return {"read": lambda row: None if row.get("own-only") else value, "write": write}


def flag(key):
    """A property that is yes or no on OpenROS and a choice of two words in the window."""
    return {"read": lambda row: None if row.get(key) in (None, "") else "enabled" if row[key] in (True, "yes", "true") else "disabled",
            "write": lambda value, attrs: attrs.__setitem__(key, {"enabled": "yes", "disabled": "no"}.get(value, ""))}


def whole(key, scale=1):
    """A property that counts whole seconds, or thousandths with scale=1000. The window sends 1h30m."""
    return {"read": lambda row: None if row.get(key) in (None, "") else f"{row[key]}{'ms' if scale == 1000 else ''}",
            "write": lambda value, attrs: attrs.__setitem__(key, value and str(round(seconds(value) * scale)))}


def period(key):
    """A property written as a number of seconds with its unit."""
    return {"write": lambda value, attrs: attrs.__setitem__(key, value and f"{round(seconds(value))}s")}


def signed(key):
    """A number below zero, which travels as 32 bits."""
    def write(value, attrs):
        attrs[key] = value and str((int(value) + 0x80000000) % 0x100000000 - 0x80000000)
    return {"write": write}


def renamed(key, names):
    """A property whose words differ from those of the window: {console: window}."""
    back = {label: word for word, label in names.items()}
    return {"read": lambda row: names.get(str(row.get(key, "")), row.get(key)),
            "write": lambda value, attrs: attrs.__setitem__(key, back.get(value, value))}


def settled(attrs, row):
    """The settings that are not what the item has already."""
    return {key: value for key, value in attrs.items() if row is None or str(row.get(key, "")) != str(value)}


def saves(menu, **defaults):
    """Change an item of a menu. defaults complete a new one."""
    def change(verb, attrs, row):
        from openros_management import execute
        known = defaults if verb == "add" else {".id": row[".id"]}
        return execute(menu + "/" + verb, {**known, **attrs}, encrypted=True)[1]
    return change


# ---- bands and channels ----
BANDS = static(n1="5GHz A", n2="5GHz A/N", n3="5GHz AC", n4="5GHz AX", n6="5GHz BE", n60="60GHz AD", n129="2GHz G", n130="2GHz N",
               n132="2GHz AX", n134="2GHz BE", n32768="6GHz AX", n32769="6GHz BE")
WIDTHS = static(n1="20MHz", n2="20/40MHz", n3="20/40/80MHz", n4="20/40/80+80MHz", n5="20/40/80/160MHz", n6="20/40/80/160/320MHz",
                n26="2160MHz", n258="20/40MHz Ce", n514="20/40MHz eC")
BAND_NAMES = {"2ghz-g": "2GHz G", "2ghz": "2GHz G", "2ghz-n": "2GHz N", "5ghz-a": "5GHz A", "5ghz": "5GHz A", "5ghz-n": "5GHz A/N",
              "5ghz-ac": "5GHz AC", "2ghz-ax": "2GHz AX", "5ghz-ax": "5GHz AX", "2ghz-onlyg": "2GHz G", "2ghz-g/n": "2GHz N",
              "2ghz-onlyn": "2GHz N", "5ghz-onlyn": "5GHz A/N", "5ghz-n/ac": "5GHz AC", "5ghz-onlyac": "5GHz AC"}


def able(values, tests):
    """A list the client shortens to what the radio of the interface can do."""
    return {"type": "enumfilter", "filters": [{"id": number_, "pred": test} for number_, test in tests], "values": values}


RADIO_BANDS = able(BANDS, [(n, slot("_suppbands", {"type": "numarrayany", "value": n}))
                           for n in (1, 2, 3, 4, 6, 129, 130, 132, 134, 60, 32768, 32769)])
RADIO_WIDTHS = able(WIDTHS, [(n, slot("_suppchans", bits(1 << bit, 1 << bit)))
                             for n, bit in ((1, 1), (2, 2), (258, 2), (514, 2), (3, 3), (5, 5), (4, 4), (6, 6), (26, 26))])


def width_name(row):
    """The width with the sizes it can fall back to. On 2.4 GHz it says on which side the second half is."""
    width, first, second = row.get("channel-width"), row.get("frequency"), row.get("secondary-frequency")
    if width == "80mhz":
        return "20/40/80mhz"
    if width != "40mhz":
        return width
    if first and second and int(first) < 5000:
        return "20/40mhz-ce" if int(second) > int(first) else "20/40mhz-ec"
    return "20/40mhz"


def one_frequency(value, attrs):
    if value and not value.isdecimal():
        raise ValueError("Choose one frequency. OpenROS does not search for a free channel by itself")
    attrs["frequency"] = value


def other_frequency(value, attrs):
    attrs["secondary-frequency"] = "" if value == "disabled" else value


def channel(x, bands=BANDS, widths=WIDTHS):
    return [opt("Band", F("", "enm", "u6002", values=bands, alias=BAND_NAMES), "band", width=60, **x),
            opt("Channel Width", F("", "enm", "u6003", values=widths), read=width_name,
                write=lambda value, attrs: attrs.__setitem__("channel-width", value), width=60, **x),
            F("Frequency", "multi", "M6000", "frequency", [
                F("", "tuple", None, None, [F("", "numberrange", "u6004", highid="u6005", min=2300, max=75000),
                                            opt("", F("", "number", "u6006", min=2, max=1000))], sep=":")],
              opt=1, width=60, write=one_frequency, **x),
            F("Secondary Frequency", "multinumber", "U6001", "secondary-frequency", [F("", "number", values=static("disabled"))],
              opt=1, write=other_frequency, **x),
            opt("Skip DFS Channels", F("", "enm", "u6007", values=static("disabled", "all", "10min CAC")), **x,
                **fixed("all", "OpenROS access points stay off the channels that radar uses")),
            opt("Deprioritize UNII-3-4", F("", "bool", "b600f"), **x),
            opt("Reselect Interval", F("", "tuple", None, None, [F("", "interval", "u6008", min=1, max=25920000),
                                                                 F("", "interval", "u6009", min=1, max=25920000)],
                                       sep="..", separate=1), **x),
            opt("Reselect Time", F("", "tuple", None, None, [F("", "clocktime", "u600a"), F("", "clocktime", "u600b")],
                                   sep="..", separate=1), **x),
            opt("Preamble Puncturing", F("", "enm", "u6011", radio=1, values=static(n0="no", n4294967295="yes")), **x)]


# ---- configuration ----
CHAINS = static(*"01234567")


def country(table):
    return F("", "enm", "u1001", values=dynamic(138, table))


COUNTRY = {"read": lambda row: country_name(row.get("country")),
           "write": lambda value, attrs: attrs.__setitem__("country", country_code(value))}


def antennas(x, table=25):
    return [opt("Country", country(table), **COUNTRY, **x),
            opt("Chains", F("", "set", "u1002", compact=1, values=CHAINS), "chains", **x),
            opt("Tx Chains", F("", "set", "u1003", compact=1, values=CHAINS), "tx-chains", **x),
            opt("Max Tx Power", F("", "number", "u1006", max=40), "tx-power", **x),
            opt("Antenna Gain", F("", "number", "u1007", max=30), "antenna-gain", **x)]


def place(x):
    return [opt("Distance", F("", "number", "u1020", postfix="km"), **x),
            opt("Installation", F("", "enm", "u1014", values=static(n1="indoor", n2="outdoor")), **x)]


def ssid(x):
    return opt("SSID", F("", "string", "s1004", max=32), "ssid", width=70, **x)


def beacons(x):
    return [opt("Beacon Interval", F("", "interval", "u100f", min=100, max=1000, scale=1000), "beacon-interval",
                **whole("beacon-interval", 1000), **x),
            opt("DTIM Period", F("", "number", "u1013", min=1, max=255), "dtim-period", **x),
            opt("Multicast Enhance", F("", "enm", "u1018", values=static("disabled", "enabled")), "multicast-enhance",
                **flag("multicast-enhance"), **x),
            opt("QoS Classifier", F("", "enm", "u1019", values=static("priority", "dscp high 3 bits")), **x),
            opt("Station Roaming", F("", "bool", "b1022"), **x),
            opt("Max Clients", F("", "number", "u100e", min=1, max=1000), "max-clients", **x),
            opt("Hw.Protection Mode", F("", "enm", "u1031", values=static("none", "rts-cts", "cts-to-self")), **x)]


def hide(x):
    return opt("Hide SSID", F("", "bool", "b1005"), "hide-ssid", **x)


def manager(x):
    return opt("Manager", F("", "enm", "u1010", values=static("", "local", "capsman", "capsman or local")), **x)


MODE = F("", "enm", "u4002", values=static("ap", "station", "station bridge", "station pseudobridge"))


def mode_(value, attrs):
    if value.startswith("station") and value != "station":
        raise ValueError("A station that is part of a bridge is set up under Wireless, Connect List")
    attrs["mode"] = value


ROLE = dict(key="mode", write=mode_)


def profile(name, id, key, table, **attrs):
    return opt(name, F("", "enm", id, values=dynamic(138, table)), key, **attrs)


# ---- security ----
SUITES = static(n0="WPA PSK", n1="WPA2 PSK", n2="WPA EAP", n3="WPA2 EAP", n4="WPA3 PSK", n5="OWE", n6="WPA3 EAP",
                n7="WPA3 EAP 192", n13="WPA2 PSK SHA2")
CIPHERS = static("TKIP", "CCMP", "GCMP", "CCMP 256", "GCMP 256")
CCMP = fixed("ccmp", "OpenROS access points encrypt with CCMP")
KEY_GROUPS = dynamic(138, 32)


def suites(**wide):
    return F("Authentication Types", "group", None, None, [
        F("Types", "set", "u2001", "authentication-types", columns=4, compact=1, values=SUITES, **wide)])


def security(x, wide=None):
    wide = wide or {}
    return [suites(**wide),
            F("Encryption", "group", None, None, [F("Ciphers", "set", "u2002", columns=3, compact=1, values=CIPHERS, **wide, **CCMP)]),
            LINE,
            opt("Group Encryption", F("Ciphers", "enm", "u2003", values=CIPHERS, **{"def": 1}), **CCMP, **wide, **x),
            opt("Group Key Update", F("", "interval", "u2005", min=30, max=86400), "group-key-update", **whole("group-key-update"), **x),
            opt("Passphrase", F("", "secret", "s2004"), "passphrase", width=80, **x),
            opt("Multi Passphrase Group", F("", "string", "sd700", values=KEY_GROUPS), width=80, **x),
            opt("Disable PMKID", F("", "bool", "b2006"), "disable-pmkid", **x),
            opt("Management Protection", F("", "enm", "u2008", values=static("disabled", "allowed", "required"), **{"def": 1}),
                "management-protection", **x),
            opt("Beacon Protection", F("", "enm", "u202d", values=static("disabled", "enabled"), **{"def": 1}), "beacon-protection",
                **flag("beacon-protection"), **x),
            opt("Management Encryption", F("", "enm", "u2009", values=static(n5="CMAC", n6="GMAC", n7="CMAC 256", n8="GMAC 256")),
                "management-encryption", **x),
            opt("WPS", F("", "enm", "u2101", values=static("disable", "push button")),
                **fixed("disable", "OpenROS does not hand out keys at the push of a button"), **x),
            LINE,
            opt("DH Groups", F("", "set", "u200a", compact=1, values=static(n4="19", n5="20", n6="21")), "dh-groups", **x),
            opt("SAE Anti Clogging Threshold", F("", "number", "u200b", max=65535, values=static(n4294967295="disabled")),
                "sae-anti-clogging-threshold", **x),
            opt("SAE Max Failure Rate", F("", "number", "u200c", max=65535, values=static("disabled")), **x),
            opt("SAE PWE", F("", "enm", "u2022", values=static("hunting and pecking", "hash to element", "both")), "sae-pwe", **x),
            opt("OWE Transition Interface", F("", "enm", "u200d", values=pair(RADIOS, static("auto"))), **x),
            LINE,
            opt("Connect Group", F("", "string", "s2024"), **x),
            opt("Connect Priority", F("", "tuple", None, None, [F("", "number", "u2025"), F("", "number", "u2026")], sep="/", separate=1), **x),
            LINE,
            F("EAP Methods", "multinumber", "U2013", None, [F("", "enm", values=static(n13="TLS", n21="TTLS", n25="PEAP"))], opt=1, **x),
            opt("EAP Certificate Mode", F("", "enm", "u2011", values=static(
                "verify certificate", "dont verify certificate", "no certificates", "verify certificate with CRL")), **x),
            opt("EAP TLS Certificate", F("", "enm", "u2012", values=OWN_CERTIFICATES), **x),
            opt("EAP Username", F("", "string", "s2010"), **x),
            opt("EAP Anonymous Identity", F("", "string", "s200f"), **x),
            opt("EAP Password", F("", "secret", "s200e"), **x),
            opt("EAP Accounting", F("", "bool", "b2007"), "eap-accounting", **x)]


def station_login(tabs):
    """What a station answers to an enterprise network with. Only a security profile holds it."""
    methods = {"eap-tls": "tls", "eap-ttls": "ttls", "eap-peap": "peap"}
    bound_to = {"EAP Methods": ("eap-methods", renamed("eap-methods", methods)),
                "EAP Certificate Mode": (None, {"read": lambda row: row.get("tls-mode"), "write": verified}),
                "EAP TLS Certificate": ("tls-certificate", {}), "EAP Username": ("supplicant-identity", {}),
                "EAP Anonymous Identity": ("anonymous-identity", {}), "EAP Password": ("eap-password", {})}
    result = []
    for node in tabs:
        key, codec = bound_to.get(node.get("name"), (None, {}))
        result.append({**node, **({"_key": key} if key else {}), **{"_" + word: fn for word, fn in codec.items()}})
    return result


def verified(value, attrs):
    if value not in ("", "verify-certificate"):
        raise ValueError("OpenROS always verifies the certificate of the server")


def domain(value, attrs):
    attrs["ft-mobility-domain"] = value and "%04x" % int(value, 16)


def roaming(x):
    return [opt("FT Enabled", F("", "bool", "b2014"), "ft-enabled", **x),
            opt("FT Mobility Domain", F("", "number", "u2015", min=1, max=65535, postfix="hex", radix=16), "ft-mobility-domain",
                write=domain, **x),
            opt("FT Over DS", F("", "bool", "b2017"), "ft-over-ds", **x),
            opt("FT Reassoc. Deadline", F("", "interval", "u2018", max=70), "ft-reassoc-deadline", **whole("ft-reassoc-deadline", 1000), **x),
            opt("FT NAS Identifier", F("", "string", "s2019", min=2, max=96), "ft-nas-identifier", **x),
            opt("FT R0 Key Lifetime", F("", "interval", "u2021", min=1, max=3932100), "ft-r0-key-lifetime", **whole("ft-r0-key-lifetime"), **x),
            opt("FT Preserve VLAN ID", F("", "bool", "b2023"), **x)]


# ---- RADIUS ----
def called(row):
    """The station identifier as RouterOS writes it: I for a digit of the address, S for the SSID, N for the interface."""
    form, mac = row.get("called-format", "default"), row.get("mac-format", "")
    digits = mac.replace("X", "I").replace("x", "i") or "II-II-II-II-II-II"
    if form == "default" and not mac:
        return None
    return {"ssid": "S", "interface": "N", "mac": digits}.get(form, digits + ":S")


def call(value, attrs):
    match = re.fullmatch(r"([Ii]+(?:[-:.]?[Ii]+)*)?(:?S)?|N", value)
    if value and not match:
        raise ValueError("Use I for the digits of the address, S for the SSID or N for the interface, such as II-II-II-II-II-II:S")
    digits, name = (match[1], match[2]) if value else (None, None)
    attrs["called-format"] = ("" if not value else "interface" if value == "N" else "mac:ssid" if digits and name
                              else "mac" if digits else "ssid")
    attrs["mac-format"] = (digits or "").replace("I", "X").replace("i", "x")


def interim(value, attrs):
    attrs["interim-update"] = "" if value == "disabled" else value and str(round(seconds(value)))


def radius(x, bound=True):
    def key(name):
        return name if bound else None
    codec = (lambda **fns: fns) if bound else (lambda **fns: {})
    return [opt("Username Format", F("", "string", "sa002"), **x), opt("Password Format", F("", "string", "sa003"), **x),
            opt("Called Format", F("", "string", "sa004"), **codec(read=called, write=call), **x),
            opt("Calling Format", F("", "string", "sa005"), **x),
            opt("MAC Caching", F("", "interval", "ua000", values=static("disabled")), **x),
            opt("Interim Update", F("", "interval", "ua001", values=static("disabled")), key("interim-update"),
                **codec(write=interim), **x),
            opt("NAS Identifier", F("", "string", "sa006"), key("nas-identifier"), **x)]


# ---- datapath ----
OPENFLOW = when("openflow", (None, {"type": "addon", "value": "oflow"}), live=False, hide=1)


def datapath(x):
    return [opt("Bridge", F("", "enm", "ubb00", values=BRIDGES), "bridge", **x),
            opt("Bridge Cost", F("", "number", "ubb01", min=1, max=200000000), "bridge-cost", **x),
            opt("Bridge Horizon", F("", "enm", "ubb02", None, [F("", "number")], values=static("none")), **x),
            opt("OpenFlow Switch", F("", "enm", "ubb03", values=dynamic(125, 1)), on="openflow",
                **{key: value for key, value in x.items() if key != "on"}),
            opt("Client Isolation", F("", "bool", "bbb04"), "client-isolation", **x),
            opt("Traffic Processing", F("", "enm", "ubb08", values=static("on-cap", "on-capsman", "on-capsman-secure")), **x),
            opt("VLAN ID", F("", "enm", "ubb06", None, [F("", "number", min=1, max=4095)], values=static("none")), "vlan-id",
                write=lambda value, attrs: attrs.__setitem__("vlan-id", "" if value == "none" else value), **x),
            opt("Interface List", F("", "enm", "ubb07", values=dynamic(20, 90)), **x)]


# ---- interworking ----
VENUES = {0: ("unspecified",),
          1: ("assembly unspecified", "assembly arena", "assembly stadium", "assembly terminal", "assembly amphitheater",
              "assembly amusement park", "assembly place of worship", "assembly convention center", "assembly library",
              "assembly museum", "assembly restaurant", "assembly theater", "assembly bar", "assembly coffee shop", "assembly zoo",
              "assembly emergency cc"),
          2: ("business unspecified", "business doctor", "business bank", "business fire station", "business police station", None,
              "business post office", "business professional office", "business rd facility", "business attorney office"),
          3: ("educational unspecified", "educational primary school", "educational secondary school", "educational university or college"),
          4: ("industrial unspecified", "industrial factory"),
          5: ("institutional unspecified", "institutional hospital", "institutional long term care", "institutional rehab center",
              "institutional group home", "institutional prison"),
          6: ("mercantile unspecified", "mercantile retail store", "mercantile grocery market", "mercantile automotive service",
              "mercantile shopping mall", "mercantile gas station"),
          7: ("residential unspecified", "residential private", "residential hotel", "residential dormitory", "residential boarding house"),
          8: ("storage unspecified",), 9: ("utility unspecified",),
          10: ("vehicular unspecified", "vehicular automobile", "vehicular airplane", "vehicular bus", "vehicular ferry", "vehicular ship",
               "vehicular train", "vehicular motorbike"),
          11: ("outdoor unspecified", "outdoor muni mesh", "outdoor city park", "outdoor rest area", "outdoor traffic control",
               "outdoor bus stop", "outdoor kiosk")}
VENUE = {(group, kind): name for group, kinds in VENUES.items() for kind, name in enumerate(kinds) if name}
VENUE_NAMES = {f"{group}:{kind}": name for (group, kind), name in VENUE.items()}
VENUE_LIST = static(**{f"n{group << 16 | kind}": name for (group, kind), name in VENUE.items()}, n4294967295="disabled")
NETWORKS = {0: "private", 1: "private with guest", 2: "public chargeable", 3: "public free", 4: "personal device", 5: "emergency only",
            14: "test", 15: "wildcard"}
IPV4 = ("not available", "public", "port restricted", "single nated", "double nated", "port restricted single nated",
        "port restricted double nated", "unknown")
IPV6 = ("not available", "available", "unknown")
LOGIN = {"terms": "terms-and-conditions", "online-enrollment": "online-enrollment", "http-redirection": "https-redirection"}
METHODS = {"tls": "eap-tls", "sim": "eap-sim", "aka": "eap-aka"}


def logins(row):
    kind = LOGIN.get(row.get("authentication-types", ""))
    return kind and ":".join(filter(None, (kind, row.get("redirect-url"))))


def login(value, attrs):
    if "," in value:
        raise ValueError("Choose one kind of login page")
    kind, _, url = value.partition(":")
    word = next((word for word, label in LOGIN.items() if label == kind), None)
    if value and not word:
        raise ValueError("OpenROS cannot announce a DNS redirection")
    attrs["authentication-types"], attrs["redirect-url"] = word or "", url


def realms(row):
    """Realms with the methods the window has a word for. Any other method hides the list."""
    result = []
    for entry in filter(None, str(row.get("realms", "")).split(",")):
        name, *methods = entry.split("/")
        if len(methods) > 1 or set(methods) - METHODS.keys():
            return None
        result.append(name + ":" + (METHODS[methods[0]] if methods else "not-specified"))
    return ",".join(result)


def realm(value, attrs):
    back = {label: "/" + word for word, label in METHODS.items()}
    entries = [entry.partition(":") for entry in value.split(",") if entry]
    attrs["realms"] = ",".join(name + back.get(method, "") for name, _, method in entries)


def numbered(names):
    return {str(n): name for n, name in (names.items() if isinstance(names, dict) else enumerate(names))}


def named(sep=":", **attrs):
    """A text with the language it is in. The language comes first."""
    return [F("", "tuple", None, None, [F("", "string", "s2"), F("", "string", "s1")], sep=sep)]


def interworking(x, bound=True):
    def key(name):
        return name if bound else None
    codec = (lambda **fns: fns) if bound else (lambda **fns: {})
    word = F("", "string")
    return [opt("Network Type", F("", "enm", "ud000", values=static(**{f"n{n}": name for n, name in NETWORKS.items()}),
                                  alias=numbered(NETWORKS)), key("network-type"), **x),
            opt("Internet", F("", "bool", "bd001"), key("internet"), **x), opt("ESR", F("", "bool", "bd003"), key("esr"), **x),
            opt("UESA", F("", "bool", "bd004"), key("uesa"), **x),
            opt("Venue", F("", "enm", "ud005", values=VENUE_LIST, alias=VENUE_NAMES), key("venue"),
                **codec(write=lambda value, attrs: attrs.__setitem__("venue", "" if value == "disabled" else value)), **x),
            opt("HESSID", F("", "macaddr", "rd006"), key("hessid"), **x),
            opt("Hotspot 2.0", F("", "bool", "bd007"), key("hotspot-2-0"), **x), opt("DGAF", F("", "bool", "bd008"), key("dgaf"), **x),
            F("Roaming OIS", "multistring", "Sd009", key("roaming-ois"), [word], opt=1, **x),
            F("Venue Names", "multi", "Md00a", key("venue-names"), named(), opt=1, _sep="|", **x),
            F("Authentication Types", "multi", "Md002", None, [F("", "tuple", None, None, [
                F("", "enm", "u1", values=static("terms and conditions", "online enrollment", "https redirection", "dns redirection")),
                F("", "string", "s2")], sep=":", separate=1)], opt=1, **codec(read=logins, write=login), **x),
            opt("IPv4 Availability", F("", "enm", "ud00b", values=static(*IPV4), alias=numbered(IPV4)), key("ipv4-availability"), **x),
            opt("IPv6 Availability", F("", "enm", "ud00c", values=static(*IPV6), alias=numbered(IPV6)), key("ipv6-availability"), **x),
            F("Realms", "multi", "Md00e", None, [F("", "tuple", None, None, [
                F("", "string", "s1"), F("", "enm", "u2", values=static(n0="not specified", n13="eap tls", n18="eap sim", n23="eap aka"))],
                sep=":", separate=1)], opt=1, **codec(read=realms, write=realm), **x),
            F("Realms Raw", "multiraw", "Rd00d", None, [F("", "raw")], opt=1, **x),
            F("3GPP Info", "multi", "Md010", None, [F("", "tuple", None, None, [
                F("", "string", "s1", min=3, max=3), F("", "string", "s2", min=2, max=3)], sep="/")], opt=1, **x),
            opt("3GPP Info Raw", F("", "raw", "rd00f"), **x),
            F("Domain Names", "multistring", "Sd011", key("domain-names"), [word], opt=1, **x),
            F("Operator Names", "multi", "Md012", key("operator-names"), named(), opt=1, _sep="|", **x),
            LINE,
            opt("WAN Status", F("", "enm", "ud013", values=static("reserved", "up", "down", "test")), key("wan-status"), **x),
            opt("WAN Symmetric", F("", "bool", "bd014"), key("wan-symmetric"), **x),
            opt("WAN At Capacity", F("", "bool", "bd015"), key("wan-at-capacity"), **x),
            opt("WAN Downlink", F("", "number", "ud016"), key("wan-downlink"), **x),
            opt("WAN Downlink Load", F("", "number", "ud018"), key("wan-downlink-load"), **x),
            opt("WAN Uplink", F("", "number", "ud017"), key("wan-uplink"), **x),
            opt("WAN Uplink Load", F("", "number", "ud019"), key("wan-uplink-load"), **x),
            opt("WAN Measurement Duration", F("", "number", "ud01a"), key("wan-measurement-duration"), **x),
            F("Connection Capabilities", "multi", "Md01b", key("connection-capabilities"), [F("", "tuple", None, None, [
                F("", "number", "u1"), F("", "tuple", None, None, [
                    F("", "number", "u2"), F("", "enm", "u3", values=static("closed", "open", "unknown"),
                                             alias=numbered(("closed", "open", "unknown")))], sep=":", separate=1)],
                sep=":", separate=1)], opt=1, **x),
            F("Operational Classes", "multinumber", "Ud01c", key("operational-classes"), [F("", "number")], opt=1, **x)]


# ---- steering ----
def steering(x, bound=True):
    def key(name):
        return name if bound else None
    codec = (lambda fns: fns) if bound else (lambda fns: {})
    return [F("Neighbor Group", "multistring", "Sc201", key("neighbor-group"), [F("", "string", values=dynamic(138, 27))], opt=1, **x),
            opt("RRM", F("", "bool", "bc202"), key("rrm"), **x), opt("WNM", F("", "bool", "bc203"), key("wnm"), **x),
            opt("2G Probe Delay", F("", "bool", "bc204"), **{name: value for name, value in x.items() if name != "showdef"}),
            LINE,
            opt("Transition Threshold", F("", "integer", "uc208"), key("transition-threshold"), **codec(signed("transition-threshold")), **x),
            opt("Transition Threshold Time", F("", "interval", "uc209"), key("transition-threshold-time"),
                **codec(period("transition-threshold-time")), **x),
            opt("Transition Threshold Period", F("", "interval", "uc20a"), key("transition-threshold-period"),
                **codec({"read": lambda row: row.get("transition-threshold-period") or row.get("transition-request-period"),
                         **period("transition-threshold-period")}), **x),
            opt("Transition Request Count", F("", "number", "uc20c", values=static(n4294967295="unlimited")),
                key("transition-request-count"), **x),
            opt("Transition Time", F("", "interval", "uc20b", values=static(n0="immediate", n4294967295="unlimited")),
                key("transition-time"), **x)]


# ---- places that show the settings ----
SHOWN = {"showdef": 1}
ON_RADIO = {"on": "nonvirt", "showdef": 1}


def configurations():
    """Configurations as they are saved. What they take from the profiles they name is not theirs."""
    import openros_wifi as wifi
    return wifi.stored(CONFIG)


def interface_rows():
    """Interfaces with the settings they hold themselves. What their configuration says is shown there."""
    import openros_wifi as wifi
    own = {row[".id"]: row for row in wifi.stored(BASE)}
    rows = [{**{key: value for key, value in row.items() if key not in wifi.OWN}, **own.get(row[".id"], {}),
             "mode-used": row.get("mode") or "ap"} for row in printed(BASE)]
    if any(row.get("running") in (True, "true") for row in rows):
        peers = printed(BASE + "/registration-table")
        for row in rows:
            own = [peer for peer in peers if peer.get("interface") == row["name"]]
            if row["mode-used"] == "station":
                row["ap-address"] = own[0]["mac-address"] if own else None
                continue
            row["peers"], row["authorized"] = len(own), sum(peer.get("authorized") in (True, "yes", "true") for peer in own)
    found = {row["interface"]: row for row in printed(BASE + "/radio")}
    for row in rows:
        radio = found.get(row["name"], {})
        row["real"], row["own-only"] = not row.get("master-interface"), True
        row["bands-able"] = sorted({number_ for name in str(radio.get("bands", "")).split(",") for number_ in ABLE.get(name, ())})
    return rows


ABLE = {"2ghz": (129, 130), "5ghz": (1, 2, 3)}


def own_menu(request, reply, row):
    """The commands of an interface that need hardware or a protocol OpenROS does not have."""
    raise ValueError("OpenROS does not pair stations at the push of a button. Give them the passphrase")


def liberate(request, reply, row):
    raise ValueError("This interface does not belong to a CAPsMAN" if not (row or {}).get("cap") else
                     "Disable CAP under WiFi, CAP to take the interface back")


def reset_address(request, reply, row):
    """A radio on OpenROS keeps the address from its factory, so there is nothing to put back."""


STATE = [
    tab("Status", combine=1), F("State", "string", "s7800", "status", opt=1, ro=1),
    F("Current Channel", "string", "s7803", "current-channel", opt=1, ro=1, width=80),
    F("", "deck", selon="Mode", panes=[
        {"vals": [1, 2], "c": [F("AP Address", "macaddr", "r7804", "ap-address", opt=1, ro=1)]},
        {"vals": [0], "c": [F("Registered Peers", "number", "u7801", "peers", ro=1),
                            F("Authorized Peers", "number", "u7802", "authorized", ro=1)]}]),
    F("Tx Power", "integer", "u7805", opt=1, ro=1, read=lambda row: str(row.get("current-tx-power") or "").split(".")[0] or None),
    F("Channel Priorities", "multistring", "S7809", None, [F("", "string")], opt=1, ro=1)]
THIS = [{"dst": "Interface"}]


def radio_change(verb, attrs, row):
    """A radio has its interface already. A new one is a second network on a radio."""
    if verb == "add":
        attrs = {key: value for key, value in attrs.items() if value != ""}
        if attrs.get("mac-address") == ANY_RADIO:
            del attrs["mac-address"]
    return saves(BASE)(verb, attrs, row)


def interface_tab():
    where = {"on": "virt"}
    return T("WiFi", "map", None, BASE, [
        F("_master", "bool", "b7002", "real", nonpublic=1, **{"def": 1}),
        F("_suppbands", "multinumber", "U7004", "bands-able", [F("", "number")], nonpublic=1),
        F("_suppchans", "number", "u7005", nonpublic=1),
        tab("General", combine=1), LINE,
        opt("MTU", F("", "number", "u10064", min=32, max=65535, **{"def": 1500}), "mtu"),
        opt("L2MTU", F("", "number", "u10065", max=65536, **{"def": 1600})),
        F("MAC Address", "macaddr", "r3e9", "mac-address"),
        opt("ARP", F("ARP", "enm", "u3ea", values=static("disabled", "enabled", "proxy-arp", "reply-only", "local-proxy-arp"),
                     **{"def": 1}), width=50),
        opt("Arp Timeout", F("", "interval", "u1003b", opt=1)),
        F("CAP", "string", "s7008", "current-capsman-identity", on="capcond", ro=1, width=200),
        dict(LINE, **where), F("Master", "enm", "u4001", "master-interface", opt=1, values=RADIOS, **{"def": forms.NONE}, **where),
        dict(LINE, **where), opt("MLD Name", F("", "string", "s4006"), on="notmldmaster"),
        opt("MLD Interface", F("", "enm", "u4007", values=RADIOS), on="mldslv"), LINE,
        dict(MODE, name="Mode", width=60, _key="mode", _read=lambda row: row.get("mode-used"), _write=mode_),
        tab("Configuration"), profile("Configuration", "u4004", "configuration", 13,
                                      write=lambda value, attrs: attrs.__setitem__("configuration", value or "none")),
        ssid(SHOWN), *antennas(ON_RADIO), *place(SHOWN), hide(SHOWN), manager(ON_RADIO), *beacons(SHOWN),
        tab("Channel", on="nonvirt"),
        profile("Channel", "u100c", "channel", 14), *channel(SHOWN, RADIO_BANDS, RADIO_WIDTHS),
        tab("Security"), profile("Security", "u100b", "security", 12), *security(SHOWN), tab("FT"), *roaming(SHOWN),
        tab("AAA"), profile("AAA", "u100d", "aaa", 9), *radius(SHOWN, False),
        tab("Datapath"), profile("Datapath", "u1012", "datapath", 19), *datapath(SHOWN),
        tab("Interworking"), profile("Interworking", "u1011", "interworking", 20), *interworking(SHOWN, False),
        tab("Steering"), profile("Steering", "u1016", "steering", 26), *steering(SHOWN, False),
        *STATE,
        F("master", "flag", "b7002", hint="M"), F("bound", "flag", "b7001", "running", hint="B"), F("network", "flag", "b7009", hint="N"),
        {"type": "invalid"},
        F("WPS Accept", "doit", cmd=1, path=[138, 1]), opens("WPS Client", "WiFi", "WPS Client", THIS),
        opens("Scan...", "WiFi", "Scan", THIS), opens("Freq. Usage...", "WiFi", "Freq. Usage", THIS),
        opens("Sniffer", "WiFi", "Sniffer", THIS), opens("Flat Snoop", "WiFi", "Flat Snoop", THIS),
        F("Reset MAC Address", "doit", cmd=14, nonglobal=1, on="nonvirt"),
        F("Liberate", "doit", cmd=29, nonglobal=1, path=[138, 1]),
        OPENFLOW, when("virt", ("_master", truth(0)), live=False, hide=1), when("nonvirt", ("_master", truth(1))),
        when("mldslv", ("MLD Name", truth(0))), when("notmldmaster", ("MLD Interface", truth(0)), ("_master", truth(0))),
        when("capcond", ("CAP", isnot({"type": "string", "value": ""}))),
    ], name="Interface", inherit="iface", typevalue=68, prefix="wifi", icons={"0": 116}, rows=interface_rows, ident="interface",
        run={14: reset_address}, change=radio_change, **{"def": "mfe0024"})


# The buttons of an interface that name a table of their own.
ACTIONS = W("WiFi interfaces", [T("Interfaces", "map", (138, 1), None, [F("Name", "string", "sfe0010", "name")],
                                  rows=lambda: printed(BASE), ident="interface", run={1: own_menu, 29: liberate})], _internal=1)


# ---- CAPsMAN ----
def certificate(id, values, word):
    return opt("Certificate", F("", "enm", id, values=values), "certificate",
               read=lambda row: row.get("certificate") or None,
               write=lambda value, attrs: attrs.__setitem__("certificate", {word: "auto", "none": ""}.get(value, value)))


def access_point(verb, attrs, row, menu=BASE + "/cap"):
    """A CAP serves the radios it is told to. Without a choice it offers every radio that has nothing else to do."""
    from openros_management import execute
    now, radios = {**printed(menu)[0], **attrs}, printed(BASE)
    if attrs.get("interfaces"):
        known = {row["name"]: row["mac-address"] for row in radios}
        if set(attrs["interfaces"].split(",")) - known.keys():
            raise ValueError("Select WiFi interfaces")
        attrs = {**attrs, "radio-mac": ",".join(known[name] for name in attrs["interfaces"].split(","))}
    if attrs.get("enabled") == "true":
        manager_ = printed(BASE + "/capsman")[0]
        # The controller of this router needs no address and no certificate from the user.
        own = manager_["enabled"] in (True, "true") and now.get("capsman-addresses", "") in ("", "127.0.0.1", manager_["listen-address"])
        for key, what in (("certificate", "a certificate"), ("capsman-addresses", "the address of the CAPsMAN")):
            if not now.get(key) and not own:
                raise ValueError(f"Set {what} before enabling CAP")
        if not now.get("peer-certificate") and not own:
            raise ValueError("Approve the public certificate of the CAPsMAN first, with interface/wifi/cap set peer-certificate=")
        if not now.get("interfaces") or menu == BASE + "/cap" and "interfaces" not in attrs:
            # This window does not name radios, so it takes those that are free now.
            from openros_wifi import stored
            used = {row["interface"] for row in printed("interface/wireless/connect-list") if row.get("disabled") not in (True, "true")}
            used |= {row["name"] for row in stored(BASE)}
            free = [row for row in radios if row["name"] not in used and not row.get("master-interface")][:4]
            if not free:
                raise ValueError("This router has no free radio to offer")
            attrs = {**attrs, "interfaces": ",".join(row["name"] for row in free),
                     "radio-mac": ",".join(row["mac-address"] for row in free)}
    return execute(menu + "/set", attrs, encrypted=True)[1]


def controller(verb, attrs, row):
    """OpenROS listens on one address. It is the one of the chosen interface."""
    from openros_management import execute
    menu = BASE + "/capsman"
    now = printed(menu)[0]
    if attrs.get("certificate") == "auto" and now.get("certificate"):
        # The window shows the certificate itself once it is made.
        attrs = {key: value for key, value in attrs.items() if key != "certificate"}
        if not attrs:
            return now
    if attrs.get("enabled") == "true":
        for key, what in (("interfaces", "the interface the CAPs are on"), ("certificate", "a certificate")):
            if not attrs.get(key, now.get(key)):
                raise ValueError(f"Set {what} before enabling CAPsMAN")
    port = attrs.get("interfaces", now.get("interfaces"))
    if port and ("interfaces" in attrs or not now.get("listen-address")):
        found = [entry["address"].split("/")[0] for entry in printed("ip/address")
                 if entry.get("interface") == port and entry.get("disabled") not in (True, "true")]
        if not found:
            raise ValueError(f"The interface {port} has no address to listen on")
        attrs = {**attrs, "listen-address": found[0]}
    return execute(menu + "/set", attrs, encrypted=True)[1]


CAP = T("CAP", "item", (138, 15), BASE + "/cap", [
    F("Enabled", "bool", "bfe000a", "enabled", inv=1),
    F("Discovery Interfaces", "multinumber", "Ub601", None, [F("", "enm", values=PORTS_AND_LISTS)], opt=1),
    certificate("ub602", pair(static(n0="request", n4294967295="none"), OWN_CERTIFICATES), "request"),
    F("CAPsMAN Addresses", "multi", "Mb603", "capsman-addresses", [F("", "addr", allow="46iD", req=1)], opt=1),
    F("CAPsMAN Names", "multistring", "Sb604", "capsman-names", [F("", "string", min=1)], opt=1),
    F("CAPsMAN Certificate Common Names", "multistring", "Sb605", "capsman-certificate-common-names", [F("", "string", min=1)], opt=1),
    opt("Lock To CAPsMAN", F("", "bool", "bb606")), opt("Slaves Static", F("", "bool", "bb609")), opt("MLD Static", F("", "bool", "bb60b")),
    profile("Slaves Datapath", "ub60a", None, 19), profile("MLD Datapath", "ub60c", None, 19), LINE,
    F("Requested Certificate", "enm", "ub607", opt=1, ro=1, values=dynamic(19, 1)),
    F("Locked CAPsMAN Common Name", "string", "sb608", "locked-capsman-common-name", opt=1, ro=1),
    F("Current CAPsMAN address", "addr", "mb680", "current-capsman-address", allow="46", req=1, ro=1),
    F("Current CAPsMAN Identity", "string", "sb681", "current-capsman-identity", ro=1), ABOUT], change=access_point)
MANAGER = T("CAPsMAN", "item", (138, 16), BASE + "/capsman", [
    F("Enabled", "bool", "bfe000a", "enabled", inv=1),
    F("Interfaces", "multinumber", "Ub806", "interfaces", [F("", "enm", values=PORTS_AND_LISTS)], opt=1),
    opt("CA Certificate", F("", "enm", "ub801", values=pair(static(n0="auto", n4294967295="none"),
                                                            dynamic(19, 1, pred=slot("Type", number(2)))))),
    certificate("ub802", default(0, "auto", OWN_CERTIFICATES), "auto"),
    opt("Require Peer Certificate", F("", "bool", "bb803"),
        **{"read": lambda row: "yes", "write": lambda value, attrs: must_verify(value)}),
    opt("Package Path", F("", "string", "sb804")),
    opt("Upgrade Policy", F("", "enm", "ub805", values=static("none", "suggest same version", "require same version")),
        **fixed("none", "Install a newer version on a CAP from a verified OpenROS image")), LINE,
    F("Generated CA Certificate", "enm", "ub80a", opt=1, ro=1, values=dynamic(19, 1)),
    F("Generated Certificate", "enm", "ub80b", opt=1, ro=1, values=dynamic(19, 1)),
], name="CAPsMAN", change=controller)


def must_verify(value):
    if value not in ("", "true"):
        raise ValueError("OpenROS always checks the certificate of a CAP")


# ---- radio tools ----
WHICH = F("Interface", "enm", "ufe0001", "interface", values=RADIOS)
AKMS = static(n1027073="wpa2-eap", n1027074="wpa2-psk", n1027075="ft-eap", n1027076="ft-wpa2-psk", n1027077="wpa3-eap",
              n1027078="wpa2-psk-sha2", n1027080="wpa3-psk", n1027081="ft-wpa3-psk", n1027084="wpa3-eap-192",
              n1027085="ft-wpa3-eap-192", n1027090="owe", n1027096="wpa3-psk-gd", n1027097="ft-wpa3-psk-gd",
              n5304833="wpa-eap", n5304834="wpa-psk", n1349491202="dpp")


def selected(task):
    name = task.attrs.get("interface")
    if not name or not any(row["name"] == name for row in printed(BASE)):
        raise ValueError("Select a WiFi interface")
    return name


def wps_client(task):
    selected(task)
    raise ValueError("OpenROS does not take keys at the push of a button. Add the network under Wireless, Connect List")


def watch(task, find, every=1):
    """Keep the rows of a query up to date until the client stops it. find() lists them with what tells them apart."""
    known = {}
    while True:
        for mark, values in find():
            task.row(values, known.setdefault(mark, len(known) + 1))
        if task.wait(every):
            return


def scan(task):
    import openros_wireless_status as status
    name, seen = selected(task), {}
    while True:
        found = {}
        for rows in status.survey(name, task.stopped.is_set):
            for row in rows:
                found[row["address"]] = {**row, "interface": name, "privacy": bool(row["security"])}
                seen.setdefault(row["address"], len(seen) + 1)
                task.row(found[row["address"]], seen[row["address"]])
        # A network of the last round that this one did not hear stays in the list without its mark.
        for address, number_ in seen.items():
            if address not in found and number_ in task.rows:
                task.row({**task.rows[number_], "active": False}, number_)
        if task.wait(1):
            return


def observed(menu, name):
    return [row for row in printed(menu) if row.get("interface") == name]


def usage(task):
    name = selected(task)
    watch(task, lambda: [(row.get("frequency"), row) for row in observed(BASE + "/freq-usage", name)])


def sniffer(task):
    """Show the frames a radio hears, and send or keep them when that is wanted."""
    name, attrs, count = selected(task), task.attrs, 0
    passes = monitor.matcher(attrs.get("filter"))
    stream = monitor.Stream(attrs["stream-address"], attrs.get("stream-rate")) if attrs.get("stream-address") else None
    output = monitor.create(attrs["file"]) if attrs.get("file") else None
    left = min(monitor.room(), int(attrs.get("file-limit") or 1 << 40)) if output else 0
    try:
        with monitor.listen(name) as radio:
            while not task.stopped.is_set():
                for frame in filter(passes, radio.frames(.2)):
                    count += 1
                    if stream:
                        stream.send(frame)
                    if output:
                        data = monitor.record(frame)
                        left -= len(data)
                        if left >= 0:
                            output.write(data)
                    task.row({"addr1": frame.to, "addr2": frame.by, "addr3": frame.third, "size": frame.size,
                              "kind": FRAMES.get(frame.kind, str(frame.kind)), "ssid": monitor.described(frame).get("ssid")}, count)
    finally:
        if output:
            output.close()


def snoop(task):
    """What the frames in the air say about frequencies, networks and stations."""
    name, air = selected(task), monitor.Air()
    wanted, known = (task.attrs.get("filter") or "freq,bss,sta").replace(".", "").lower().split(","), {}

    def show(mark, frequency, row, **values):
        numbers = {key: [FRAME_CIPHERS["map"].get(str(item)) for item in items] for key, items in
                   (("pairwise", row.get("pairwise", ())), ("group", [row.get("group")]), ("management", [row.get("management")]))}
        task.row({"frequency": frequency, "seen": row["frames"], "first": age(row["first"]), "last": time.time() - row["last"],
                  "address": mark[1:] and mark[1], "signal": row.get("signal", row.get("beacon-signal")), "rate": row.get("rate"),
                  "beacon-interval": row.get("interval"), "beacon-size": row.get("beacon-size"), "country": row.get("country"),
                  "basic-rates": speeds(row.get("basic-rates")), "supported-rates": speeds(row.get("rates")),
                  "erp": words(row.get("erp"), ERP), "rsn-capabilities": words(row.get("rsn-capabilities"), RSN),
                  "pairwise": ",".join(filter(None, numbers["pairwise"])), "group": numbers["group"][0],
                  "management": numbers["management"][0], "rsn": "yes" if row.get("rsn") else None,
                  "akms": ",".join(filter(None, (FRAME_AKMS["map"].get(str(item)) for item in row.get("methods", ())))),
                  "clock": row["clock"] * 1000 if row.get("clock") else None, **values}, known.setdefault(mark, len(known) + 1))
    with monitor.listen(name) as radio:
        while not task.stopped.is_set():
            for frame in radio.frames(1):
                air.add(frame)
            if radio.channels:
                radio.move()
            for mhz, row in air.channels.items():
                if "freq" in wanted and "last" in row:
                    show((mhz,), mhz, row, kind=1, **{"bss-count": sum(where == mhz for where, _ in air.networks)})
            for (mhz, address), row in air.networks.items():
                if "bss" in wanted:
                    members = sum(station.get("network") == address and station["source"] != 4 for station in air.stations.values())
                    show((mhz, address), mhz, row, kind=2, ssid=row.get("ssid"), **{"bss-address": address, "sta-count": members})
            for (mhz, address), row in air.stations.items():
                if "sta" in wanted and row["source"] != 4:
                    show((mhz, address, 4), mhz, row, kind=4, ssid=air.networks.get((mhz, row.get("network")), {}).get("ssid"),
                         **{"bss-address": row.get("network")})


def age(moment):
    """When something began. It travels as hundredths of a second of the time the router is up."""
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(max(0, round((forms.uptime() - time.time() + moment) * 100))))


def speeds(rates):
    return " ".join(f"{rate:g}" for rate in rates or ()) or None


def words(mask, values):
    """The names of the bits of a value from a frame."""
    names = values["map"]
    names = names.items() if isinstance(names, dict) else enumerate(names)
    return None if mask is None else ",".join(name for bit, name in names if mask >> int(bit) & 1)


def join(request, reply, row):
    raise ValueError("Add the network under Wireless, Connect List, with the security profile that holds its key")


def tools():
    query = {"type": "query", "autorefresh": 1000}
    mhz = {"postfix": "MHz", "width": 50}
    return [
        command("WPS Client", "action", (138, 11), wps_client, [
            dict(WHICH), F("SSID", "string", "sd100", "ssid", opt=1), F("MAC Address", "macaddr", "rd101", "mac-address", opt=1)], [
            F("Status", "string", "sd110"), F("SSID", "string", "sd100"), F("MAC Address", "macaddr", "rd101", opt=1),
            F("Manufacturer", "string", "sd114"), F("Model", "string", "sd115"), F("Passphrase", "string", "sd111"),
            F("Authentication", "string", "sd112"), F("Encryption", "string", "sd113")], hide=1, nonpublic=1),
        command("Scan", "query", (138, 2), scan, [WHICH], [
            F("Interface", "enm", "ub101", "interface", values=dynamic(20, 0)), F("Address", "macaddr", "rb102", "address", width=100),
            F("SSID", "string", "sb103", "ssid", width=100), F("Channel", "string", "sb107", "channel", width=80),
            F("Security", "multinumber", "Ub109", "security", [F("", "enm", values=AKMS)], width=80),
            F("Signal", "integer", "ub104", "signal", width=40), F("Sta Count", "number", "ub10a", "sta-count", opt=1, width=50),
            F("active", "flag", "bb106", "active", hint="A"),
            opens("Connect", "WiFi", "Connect", [{"src": "Interface", "dst": "Interface"}, {"dst": "id"}], autoclose=1, autostart=1,
                  globalbutton=1)]),
        command("Freq. Usage", "query", (138, 3), usage, [WHICH], [
            F("Channel", "string", "sb302", "frequency", width=50), F("Networks", "number", "ub303", "networks", opt=1, width=50),
            F("Load", "fixedpoint", "ub304", "load", postfix="%", max=100, width=100), F("NF", "integer", "ub307", "nf", width=30),
            F("Max Signal", "integer", "ub306", "max-signal", opt=1, width=30), F("Min Signal", "integer", "ub305", "min-signal", opt=1, width=30),
            F("radar", "flag", "bb30c", hint="R"), F("primary", "flag", "bb30d", "in-use", hint="P"), F("secondary", "flag", "bb308", hint="S")]),
        command("Sniffer", "query", (138, 21), sniffer, [
            WHICH, opt("Stream Address", F("", "addr", "mbc00", allow="46v", req=1), "stream-address"),
            opt("Stream Rate", F("", "number", "ubc01", min=1), "stream-rate"), opt("Pcap File", F("", "string", "sbc02"), "file"),
            opt("Pcap Size Limit", F("", "number", "ubc03"), "file-limit"), opt("Filter", F("", "string", "sbc05"), "filter")], [
            F("Num", "number", "ufe0001", width=50), F("Addr1", "macaddr", "r1", "addr1", width=110),
            F("Addr2", "macaddr", "r2", "addr2", width=110), F("Addr3", "macaddr", "r3", "addr3", width=110),
            F("Size", "number", "u5", "size", width=50), F("Type", "string", "s4", "kind", width=90), F("SSID", "string", "s6", "ssid", width=80)]),
        command("Flat Snoop", "query", (138, 28), snoop, [
            WHICH, F("Filter Type", "set", "ud513", "filter", columns=3, compact=1, values=static("Freq.", "BSS", "STA"), **{"def": 7})], [
            F("Type", "enm", "ud501", "kind", values=static(n1="Freq.", n2="BSS", n4="STA"), alias={"1": "Freq.", "2": "BSS", "4": "STA"}),
            F("Address", "macaddr", "rd529", "address", width=120), F("BSS Address", "macaddr", "rd507", "bss-address", width=120),
            F("SSID", "string", "sd51d", "ssid", width=100), F("Frequency", "integer", "ud523", "frequency", **mhz),
            F("Beacon Interval", "integer", "ud509", "beacon-interval"), F("Rate", "string", "sd514", "rate", postfix="Mbps"),
            F("Basic Rates", "string", "sd501", "basic-rates", postfix="Mbps"),
            F("Supported Rates", "string", "sd515", "supported-rates", postfix="Mbps"), F("Signal", "integer", "ud512", "signal", width=40),
            F("SNR", "number", "ud519", "snr"), F("Noise", "integer", "ud520", "noise"), F("Seen Frame Count", "integer", "ud515", "seen"),
            F("Beacon Size", "integer", "ud50a", "beacon-size"), F("First Beacon", "dateandtime", "ud516", "first", relative=1, scale=100, tz=1),
            F("Last Seen", "fixedpoint", "ud504", "last", postfix="s", scale=100, width=40), F("Country", "string", "sd513", "country", width=150),
            F("ERP Info", "set", "ud507", "erp", values=ERP),
            F("RSN Capabilities", "set", "ud50c", "rsn-capabilities", values=RSN),
            F("Pairwise Ciphers", "set", "Ud50d", "pairwise", values=FRAME_CIPHERS),
            F("Group Data Cipher", "enm", "ud50d", "group", values=FRAME_CIPHERS),
            F("Group MGMT Cipher", "enm", "ud50e", "management", values=FRAME_CIPHERS),
            F("Cipher", "enm", "ud50e", values=FRAME_CIPHERS), F("PMKIDS", "multistring", "Sd50e", None, [F("", "raw")]),
            F("RSN", "string", "sd500", "rsn"), F("RSN AKMS", "set", "Ud500", "akms", values=FRAME_AKMS),
            F("BSS On Time (ns)", "bigdecimal", "qd512", "clock"), F("STA Count", "integer", "ud518", "sta-count"),
            F("BSS Count", "integer", "ud522", "bss-count"), F("mikrotik-oui", "flag", "bd5215", hint="M"),
            F("locally-administered-address", "flag", "bd5214", hint="L"), F("multicast-address", "flag", "bd5216", hint="B")])]


FRAMES = {0: "assoc-request", 1: "assoc-response", 2: "reassoc-request", 3: "reassoc-response", 4: "probe-request", 5: "probe-response",
          8: "beacon", 9: "atim", 10: "disassociation", 11: "authentication", 12: "deauthentication", 13: "action", 14: "action-no-ack",
          18: "trigger", 20: "beamforming-poll", 21: "ndp-announcement", 24: "block-ack-request", 25: "block-ack", 26: "ps-poll",
          27: "rts", 28: "cts", 29: "ack", 30: "cf-end", 31: "cf-end-ack", 32: "data", 36: "null", 40: "qos-data", 44: "qos-null"}
ERP = static("Non ERP Present", "Use Protection", "Barker Preamble Mode")
RSN = static("Preauth", "No Pairwise", "PTKSA RCNTR-0", "PTKSA RCNTR-1", "GTKSA RCNTR-0", "GTKSA RCNTR-1", "MFPR", "MFPC",
             "Joint Multiband Assoc", "Peerkey", "SPP AMSDU C", "SPP AMSDU Req", "PBAC", "Ext KeyID Unicast Frames", "OCVC")
FRAME_CIPHERS = static(n1027072="Use GCS", n1027073="WEP40", n1027074="TKIP", n1027076="CCMP", n1027077="WEP104", n1027078="AES-CMAC",
                       n1027079="Group Traffic Disallowed", n1027080="GCMP", n1027081="GCMP-256", n1027082="CCMP-256",
                       n1027083="Big GMAC 128", n1027084="Big GMAC 256", n1027085="Big CMAC 256")
FRAME_AKMS = static(n1027073="802.1x", n1027074="psk", n1027075="ft-802.1x", n1027076="ft-psk", n1027077="802.1x-256",
                    n1027078="psk-sha256", n1027079="tdls", n1027080="sae", n1027081="ft-sae", n1027088="ap-peerkey",
                    n1027089="802.1x-b-256", n1027090="802.1x-b-192", n1027091="ft-802.1x-sha384", n1027092="fils-sha256",
                    n1027093="fils-sha384", n1027094="ft-fils-sha256", n1027095="ft-fils-sha384", n1027096="owe",
                    n1027097="ft-psk-sha384", n1027104="psk-sha384")


# ---- networks and profiles ----
def networks():
    config = saves(BASE + "/network")
    return [
        T("Network", "map", (138, 38), BASE + "/network", [
            tab("Configuration"), opt("MLO", F("", "bool", "bdc04"), width=50),
            opt("Mode", MODE, **ROLE), ssid(SHOWN), hide(SHOWN), *beacons(SHOWN),
            tab("Security"), *security(SHOWN), tab("FT"), *roaming(SHOWN), tab("Datapath"), *datapath(SHOWN),
            REMARK, ENABLE, ABOUT, opens("Network Radios", "WiFi", "Network Radios", autostart=1), OPENFLOW],
          name="Interface", rows=configurations, change=unnamed("network", config), **{"def": "mfe0024"}),
        T("Network Radios", "map", (138, 39), BASE + "/network/radio", [
            tab("Configuration"), F("Extra Labels", "multistring", "Sdd01", None, [F("", "string")], opt=1, width=100),
            *antennas(SHOWN), *place(SHOWN), tab("Channel"), *channel(SHOWN),
            tab("Security"), suites_only(), ENABLE, ABOUT],
          name="Interface", hide=1, rows=lambda: printed(CHANNEL), change=unnamed("radio", saves(BASE + "/network/radio")))]


def suites_only():
    return F("Authentication Types", "group", None, None, [
        F("Types", "set", "u2001", columns=4, compact=1, values=SUITES, width=120)])


def unnamed(prefix, change):
    """The window has no name for these. A new one gets the next free name."""
    def named_change(verb, attrs, row):
        if verb == "add" and "name" not in attrs:
            used = {row["name"] for row in printed(CONFIG if prefix == "network" else CHANNEL)}
            attrs = {"name": next(name for name in (f"{prefix}{n}" for n in range(1, 1000)) if name not in used), **attrs}
        return change(verb, attrs, row)
    return named_change


def table(title, path, menu, fields, name=None, **attrs):
    attrs.setdefault("change", saves(menu))
    return T(title, "map", (138, path), menu, fields, name=name, nameval=attrs.pop("nameval", "Name"), **attrs)


def expiry(value, attrs):
    attrs["expires"] = value and value.replace(" ", "T") + "Z"


def new_key_name():
    used = {row["name"] for row in printed(KEYS)}
    return next(name for name in (f"key{n}" for n in range(1, 1000)) if name not in used)


def keys():
    """Extra passphrases. The group one is in is the security profile it adds a key to."""
    def change(verb, attrs, row):
        if verb == "add":
            attrs = {"name": new_key_name(), **attrs}
        return saves(KEYS)(verb, attrs, row)
    return table("Multi Passphrase Group", 31, KEYS, [
        F("Name", "string", "sd700", "security", min=1, width=50), F("Passphrase", "secret", "sd701", "passphrase", min=1, max=64, width=50),
        opt("VLAN ID", F("", "number", "ud702", min=1, max=4095), width=50),
        opt("Expires", F("", "dateandtime", "ud704"), "expires", width=120, write=expiry),
        opt("Isolation", F("", "bool", "bd703"), "isolation", width=50), ENABLE, REMARK, F("expired", "flag", "bd705", "expired", hint="E")],
        name="WiFi Multi Passhprase", hide=1, prefix="sec", change=change)


def profiles():
    none, stop = {}, [ENABLE, REMARK]
    choices = {"width": 60}
    return [
        table("Configuration", 13, CONFIG, [
            tab("Configuration"), NAME, opt("Mode", MODE, **ROLE), ssid(none), *antennas(none, 6), *place(none), hide(none), manager(none),
            *beacons(none), tab("Channel"), profile("Channel", "u100c", "channel", 14), *channel(SHOWN),
            tab("Security"), profile("Security", "u100b", "security", 12, **choices), *security(SHOWN), tab("FT"), *roaming(SHOWN),
            tab("AAA"), profile("AAA", "u100d", "aaa", 9), *radius(SHOWN, False),
            tab("Datapath"), profile("Datapath", "u1012", "datapath", 19), *datapath(SHOWN),
            tab("Interworking"), profile("Interworking", "u1011", "interworking", 20), *interworking(SHOWN, False),
            tab("Steering"), profile("Steering", "u1016", "steering", 26), *steering(SHOWN, False), *stop, OPENFLOW],
            name="WiFi Configuration", prefix="cfg", rows=configurations, **{"def": "mfe0024"}),
        table("Channel", 14, CHANNEL, [NAME, *channel(none), *stop], name="WiFi Channel", prefix="channel"),
        table("Security", 12, SECURITY, [
            tab("Security"), NAME, *station_login(security(none, {"width": 120})), tab("FT"), *roaming(none), *stop,
            opens("Multi Passphrase Group", "WiFi", "Multi Passphrase Group", autostart=1)], name="WiFi Security", prefix="sec"),
        keys(),
        {**{key: value for key, value in table("", 32, None, [F("Name", "string", "sfe0010", "name")], rows=key_groups, change=None,
                                               autorefresh=3000).items() if key != "title"}, "name": ""},
        table("AAA", 9, AAA, [NAME, *radius(none), *stop], name="WiFi AAA", prefix="aaa"),
        table("Datapath", 19, DATAPATH, [NAME, *datapath(none), *stop, OPENFLOW], name="WiFi Datapath", prefix="datapath"),
        table("Interworking", 20, INTERWORKING, [NAME, *interworking(none), *stop], name="WiFi Interworking", prefix="interworking"),
        table("Steering", 26, STEERING, [NAME, *steering(none), *stop, opens("Neighbor Groups", "WiFi", "Neighbor Group", autostart=1)],
              name="WiFi Steering", prefix="steering"),
        table("Neighbor Group", 27, GROUPS, [
            F("Name", "string", "sfe0010", "name", width=100), F("BSSIDs", "multiraw", "Rc301", "bssids", [F("", "macaddr")], width=150),
            REMARK], name="WiFi Neighbor Group", hide=1, ro=1)]


def key_groups():
    names = sorted({row["security"] for row in printed(KEYS)})
    return [{".id": "*%X" % (n + 1), "name": name} for n, name in enumerate(names)]


# ---- stations and rules ----
def station_rows():
    from openros_winbox_forms import text
    rows = printed(BASE + "/registration-table")
    for row in rows:
        row["packets"] = f"{row.get('tx-packets') or 0},{row.get('rx-packets') or 0}"
        row["bytes"] = f"{row.get('tx-bytes') or 0},{row.get('rx-bytes') or 0}"
        for key in ("tx-rate", "rx-rate"):
            found = re.match(r"([\d.]+)\s*([MG])Bit/s", text(row.get(key)))
            row[key] = found and str(round(float(found[1]) * (10 ** 6 if found[2] == "M" else 10 ** 9)))
        for key, unit in (("uptime", "s"), ("last-activity", "ms")):
            found = re.match(r"\d+", text(row.get(key)))
            row[key] = found and (found[0] + unit)
        signal = re.match(r"-?\d+", text(row.get("signal")))
        row["signal"] = signal and signal[0]
        row["band"] = BAND_NAMES.get(row.get("band"), row.get("band"))
    return rows


def forget(verb, attrs, row):
    """Removing a station ends its connection. It can come back, as an access rule is what keeps it out."""
    import openros_wireless_status as status
    if verb != "remove":
        raise ValueError("A connected station cannot be changed")
    status.disconnect(row["interface"], row["mac-address"])


def idle(row):
    return None if not row.get("last-activity") else "%.2f" % seconds(row["last-activity"])


STATIONS = T("Registration", "map", (138, 4), BASE + "/registration-table", [
    F("Interface", "enm", "uc004", "interface", values=INTERFACES, width=100), F("SSID", "string", "sc005", "ssid", width=60),
    F("MAC Address", "macaddr", "rc001", "mac-address", width=100), F("Uptime", "interval", "uc002", "uptime", width=60),
    F("Last Activity", "fixedpoint", "uc013", read=idle, postfix="s", scale=100, width=60),
    F("Signal", "integer", "uc007", "signal", width=60), F("VLAN ID", "number", "uc00e", "access-vlan-id", opt=1),
    F("EAP Identity", "string", "sc014", opt=1), F("Auth Type", "enm", "uc012", "auth-type", values=AKMS, width=60),
    F("Band", "multinumber", "Uc017", "band", [F("", "enm", values=BANDS)], width=60),
    F("Tx Rate", "bigbitrate", "qc00d", "tx-rate", opt=1, width=60), F("Rx Rate", "bigbitrate", "qc00c", "rx-rate", opt=1, width=60),
    F("Tx bps", "bigbitrate", "qc00f", "tx-bps"), F("Rx bps", "bigbitrate", "qc010", "rx-bps"),
    F("Packets", "tuple", None, "packets", [F("", "bigdecimal", "qc008"), F("", "bigdecimal", "qc009")], sep=","),
    F("Bytes", "tuple", None, "bytes", [F("", "bigbytes", "qc00a"), F("", "bigbytes", "qc00b")], sep=","),
    REMARK, F("authorized", "flag", "bc003", "authorized", hint="A"),
    opens("Copy to Access List", "WiFi", "Access List", [{"src": "MAC Address", "dst": "MAC Address"}, {"src": "Interface", "dst": "Interface"}],
          autostart=1),
    opens("MAC Telnet", "Telnet", "Telnet", [{"conv": "put", "dst": "Type", "val": 3}, {"src": "MAC Address", "dst": "MAC Address"}],
          autostart=1, group="Tools")],
    name="Registration", rows=station_rows, nameval="MAC Address", autorefresh=1000, refreshfilter=2, removable=1, ro=1, change=forget)



def grace(value, attrs):
    attrs["allow-signal-out-of-range"] = value if value in ("", "always") else f"{round(seconds(value))}s"


def in_range(key, change):
    """The client sends how long a signal may be out of its range with every rule, also when the rule has no range."""
    late = "allow-signal-out-of-range"
    def save(verb, attrs, row):
        if attrs.get(key, (row or {}).get(key)) in (None, ""):
            attrs = {name: value for name, value in attrs.items() if name != late and (name != key or row)}
            if key in attrs and row.get(late):
                attrs[late] = ""
        return change(verb, attrs, row) if attrs or verb != "set" else None
    return save


def limit(key):
    """A rate in bits per second, where nothing and 0 are no limit."""
    return {"key": key, "write": lambda value, attrs: attrs.__setitem__(key, "" if value == "0" else value)}


def clock(row):
    return str(row.get("time") or "").split(",")[0] or None


def weekdays(row):
    return ",".join(str(row.get("time") or "").split(",")[1:]) or None


def timed(change):
    """A rule has one property for its hours and days, and the window two fields."""
    def save(verb, attrs, row):
        if attrs.keys() & {"clock", "weekdays"}:
            attrs = dict(attrs)
            span, days = attrs.pop("clock", clock(row or {})), attrs.pop("weekdays", weekdays(row or {}))
            if span and access.hours(span)[:2] == (0, 86400):
                span = ""
            if days and len(days.split(",")) == 7:
                days = ""
            attrs["time"] = ",".join(filter(None, (span or days and "0s-1d", days)))
            if verb == "add" and not attrs["time"]:
                del attrs["time"]
        return change(verb, attrs, row) if attrs or verb != "set" else None
    return save


ACCESS = table("Access List", 8, RULES, [
    opt("MAC Address", F("", "macaddr", "r9000", zeroinvalid=1), "mac-address", width=60),
    opt("MAC Address Mask", F("", "macaddr", "r9001", zeroinvalid=1), "mac-address-mask", width=60),
    opt("Interface", F("", "enm", "u9002", values=pair(RADIOS, default(0, "any", dynamic(20, 90)))), "interface", width=60,
        read=lambda row: "any" if row.get("interface") == "all" else row.get("interface"),
        write=lambda value, attrs: attrs.__setitem__("interface", value if value not in ("", "any") else "all")),
    opt("Signal Range", F("", "tuple", None, None, [F("", "integer", "u9003", min=4294967176, max=120),
                                                    F("", "integer", "u9004", min=4294967176, max=120)], sep=".."), "signal-range"),
    opt("Allow Signal Out Of Range", F("", "interval", "u9012", values=static("always")), "allow-signal-out-of-range", write=grace),
    opt("SSID Regexp", F("", "string", "s9008"), "ssid-regexp"),
    opt("Time", F("", "tuple", None, None, [F("", "interval", "u9006", max=86400), F("", "interval", "u9007", max=86400)], sep="-", separate=1),
        read=clock, write=lambda value, attrs: attrs.__setitem__("clock", value)),
    opt("Weekdays", F("", "set", "u9005", compact=1, values=static("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat")),
        read=weekdays, write=lambda value, attrs: attrs.__setitem__("weekdays", value)), LINE,
    opt("Action", F("", "enm", "u900a", values=static("accept", "reject", "query radius")), "action", width=60,
        write=lambda value, attrs: attrs.__setitem__("action", value or "accept")),
    opt("Passphrase", F("", "secret", "s900d"), "passphrase"), opt("Multi Passphrase Group", F("", "string", "sd700", values=KEY_GROUPS)),
    opt("Radius Accounting", F("", "bool", "b9010")), opt("Client Isolation", F("", "bool", "b9013"), "client-isolation"),
    opt("VLAN ID", F("", "enm", "u900f", None, [F("", "number", min=1, max=4095)], values=static("none"))),
    opt("Last Logged In", F("", "dateandtime", "u9014"), "last-logged-in", ro=1),
    opt("Last Logged Out", F("", "dateandtime", "u9015"), "last-logged-out", ro=1),
    opt("Times Matched", F("", "number", "u9016"), "times-matched", ro=1), ENABLE, REMARK],
    name="Access List", nameval="MAC Address", ordered=1, icons={"0": 64}, change=timed(saves(RULES, interface="all", action="accept")))

HARDWARE = static(n0="sniffer", n2="qos-classifier", n3="spectral", n4="channel-switch", n7="mlo", n8="hw-protection-mode",
                  n9="beacon-protection")
ANY_RADIO = "00:00:00:00:00:00"


def ranges(row):
    """Networks as their first and last address."""
    import ipaddress
    nets = [ipaddress.ip_network(part.strip()) for part in str(row.get("address-ranges", "")).split(",") if part.strip()]
    return ",".join(f"{net[0]}-{net[-1]}" for net in nets)


def networks_of(value, attrs):
    import ipaddress
    result = []
    for part in filter(None, value.split(",")):
        first, _, last = part.partition("-")
        result += ipaddress.summarize_address_range(ipaddress.ip_address(first), ipaddress.ip_address(last or first))
    attrs["address-ranges"] = ",".join(map(str, result))


RULE = T("Provisioning", "map", (138, 18), PROVISIONING, [
    opt("Radio MAC", F("", "macaddr", "rba06"), "radio-mac", width=100,
        read=lambda row: None if row.get("radio-mac") == ANY_RADIO else row.get("radio-mac"),
        write=lambda value, attrs: attrs.__setitem__("radio-mac", value or ANY_RADIO)),
    opt("Identity Regexp", F("", "string", "sba01"), "identity-regexp"), opt("Common Name Regexp", F("", "string", "sba02"), "common-name-regexp"),
    F("Address Ranges", "multi", "Mba03", None, [F("", "tuple", None, None, [
        F("", "addr", "mba04", allow="46", req=1), F("", "addr", "mba05", allow="46", req=1)], sep="-")], opt=1, read=ranges, write=networks_of),
    F("Supported Bands", "multinumber", "Uba07", "supported-bands", [F("", "enm", values=BANDS, alias=BAND_NAMES)], opt=1),
    F("Supported HW Caps", "multinumber", "Uba08", None, [F("", "enm", values=HARDWARE)], opt=1),
    F("Action", "enm", "uba10", "action", width=100, values=static("none", "create enabled", "create disabled", "create dynamic enabled",
                                                                  "use network config")),
    opt("Master Configuration", F("", "enm", "uba11", values=dynamic(138, 13)), "master-configuration", width=80),
    F("Slave Configurations", "multinumber", "Uba12", None, [F("", "enm", values=dynamic(138, 13))], opt=1, width=80),
    opt("Multi Link Mode", F("", "enm", "uba15", values=static("auto", "disabled", "master", "all")), width=80),
    opt("Name Format", F("", "string", "sba13")), opt("Slave Name Format", F("", "string", "sba14")), ENABLE, REMARK],
    name="Provisioning", ordered=1, change=saves(PROVISIONING, disabled="no", action="none"))


# ---- radios ----
RADIO_CIPHERS = static("Tkip", "Ccmp", "Gcmp", "Ccmp 256", "Gcmp 256", "Cmac", "Gmac", "Cmac 256", "Gmac 256")
SUITE_NAMES = {"TKIP": "tkip", "CCMP-128": "ccmp", "CCMP": "ccmp", "GCMP-128": "gcmp", "GCMP": "gcmp", "CCMP-256": "ccmp-256",
               "GCMP-256": "gcmp-256", "CMAC": "cmac", "GMAC-128": "gmac", "CMAC-256": "cmac-256", "GMAC-256": "gmac-256"}


def radio_rows():
    rows = printed(BASE + "/radio")
    for row in rows:
        channels = [entry.split("/")[0] for entry in str(row.get("current-channels", "")).split(",") if entry]
        for key, low, high in (("2g", 2400, 2500), ("5g", 4900, 5925), ("6g", 5925, 7126), ("60g", 57000, 71000)):
            row[key] = ",".join(one for one in channels if low <= int(one) < high)
        row["ciphers"] = ",".join(dict.fromkeys(SUITE_NAMES[name] for name in str(row.get("ciphers", "")).split(",") if name in SUITE_NAMES))
        row["country"] = country_name(row.get("current-country"))
        row["power"] = str(row.get("current-max-reg-power", "")).split(".")[0].removesuffix(" dBm")
        row["cap"] = row.get("remote-cap-identity") or ""
        row["local"] = not row["cap"]
        for key in ("tx-chains", "rx-chains"):
            row[key] = row.get(key) if re.fullmatch(r"[\d,]+", str(row.get(key, ""))) else None
    return rows


def provision(menu):
    def run(request, reply, row):
        from openros_management import execute
        if row is None:
            raise ValueError("Select an item")
        execute(menu + "/provision", {".id": row[".id"]}, encrypted=True)
    return run


def numbers(name, id, key, **attrs):
    return F(name, "multinumber", id, key, [F("", "number")], **attrs)


RADIO = T("Radios", "map", (138, 10), BASE + "/radio", [
    F("CAP", "string", "sb40e", "cap"), F("Interface", "enm", "ub40f", "interface", opt=1, values=INTERFACES, width=60),
    F("Radio MAC", "macaddr", "rb401", "radio-mac", width=100), F("PHY ID", "number", "ub402", "phy-id", width=50),
    F("Tx Chains", "set", "ub403", "tx-chains", values=CHAINS, width=100), F("Rx Chains", "set", "ub404", "rx-chains", values=CHAINS, width=100),
    F("Bands", "multi", "Mb406", None, [F("", "tuple", None, None, [
        F("", "enm", "ub407", values=BANDS), F("", "set", "ub408", values=static(
            n1="20MHz", n2="20/40MHz", n3="20/40/80MHz", n4="20/40/80+80MHz", n5="20/40/80/160MHz", n6="20/40/80/160/320MHz",
            n26="2160MHz"))], sep=":")], width=200),
    F("Ciphers", "set", "ub405", "ciphers", values=RADIO_CIPHERS), F("Min. Antenna Gain", "number", "ub40a", opt=1),
    F("Countries", "multistring", "Sb40b", None, [F("", "string")]),
    numbers("2G Channels", "Ub40c", "2g", hideonempty=1), numbers("5G Channels", "Ub40d", "5g", hideonempty=1),
    numbers("6G Channels", "Ub41f", "6g", hideonempty=1), numbers("60G Channels", "Ub420", "60g", hideonempty=1),
    F("Max VLANs", "number", "ub410", opt=1), F("Max Interfaces", "number", "ub412", "max-interfaces", opt=1),
    F("Max Station Interfaces", "number", "ub413", "max-station-interfaces", opt=1), F("Max Peers", "number", "ub411", "max-peers", opt=1),
    F("Hw. Type", "string", "sb416", "driver"), F("Hw. Caps", "multinumber", "Ub417", None, [F("", "enm", values=HARDWARE)]),
    F("Current Country", "enm", "ub414", "country", values=dynamic(138, 6)),
    F("Current Channels", "multistring", "Sb415", "current-channels", [F("", "string")]), numbers("Current Gopclasses", "Ub418", None),
    F("Current Max Reg Power", "integer", "ub419", "power"), F("local", "flag", "bb409", "local", hint="L"),
    F("Provision", "doit", cmd=1, path=[138, 10]),
    opens("Copy to Provisioning", "WiFi", "Provisioning", [{"src": "Radio MAC", "dst": "Radio MAC"}], autostart=1)],
    name="Radio", rows=radio_rows, nameval="Radio MAC", ro=1, run={1: provision(BASE + "/radio")})

RADIO_SETTINGS = T("Radios Settings", "item", (138, 34), BASE + "/radio/settings", [
    opt("External Antenna", F("", "bool", "bdb01")),
    opt("WiFi Band", F("", "enm", "udb02", values=static("2.4 GHz", "5 GHz")), "wifi-band", on="optpckg",
        read=lambda row: {"2ghz": "2.4 GHz", "5ghz": "5 GHz"}.get(row.get("wifi-band")),
        write=lambda value, attrs: attrs.__setitem__("wifi-band", {"2.4-ghz": "2ghz", "5-ghz": "5ghz"}.get(value, "any"))),
    when("optpckg", (None, {"type": "syscap", "value": 18}), live=False, hide=1)])


def rename_cap(request, reply, row):
    raise ValueError("Set the identity on the CAP itself. The enrollment names the one it was approved with")


def upgrade_cap(request, reply, row):
    raise ValueError("Install a newer version on a CAP from a verified OpenROS image")


REMOTE = BASE + "/capsman/remote-cap"
CAPS = T("Remote CAP", "map", (138, 17), REMOTE, [
    F("Address", "addr", "mb901", "address", allow="46", req=1, width=120), F("Identity", "string", "sb902", "identity", width=80),
    F("Board", "string", "sb903", width=80), F("Serial", "string", "sb904", width=80), F("Version", "string", "sb905", width=60),
    F("Base MAC", "macaddr", "rb906", read=lambda row: row.get("base-mac") or row.get("radio-mac")), F("Common Name", "string", "sb907", "common-name"),
    F("State", "string", "sb908", "state", width=60), F("Uptime", "interval", "ub90a", "uptime"),
    F("Connected Time", "interval", "ub909", "connected-time", width=60),
    F("Provision", "doit", cmd=1, path=[138, 17]), F("Upgrade", "doit", cmd=2, path=[138, 17]),
    opens("Set Identity", "WiFi", "Set Identity", [{"dst": "Remote CAP"}], globalbutton=1)],
    name="Remote CAP", nameval="Serial", removable=1, ro=1, run={1: provision(REMOTE), 2: upgrade_cap, 3: rename_cap})


def lookup(title, table_, **attrs):
    return dict(T(title, "map", (138, table_), None, [COUNTRY_NAME], nameval="Name", hide=1, nonpublic=1, ro=1, rows=country_rows, **attrs), name="")


WINDOWS = [ACTIONS, W("WiFi", [
    interface_tab(), CAP, MANAGER, *tools(), *networks(), *profiles(), STATIONS, ACCESS, RULE, RADIO, RADIO_SETTINGS, CAPS,
    T("Set Identity", "doit", (138, 17), None, [F("Remote CAP", "enm", "ufe0001", values=dynamic(138, 17)), F("Name", "string", "sb902")],
      cmd=3, hide=1, nonpublic=1),
    T("Connect", "doit", (138, 2), None, [F("Interface", "enm", "ub101", values=INTERFACES), F("id", "number", "ufe0001")],
      cmd=1, hide=1, run={1: join}),
    lookup("Countries", 25, autorefresh=3000), lookup("All Countries", 6)])]
