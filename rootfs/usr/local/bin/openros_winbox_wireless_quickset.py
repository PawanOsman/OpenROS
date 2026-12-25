# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The Quick Set window. One tab per kind of router, all built from the same few sections.

A client shows the tabs whose bit the router reports. A router without a radio and without a
modem reports Ethernet alone. See modes().
"""
from __future__ import annotations

import ipaddress

import openros_winbox_forms as forms
from openros_winbox_forms import ABOUT, F, ITEM_SET, LINE, T, W, bounds, default, dynamic, optional, static, tab

NONE = 0xFFFFFFFF
UNSET = 0x80000000


# ---- small pieces ----
def number(*values):
    return {"type": "number", "value": list(values)}


def truth(value=1):
    return {"type": "bool", "value": value}


def isnot(pred):
    return {"type": "not", "pred": pred}


def bits(mask, value):
    return {"type": "bitmap", "mask": mask, "value": value}


def when(name, *tests, live=True, **attrs):
    """A condition other fields name with on=. tests are (field name, predicate)."""
    return {"name": name, "type": "cond", **({"hidedynamicly": 1} if live else {}), **attrs,
            "c": [{**({"on": on} if on else {}), "pred": pred} for on, pred in tests]}


def hidden(name, type, id, **attrs):
    """A value the client uses for conditions and does not show."""
    return F(name, type, id, attrs.pop("key", None), nonpublic=1, ro=1, **attrs)


def bar(*buttons, **attrs):
    return F("", "toolbar", None, None, buttons, **attrs)


def button(name, cmd, **attrs):
    return F(name, "doit", cmd=cmd, **attrs)


def opens(name, window, page, link=(), **attrs):
    return F(name, "contextmenu", link=list(link), open=window, tab=page, **attrs)


def mask_text(prefix):
    return f"{ipaddress.IPv4Network(f'0.0.0.0/{prefix}').netmask} (/{prefix})"


MASKS = static(**{f"n{forms.low(ipaddress.IPv4Network(f'0.0.0.0/{size}').netmask)}": mask_text(size) for size in range(8, 31)})
WAYS = {"n0": "Static", "n1": "Automatic", "n2": "PPPoE"}


def elsewhere(name, id, key, **attrs):
    """A state of the router that this window shows. The service has a window of its own, where it is set up."""
    return F(name, "bool", id, key, **attrs)


def netmask(id, key=None, **attrs):
    def write(value, attrs_):
        attrs_[key] = value.rpartition("/")[2].rstrip(")")
    return F("Netmask", "enm", id, key, values=MASKS, sortbyvalue=1, write=write if key else None,
             read=(lambda row: mask_text(row.get(key) or 24)) if key else None, **attrs)


def refused(value, text):
    """A field that shows a fixed value and explains why it cannot be another one."""
    def write(new, attrs):
        if forms.slug(new) not in ("", forms.slug(value), "false" if value == "no" else ""):
            raise ValueError(text)
    return {"read": lambda row: value, "write": write}


def servers(id, key, **attrs):
    # A list without entries is sent as one.
    return F("DNS Servers", "multi", id, key, [F("", "union", None, None, [F("", "ipaddr", "u1", zeroinvalid=1)])],
             read=lambda row: row.get(key) or ",", **attrs)


def zero(key):
    """An address that is not set is shown as empty."""
    return {"read": lambda row: row.get(key) or "0.0.0.0"}


def lease(way):
    """The address a DHCP server gave, with the buttons that act on it."""
    return [F("IP Address", "tuple", None, None, [
                F("", "ipaddr", "ue", "lease-address", opt=1, ro=1), bar(button("Renew", 3), button("Release", 4))],
              on=way, sep=" ", separate=1),
            netmask("uf", "lease-netmask", on=way, opt=1, ro=1),
            F("Gateway", "ipaddr", "u10", "lease-gateway", on=way, opt=1, ro=1, **zero("lease-gateway"))]


# ---- sections ----
def internet(**attrs):
    """How the port that goes to the internet gets its address."""
    return F("", "object", None, None, [
        F("addr", "enm", "u2", "acquisition", title="Address Acquisition", compact=1, radio=1, values=static(**WAYS)),
        F("PPPoE User", "string", "s16", "pppoe-user", on="pppoe"),
        F("PPPoE Password", "secret", "s17", "pppoe-password", on="pppoe"),
        F("PPPoE Service Name", "string", "s18", "pppoe-service", on="pppoe", opt=1),
        dict(LINE, on="pppoe"),
        F("PPPoE Status", "tuple", None, None, [F("", "string", "s1b", "pppoe-status", ro=1, read=lambda row: row.get("pppoe-status") or ""), bar(button("Reconnect", 6))],
          on="pppoe", sep=" ", separate=1),
        F("IP Address", "ipaddr", "u19", "pppoe-address", on="pppoe", opt=1, ro=1, **zero("pppoe-address")),
        F("Gateway", "ipaddr", "u1a", "pppoe-gateway", on="pppoe", opt=1, ro=1, **zero("pppoe-gateway")),
        *lease("ipauto"),
        F("IP Address", "ipaddr", "u3", "wan-address", on="noipauto", zeroinvalid=1),
        netmask("ua", "wan-netmask", on="noipauto"),
        F("Gateway", "ipaddr", "u4", "wan-gateway", on="noipauto", zeroinvalid=1),
        servers("M13", "wan-dns", on="noipauto"),
        LINE,
        when("ipauto", ("addr", number(1))), when("pppoe", ("addr", number(2))), when("noipauto", ("addr", number(0)))], **attrs)


def bridged(**attrs):
    """How a bridge gets its address."""
    source = "A bridge uses the address of its own interface. Set the MAC address under Bridge"
    return F("", "object", None, None, [
        F("addr", "enm", "u68", "bridge-acquisition", title="Address Acquisition", compact=1, radio=1,
          values=static(n0="Static", n1="Automatic")),
        F("Address Source", "enm", "u67", compact=1, on="ipauto", radio=1, values=static(n0="Any", n1="Ethernet", n2="WLAN"),
          **refused("any", source)),
        *lease("ipauto"),
        F("IP Address", "ipaddr", "u64", "bridge-address", on="noipauto", zeroinvalid=1, **zero("bridge-address")),
        netmask("u65", "bridge-netmask", on="noipauto"),
        F("Gateway", "ipaddr", "u66", "bridge-gateway", on="noipauto", opt=1),
        servers("M69", "bridge-dns", on="noipauto"),
        when("ipauto", ("addr", number(1))), when("noipauto", ("addr", number(0)))], **attrs)


MODE = F("Mode", "enm", "u1", "mode", compact=1, radio=1, values=static("", "Router", "Bridge"))
PORT = F("Port", "enm", "u23", on="hassfp", values=static(n0="Eth1", n1="SFP1"), **refused("eth1", "This router has no SFP port"))
IFACES, SFP = hidden("ifaces", "number", "u1d"), hidden("sfp", "bool", "b24")
INTERNET_MAC = F("MAC Address", "macaddr", "r14", "wan-mac")
IDENTITY = F("Router Identity", "string", "s190", "identity")
NAT = ("NAT", truth())
MAPPING = opens("Port Mapping", "Port Mapping", "Port Mapping", autostart=1)
SERVICES = [("macserver", "mac-server"), ("macwinbox", "mac-winbox"), ("discovery", "ddiscovery")]


def firewall(**on):
    layer = "OpenROS takes no logins by MAC address"
    return [elsewhere("Firewall Router", "b1f", "firewall", **on), F("MAC Server", "bool", "b20", on="macserver", **refused("no", layer)),
            F("MAC Winbox", "bool", "b21", on="macwinbox", **refused("no", layer)), elsewhere("Discovery", "b22", "discovery", on="discovery"),
            hidden("firewall", "bool", "b1f"), hidden("mac-server", "bool", "b20"), hidden("mac-winbox", "bool", "b21"),
            hidden("ddiscovery", "bool", "b22")]


def local(upnp=False, whole=True, mapping=None, **on):
    """The local network: address, bridge, DHCP server and address translation."""
    def write(value, attrs):
        attrs["dhcp-range"] = "-".join(map(str, bounds(value))) if value and value != "0.0.0.0" else ""
    return [tab("Local Network", inline=1, **on),
            F("IP Address", "ipaddr", "u5", "lan-address", zeroinvalid=1, **zero("lan-address"), **on), netmask("ub", "lan-netmask", **on),
            *(bridge_all(on="bridgeall") if whole else []),
            F("DHCP Server", "bool", "b6", "dhcp-server", **on),
            F("DHCP Server Range", "network", "uc", "dhcp-range", maskid="ud", on="dhcp", opt=1, range=1, write=write, **zero("dhcp-range")),
            F("NAT", "bool", "b9", "nat", **on), *([elsewhere("UPnP", "b1e", "upnp")] if upnp else []),
            mapping or bar(dict(MAPPING, on="nat"))]


def bridge_all(**on):
    return [hidden("bridgeallports", "bool", "b1c", key="bridge-all"), F("Bridge All LAN Ports", "bool", "b1c", "bridge-all", **on)]


def vpn():
    text = "VPN access is set up under PPP: the L2TP server needs an IPsec peer first"
    return [tab("VPN", inline=1), F("VPN Access", "bool", "b28", **refused("no", text)),
            F("VPN Address", "string", "s29", "address", ro=1), F("VPN User", "string", "s2a", on="vpn", ro=1, read=lambda row: "vpn"),
            F("VPN Password", "secret", "s2b", on="vpn", private=1)]


def system(identity=True):
    def page(name, window=None, shown=None, **attrs):
        return opens(name, window or name, shown or window or name, group="System", **attrs)
    return [tab("System", inline=1), *([IDENTITY] if identity else []),
            bar(page("Check For Updates", "Packages", "Check For Updates", autostart=1), page("Reboot", autostart=1),
                F("", "contextmenu"), page("Reset Configuration", autostart=1)), LINE,
            bar(page("Password...", "Password", "Change Now")), ABOUT,
            bar(F("Apply Configuration", "contextmenu", doset=1)), {"type": "active"}]


ROUTER, BRIDGE = ("Mode", number(1)), ("Mode", number(2))
VPN_ON = when("vpn", ("VPN Access", truth()))
DHCP = when("dhcp", ("DHCP Server", truth()))
ALL_FREE = when("bridgeall", ("bridgeallports", truth(0)))
ROUTED = [when("routing", ROUTER), when("nat", ROUTER, NAT), when("hassfp", ROUTER, ("sfp", truth())), when("bridge", BRIDGE),
          when("dhcp", ("DHCP Server", truth()), ROUTER), ALL_FREE]


def guards(*first):
    """The conditions of the three services a firewall can keep on the local side."""
    return [when(name, *first, ("firewall", truth()), (field, truth())) for name, field in SERVICES]


# ---- wireless pieces ----
BANDS = {0: ("2GHz-B", 1), 3: ("5GHz-A", 2), 1: ("2GHz-only-G", 8), 2: ("2GHz-B/G", 9), 4: ("5GHz-only-N", 0x200),
         5: ("5GHz-A/N", 0x202), 6: ("2GHz-only-N", 0x400), 7: ("2GHz-B/G/N", 0x401), 10: ("2GHz-G/N", 0x408),
         8: ("5GHz-A/N/AC", 0x10000202), 9: ("5GHz-only-AC", 0x10000000), 11: ("5GHz-N/AC", 0x10000000)}
PLACES = [(1, "20/40MHz", 0x600, 101, 115), (2, "20/40/80MHz", 1 << 29, 103, 116), (3, "20/40/80/160MHz", 1 << 30, 107, 117)]


def widths():
    """Channel widths. A wide channel is named by the place of its control channel, as in Ce or eeCe."""
    names, needs = {0: "20MHz", 1: "40MHz Turbo", 2: "10MHz", 3: "5MHz"}, {1: 20}
    for step, label, mask, start, mixed in PLACES:
        size = 1 << step
        for place in range(size):
            names[start + place] = f"{label} {'e' * place}C{'e' * (size - 1 - place)}"
            needs[start + place] = mask
        names[mixed], needs[mixed] = f"{label} {'X' * size}", mask
    return names, needs


def chosen(names, tests):
    """A list the client shortens to what the radio can do."""
    return {"type": "enumfilter", "filters": [{"id": n, **({"pred": tests[n]} if n in tests else {})} for n in tests | names],
            "values": {"type": "static", "map": {str(n): names[n] for n in sorted(names)}}}


def slot(name, pred):
    return {"type": "slot", "pred": pred, "slot": name}


def bands(which="wbands"):
    names = {n: label for n, (label, _) in BANDS.items()}
    return chosen(names, {n: slot(which, bits(mask, mask)) for n, (_, mask) in BANDS.items()})


def channel_widths(which="wbands", home=False):
    names, needs = widths()
    order = [n for n in (0, 1, 2, 3, 101, 102, 115, 103, 104, 105, 106, 116, *range(107, 115), 117) if not home or n not in (2, 3)]
    return {"type": "enumfilter",
            "filters": [{"id": n, **({"pred": slot(which, isnot(bits(needs[n], 0)))} if n in needs else {})} for n in order],
            "values": {"type": "static", "map": {str(n): names[n] for n in sorted(names)}}}


def band(name="Band", id="u259", which="wbands", **attrs):
    return F(name, "enm", id, **{"def": NONE}, sortbyvalue=1, values=bands(which), **attrs)


def frequencies(radio, **more):
    """The channels a radio offers, which the client asks for with the values of other fields."""
    params = [{"name": radio, "id": "u1"}, *({"name": name, "id": id} for name, id in more.items())]
    return {"type": "queryenum", "path": [88, 3], "bvaluesid": "U5", "cmd": 6, "params": params, "valuesid": "U4"}


def frequency(name, preset, value, values, **attrs):
    return F(name, "union", None, None, [F("", "enm", preset, values=default(0, "auto", dynamic(88, 22))),
                                         F("", "enm", value, None, [F("", "number")], values=values)], single=1, strict=1, **attrs)


PLAIN_FREQUENCY = frequency("Frequency", "u25a", "u25d", {"type": "offsetenum", "slot": "freqoffset", "values": frequencies(
    "wlan", **{"Band": "u81a", "Channel Width": "u81b", "Country": "u8ad", "Frequency Mode": "u8ac"})}, postfix="MHz")
RADIO = [hidden("wbands", "number", "u1f6"), hidden("freqoffset", "number", "u258"), hidden("wlan", "number", "u260")]
FREQUENCY_MODE, ANTENNA = hidden("Frequency Mode", "number", "u25b"), hidden("defantennagain", "number", "u28b")
WIFI_MAC, LISTED = F("MAC Address", "macaddr", "r26d", ro=1), F("Use Access List (ACL)", "bool", "b264")
NETWORK_NAME, EXTERNAL = F("Network Name", "string", "s25c", "ssid"), when("extant", ("defantennagain", number(0)))
COUNTRY = F("Country", "enm", "u25f", **{"def": NONE}, values=dynamic(88, 27))


def _land(row):
    from openros_winbox_wireless_wifi import country_name
    return country_name(row.get("country"))


def _choose_land(value, attrs):
    from openros_winbox_wireless_wifi import country_code
    attrs["country"] = country_code(value)


NEW_COUNTRY = F("Country", "enm", "u25f", "country", **{"def": NONE}, opt=1, values=dynamic(138, 6), read=_land, write=_choose_land)
PROTOCOLS = static("any", "802.11", "nstreme", "nv2")


def password(name, id, **attrs):
    return F(name, "secret", id, max=64, min=8, private=1, **attrs)


# Only that there is a password is shown, never the password.
SHARED_KEY = F("", "object", None, None, [
    hidden("secured", "bool", "b26e", key="secured"), optional("WiFi Password", "b26e", password("", "s263"), "passphrase")])


def wps(**on):
    return bar(button("WPS Accept", 9), **on)


def guest(limit=True):
    return [tab("Guest Wireless Network", inline=1), optional("Guest Network", "b276", F("", "string", "s277"), "guest-ssid"),
            hidden("guest-secured", "bool", "b278", key="guest-secured"),
            optional("Guest WiFi Password", "b278", password("", "s27a"), "guest-passphrase", on="homeapguest"),
            *([F("Limit Download Speed", "unit", "u27b", on="homeapguest", opt=1)] if limit else [])]


GUEST_ON, WPS = when("homeapguest", ("Guest Network", truth())), when("cm2", (None, {"type": "addon", "value": "wlan6"}), live=False, hide=1)


def classic():
    """The access point of a point-to-point link or a provider, with the protocols of the old driver."""
    any_of, keyed = ("Wireless Protocol", number(2, 3)), ("Security", isnot(bits(3, 0)))
    nstreme, nv2 = ("Wireless Protocol", number(3)), ("Wireless Protocol", number(4))
    fields = [*RADIO, tab("Wireless", inline=1),
              F("Wireless Protocol", "enm", "u265", **{"def": NONE}, compact=1, radio=1, values=static("", "", "802.11", "nstreme", "nv2")),
              NETWORK_NAME, PLAIN_FREQUENCY, band(), F("Channel Width", "enm", "u25e", values=channel_widths()), FREQUENCY_MODE, COUNTRY,
              F("Antenna Gain", "number", "u28a", on="extant", postfix="dBi"), ANTENNA, WIFI_MAC, LISTED,
              dict(LINE, on="nstreme"),
              F("Framer Policy", "enm", "u267", on="nstreme", values=static(n0="none", n2="best fit", n3="exact size", n4="dynamic size")),
              F("Framer Limit", "number", "u268", max=4000, min=100, on="exactsize"),
              F("Disable CSMA", "bool", "b266", on="nstreme"), dict(LINE, on="nv2"),
              F("TDMA Period Size", "number", "u26a", max=10, min=1, on="nv2", postfix="ms"),
              F("Max Distance", "number", "u269", max=200, min=10, on="nv2", postfix="km"), dict(LINE, on="nv2"),
              F("NV2 Security", "bool", "b26b", title="Security", on="nv2"), F("Preshared Key", "secret", "s26c", on="nv2security"),
              dict(LINE, on="wpa"), F("Security", "set", "u261", compact=1, on="wpa", values=static("WPA", "WPA2")),
              F("Encryption", "set", "u262", compact=1, on="apsecurity", values=static(n3="aes ccm", n4="tkip")),
              password("WiFi Password", "s263", on="security"), *clients()]
    conditions = [when("wpa", any_of), when("security", any_of, keyed), when("apsecurity", any_of, keyed), when("nstreme", nstreme),
                  when("exactsize", nstreme, ("Framer Policy", number(3))), when("nv2", nv2),
                  when("nv2security", nv2, ("NV2 Security", truth())), EXTERNAL]
    return fields, conditions


def home():
    """One radio of a home access point, with the old driver."""
    width = F("Channel Width", "enm", "u25e", hidebydefault=1, values=channel_widths(home=True))
    return [*RADIO, tab("Wireless", inline=1), NETWORK_NAME, PLAIN_FREQUENCY, band(), width, FREQUENCY_MODE, COUNTRY,
            F("Antenna Gain", "number", "u28a", on="extant", postfix="dBi"), ANTENNA, WIFI_MAC, LISTED, LINE, SHARED_KEY,
            wps(on="cm2"), *guest()]


def both(name, first, second, **attrs):
    """One line with a value for each radio."""
    return F(name, "tuple", None, None, [first, second], sep=" ", separate=1, **attrs)


def heads(**attrs):
    return both("", F("2GHz", "label"), F("5GHz", "label"), **attrs)


def names(**attrs):
    return both("Network Name", F("Network Name for 2GHz", "string", "s25c", "ssid"), F("Network Name for 5GHz", "string", "s285", "ssid-5"), **attrs)


def home_dual():
    """Two radios of a home access point, with the old driver."""
    gap = {"postfix": " "}
    return [RADIO[0], hidden("wbands5", "number", "u1f7"), RADIO[1], hidden("wlan2", "number", "u289"), hidden("wlan5", "number", "u288"),
            tab("Wireless", inline=1), heads(**gap), names(**gap),
            both("Frequency", frequency("Frequency for 2GHz", "u25a", "u25d", frequencies("wlan2")),
                 frequency("Frequency for 5GHz", "u282", "u285", frequencies("wlan5")), postfix="MHz"),
            both("Band", band("Band for 2GHz"), band("Band for 5GHz", "u281", "wbands5"), **gap),
            both("Channel Width", F("Channel Width for 2GHz", "enm", "u25e", values=channel_widths(home=True)),
                 F("Channel Width for 5GHz", "enm", "u28e", values=channel_widths("wbands5", True)), hidebydefault=1, **gap),
            COUNTRY, both("Antenna Gain", F("Antenna Gain for 2GHz", "number", "u28a"), F("Antenna Gain for 5GHz", "number", "u28c"),
                          on="extant", postfix="dBi "),
            ANTENNA, LISTED, LINE, SHARED_KEY, wps(on="cm2"), *guest()]


def wave(*title):
    """A home access point with the current driver, which has few settings here."""
    return [tab("Wireless", inline=1), *title, NEW_COUNTRY, LINE, SHARED_KEY, wps(), *guest(limit=False)]


def mesh():
    low = static(n0="2ghz-b", n1="2ghz-onlyg", n2="2ghz-b/g", n6="2ghz-onlyn", n7="2ghz-b/g/n", n10="2ghz-g/n")
    high = static(n3="5ghz-a", n4="5ghz-onlyn", n5="5ghz-a/n", n8="5ghz-a/n/ac", n9="5ghz-onlyac", n11="5ghz-n/ac")
    return [hidden("haswps", "bool", "b325"), tab("Wireless", inline=1), heads(), names(),
            both("Band", F("Band for 2GHz", "enm", "u259", **{"def": 7}, sortbyvalue=1, values=low),
                 F("Band for 5GHz", "enm", "u281", **{"def": 11}, sortbyvalue=1, values=high)),
            FREQUENCY_MODE, COUNTRY, LINE, SHARED_KEY, wps(on="haswps")]


MESH_WPS = when("haswps", ("haswps", truth()))
LEVELS = [("#f55115", 18), ("#ff9800", 25), ("#89b66d", 32), ("#59d1cb", 39), ("#39b2e1", NONE)]


def curve(*lines, kind="integer", unit="dB", size=(), id="U320", **attrs):
    """A graph of the values one field holds."""
    value = {"type": kind, **({"postfix": unit} if unit else {})}
    model = {"name": "", "type": "multinumber", "id": id, **attrs.pop("flags", {}), "c": [{"type": kind}]}
    return F("", "graphbox", graphs=[{"type": "graph", "curves": [{"name": name, "value": value} for name in lines], **dict(size),
                                      "model": model, **attrs}])


STRENGTH = curve("Signal Strength", size=(("height", 110), ("length", 300), ("max", 90)), offset=100)


def meter():
    return F("Signal Strength", "graph", colors=[{"color": color, "level": level} for color, level in LEVELS], curves=[], max=90,
             model={"name": "", "type": "multinumber", "id": "U320", "c": [{"type": "integer"}]}, offset=100, width=85)


def person(address=False, network=False):
    """The columns of the table of local clients."""
    return [F("Name", "string", "s327", "name", width=80), F("MAC Address", "macaddr", "r1", "mac-address", width=115),
            *([F("Last IP", "ipaddr", "u29", "address", opt=1, ro=1, width=80)] if address else []),
            *([F("SSID", "string", "s328", "ssid", width=80)] if network else []),
            F("Uptime", "interval", "ua", "uptime", opt=1, ro=1, width=60), dict(F("", "integer", "u7", "signal", opt=1, ro=1, width=25), name=""),
            meter(), F("acl", "bool", "b322", "listed", nonpublic=1), F("wifi", "bool", "b326", "wireless", nonpublic=1),
            F("Guest", "flag", "b324", hint="G"), F("WiFi", "flag", "b326", hint="W"), F("ACL", "flag", "b322", hint="A")]


def strip(nodes):
    """The same fields without their properties, for a table that another tab serves."""
    return [{key: value for key, value in node.items() if key not in ("_key", "_read", "_write")} for node in nodes]


def clients(address=True, network=False, buttons=True):
    """Who is connected, with a graph and the access list buttons beside the table."""
    link = [{"dst": "MAC Address", "src": "MAC Address"}]
    flags = [F("noacl", "bool", "b322", inv=1, nonpublic=1, opt=1, ro=1), F("acl", "bool", "b322", nonpublic=1, opt=1, ro=1),
             F("wifi", "bool", "b326", nonpublic=1, opt=1, ro=1), hidden("MAC Address", "macaddr", "r1")]
    actions = [bar(opens("Copy To ACL", "Quick Set", "Copy To ACL", link, autostart=1, on="noacl"),
                   opens("Remove From ACL", "Quick Set", "Remove From ACL", link, autostart=1, on="acl"))]
    view = [*flags, STRENGTH, *(actions if buttons else []), when("noacl", ("noacl", truth()), ("wifi", truth()), live=False),
            when("acl", ("acl", truth()), live=False)]
    return [tab("Local Clients", inline=1), table((120, 102), strip(person(address, network)), view)]


def table(path, columns, view):
    # The table is read by its own path. Its columns are no fields of the form around it, which the engine
    # must not look for in an edit. A field that is read only and has a property of its own says so.
    return dict(F("", "table", None, None, columns, path=list(path), views=forms.public(view), _key="_table",
                  _read=lambda row: None), name="")


# ---- a client of an access point ----
STATES = static(n0="disabled", n1="searching for network", n2="connected to ess", n3="initializing", n100="searching for frequency",
                n101="detecting radar", n102="running ap", n103="tkip countermeasures", n200="nstreme-dual slave")


def network_columns():
    return [F("Address", "macaddr", "r1", "address", width=110), F("Network Name", "string", "s2", "ssid", width=60),
            F("Channel", "string", "s16", "channel", width=100), F("Protocol", "enm", "u321", values=PROTOCOLS, width=45),
            dict(F("", "integer", "u6", "signal", width=25), name=""), meter(), F("privacy", "flag", "b7", "private", hint="P"),
            F("routeros network", "flag", "ba", hint="R"), F("bridge", "flag", "b15", hint="B"),
            F("privacy2", "number", "b7", nonpublic=1), F("wds2", "number", "b14", nonpublic=1),
            F("bridge2", "number", "b15", nonpublic=1), F("ros2", "number", "ba", nonpublic=1)]


def station(kind):
    """The two faces of a client: a list of networks, and the link once it is connected."""
    title, off, on, field = kind.upper() + " Connect", kind + "discon", kind + "conn", kind + "status"
    link = [{"dst": "Network Name", "src": "Network Name"},
            {"conv": "secret_str", "dst": "WiFi Password", "presave": 1, "src": "WiFi Password"},
            *({"dst": name, "src": name} for name in ("WPA", "WDS", "ROS", "Bridge"))]
    view = [hidden("ssid", "string", "s2"), hidden("ssid2", "string", "s2", **{"def": "unknown"}), hidden("WPA", "number", "b7"),
            hidden("WDS", "number", "b14"), hidden("ROS", "number", "ba"), hidden("Bridge", "number", "b15"), STRENGTH, LINE,
            F("Network Name", "string", "s2", on="nossid"), password("WiFi Password", "sffffffff", on="wpa"),
            bar(opens("Connect", "Quick Set", title, link, autostart=1, on="ssid")),
            when("ssid", ("Network Name", isnot({"type": "string", "value": ""})), oron="orssid", live=False),
            when("orssid", ("ssid", isnot({"type": "string", "value": ""})), live=False),
            when("nossid", ("ssid2", {"type": "string", "value": ""}), live=False), when("wpa", ("WPA", number(1)))]
    sides = {"opt": 1, "ro": 1}
    graph = curve("Rx Signal", "Tx Signal", size=(("height", 100), ("max", 90)), offset=100, flags=sides)
    return [F("", "object", None, None, [
                RADIO[0], tab("Wireless", inline=1),
                F("", "autoset", None, None, [band(id="u1f8")]),
                F("", "autoset", None, None, [F("Channel Width", "enm", "u1f5", noautofix=1, values=channel_widths())]),
                F("", "autoset", None, None, [F("Country", "enm", "u1f4", noautofix=1, values=dynamic(88, 27))]),
                F("Antenna Gain", "number", "u1f9", on="extant", postfix="dBi"), hidden("defantennagain", "number", "u1fa"),
                table((120, 101), strip(network_columns()), view), EXTERNAL], on=off),
            F("", "object", None, None, [
                tab("Wireless", inline=1), F("Status", "enm", "ud2", "link", values=STATES, **sides), F("AP MAC", "macaddr", "rca", "link-mac", **sides),
                F("Network Name", "string", "scb", "link-ssid", **sides),
                F("Tx/Rx Signal Strength", "tuple", None, None, [F("", "integer", "ucd", **sides), F("", "integer", "ucc", "link-signal", **sides)],
                  postfix="dBm", **sides),
                F("Tx/Rx CCQ", "tuple", None, None, [F("", "number", "ucf", **sides), F("", "number", "uce", **sides)], postfix="%", **sides),
                F("Signal To Noise", "integer", "ud0", postfix="dB", **sides),
                F("Wireless Protocol", "enm", "ud1", "link-protocol", values=PROTOCOLS, **sides), graph, bar(button("Disconnect", 2))], on=on),
            hidden(field, "number", "u323", **{"def": NONE}, key=kind)], [when(on, (field, number(1))), when(off, (field, number(0)))]


# ---- mobile networks ----
RED, AMBER, YELLOW, GREEN, TOP = "#ff0000", "#ffb20d", "#ffff48", "#42d342", 0x7FFFFFFF


def gauge(name, id, steps, on, **attrs):
    marks = zip((RED, AMBER, YELLOW, GREEN) if len(steps) == 3 else (RED, YELLOW, GREEN),
                ("poor", "fair", "good", "excellent") if len(steps) == 3 else ("poor", "good", "excellent"), (*steps, TOP))
    return F(name, "numbar", id, colors=[{"color": color, "label": label, "level": level} for color, label, level in marks],
             on=on, opt=1, **attrs)


def modem():
    """The modem settings and the state of its connection."""
    shown, lost = {"postfix": "dBm"}, {"def": UNSET}
    ratio = {"max": 25, "postfix": "dB", **lost}
    levels = [("rsrp", "u3ed", 0), ("rssi", "u3ec", 0), ("rsrq", "u3ee", 0), ("sinr", "u3ef", 1), ("rscp", "u3f0", 1),
              ("ecio", "u3f1", 1), ("nrsinr", "u3f4", 1), ("nrrsrq", "u3f6", 0), ("nrrsrp", "u3f5", 0)]
    antennas = {0: "auto", 1: "main", 2: "div", 3: "both", 4: "none"}
    return [tab("LTE", inline=1), F("PIN", "secret", "s384", opt=1), F("APN", "string", "s385", opt=1, values=dynamic(120, 104)),
            hidden("hasext", "bool", "b388"), hidden("hasextscan", "bool", "b38b"),
            F("External Antenna", "enm", "u386", **{"def": 4}, on="antenna", values=chosen(antennas, {0: slot("hasextscan", truth())})),
            F("External Antenna Selected", "enm", "u387", on="autoantenna", opt=1, ro=1,
              values=static(n1="main", n2="div", n3="both", n4="none")),
            F("hasupgrade", "bool", "b389", nonpublic=1), F("lteiface", "number", "u38a", nonpublic=1),
            bar(opens("Upgrade LTE Firmware", "Interfaces", "LTE Firmware Upgrade", [{"dst": "Interface", "src": "lteiface"}],
                      autostart=1, on="hasupgrade")),
            tab("Status", inline=1), F("Current Operator", "string", "s3e9", opt=1, ro=1),
            F("Access Technology", "string", "s3f2", on="tech", opt=1, ro=1), F("Data Class", "string", "s3f3", on="class", opt=1, ro=1),
            gauge("RSSI", "u3ec", (10, 20, 30), "rssi", max=40, offset=95, **shown),
            gauge("RSRP", "u3ed", (5, 15, 25), "rsrp", max=30, offset=105, **shown),
            gauge("SINR", "u3ef", (0, 13, 20), "sinr", **ratio),
            gauge("RSRQ", "u3ee", (0, 50, 100), "rsrq", max=200, offset=200, postfix="dB", scale=10),
            gauge("RSCP", "u3f0", (15, 25, 40), "rscp", max=55, offset=100, **shown, **lost),
            gauge("EC/IO", "u3f1", (10, 14), "ecio", max=20, offset=20, postfix="dB", **lost), dict(LINE, on="nrrsrp"),
            gauge("NR RSRP", "u3f5", (5, 15, 25), "nrrsrp", max=30, offset=105, **shown),
            gauge("NR SINR", "u3f4", (0, 13, 20), "nrsinr", **ratio),
            gauge("NR RSRQ", "u3f6", (0, 50, 100), "nrrsrq", max=200, offset=200, postfix="dB", scale=10),
            *(hidden(name, "number", id, **({"def": UNSET, "opt": 1} if signed else {})) for name, id, signed in levels)]


def _modem_conditions():
    absent = [("rsrp", 0), ("rssi", 0), ("sinr", UNSET), ("rscp", UNSET), ("ecio", UNSET), ("rsrq", 0), ("nrsinr", UNSET),
              ("nrrsrp", 0), ("nrrsrq", 0)]
    empty = isnot({"type": "string", "value": ""})
    return [*(when(name, (name, isnot(number(value)))) for name, value in absent), when("antenna", ("hasext", truth())),
            when("autoantenna", ("External Antenna", number(0))), when("hasupgrade", ("hasupgrade", truth())),
            when("tech", ("Access Technology", empty)), when("class", ("Data Class", empty))]


# ---- the tabs ----
def show(mode=None):
    from openros_quick_ethernet import read
    import openros_quick_wireless as wireless
    if mode:
        return [wireless.read(mode)]
    return [{**read(), **wireless._services()}]


def save(request, reply, row):
    from openros_quick_ethernet import change
    # The Safe Mode snapshot this takes keeps every other writer out.
    change(forms.request_attrs(ETHERNET, request, forms.Names()))


def save_radio(title, mode):
    """An empty password field is no change as long as its box is ticked."""
    def run(request, reply, row):
        from openros_quick_wireless import change
        page_ = next(one for one in TABS if one["path"] == [120, title])
        attrs = forms.request_attrs(page_, request, forms.Names())
        for key, flag, id in ("passphrase", 0x26e, 0x263), ("guest-passphrase", 0x278, 0x27a):
            attrs.pop(key, None)
            typed = request.one(forms.S, id, b"")
            if typed or request.one(forms.B, flag, True) is False:
                attrs[key] = forms.text(typed.decode())
        change(mode, attrs)
    return run


def act(name, mode=None):
    def run(request, reply, row):
        import openros_quick_ethernet as quick
        import openros_quick_wireless as wireless
        getattr(quick, name)(wireless._state(mode)[0] if mode else None)
    return run


def join_network(request, reply, row):
    from openros_quick_wireless import connect
    connect(request.one(forms.S, 0x12c, b"").decode(), request.one(forms.S, 0x12d, b"").decode(), bool(request.one(forms.U, 0x12e, 0)))


def leave_network(request, reply, row):
    from openros_quick_wireless import disconnect
    disconnect()


LEASE = {3: "renew", 4: "release", 6: "reconnect"}


def needs(what):
    def refuse(request, reply, row):
        raise ValueError("This Quick Set mode needs " + what)
    return refuse


RADIO_NEEDED = needs("the older wireless driver. The radios of OpenROS are set up under WiFi, or with Home AP and CPE here")
MODEM_NEEDED = needs("an LTE modem, which is set up under Interfaces / LTE on OpenROS")


def page(title, bit, fields, conditions=(), lost=RADIO_NEEDED, commands=(), mode=None):
    """A tab. mode is the form of openros_quick_wireless behind it."""
    run = {ITEM_SET: save_radio(bit, mode) if mode else lost, **{cmd: lost for cmd in commands},
           **{cmd: act(name, mode) for cmd, name in LEASE.items()}}
    return T(title, "item", (120, bit), None, [*fields, *conditions], rows=(lambda: show(mode)) if mode else show, run=run,
             pred={"type": "quickset", "bit": bit})


GRID, SETTINGS = {"type": "gridcell"}, tab("Configuration", inline=1)
HOME_NAT = when("nat", NAT)
HOME_SFP = when("hassfp", ("sfp", truth()))
# The home tabs state these conditions once with the local network and once with the firewall.
AGAIN = [DHCP, ALL_FREE, *guards()]


def household(radio, *conditions, limits=True):
    """A home router: radio, clients, internet, local network, VPN and system."""
    return ([GRID, *radio, GRID, IFACES, SFP, hidden("Mode", "number", "u1", read=lambda row: "1"), tab("Internet", inline=1), PORT, internet(),
             INTERNET_MAC, *firewall(), *local(upnp=True), *vpn(), *system(identity=False)],
            [*conditions, HOME_NAT, *AGAIN, VPN_ON, HOME_SFP, *AGAIN])


def mobile(radio, *conditions, identity=False):
    """A router with an LTE uplink."""
    return ([GRID, *([*radio, GRID] if radio else []), *modem(), *([] if radio else [GRID]), tab("Internet", inline=1),
             F("IP Address", "ipaddr", "u3", ro=1), *firewall(), *local(upnp=True), *vpn(), *system(identity=identity)],
            [*conditions, *_modem_conditions(), HOME_NAT, *AGAIN, VPN_ON])


def _tabs():
    on = {"on": "routing"}
    cpe, cpe_when = station("cpe")
    ptp, ptp_when = station("ptp")
    ap, ap_when = classic()
    rate = {"values": static(n0="unlimited", n64000="64k", n128000="128k", n256000="256k", n512000="512k", n1000000="1M", n2000000="2M"),
            "postfix": "bits/s", "sortbyvalue": 1, "width": 70}
    limit = refused("unlimited", "Set the speed of this connection under Queues")
    simple = clients(address=False)
    wired = local(mapping=bar(MAPPING, on="nat"), **on)
    lte = {"lost": MODEM_NEEDED}
    choose = [F("Mode", "enm", "u258", compact=1, radio=1, values=static(n0="ap bridge", n1="station bridge", n3="bridge")),
              F("Frequency", "enm", "u259", values=static(n0="auto", n58320="58320", n60480="60480", n62640="62640")),
              F("SSID", "string", "s25a"), F("Password", "secret", "s25b"), LINE, WIFI_MAC,
              F("Connected To", "macaddr", "r2bc", opt=1, ro=1), F("Frequency", "number", "u2bd", opt=1, postfix="MHz", ro=1), LINE,
              curve("Signal", kind="number", unit="", size=(("height", 110), ("length", 300), ("max", 90))),
              curve("MCS", kind="number", unit="", size=(("height", 75), ("max", 15)), id="U2be")]
    ethernet = page("Ethernet", 6, [
        IFACES, SFP, SETTINGS, MODE, tab("Internet", inline=1, **on), PORT, internet(**on), INTERNET_MAC,
        tab("Bridge", inline=1, on="bridge"), bridged(on="bridge"), *wired, *vpn(), *system()], [VPN_ON, *ROUTED])
    ethernet["_run"][ITEM_SET] = save
    return [
        page("CPE", 1, [
            GRID, tab("Info", inline=1), F("WLAN MAC Address", "macaddr", "r14", "wlan-mac", ro=1), F("LAN MAC Address", "macaddr", "r15", "lan-mac", ro=1),
            *cpe, GRID, SETTINGS, MODE, tab("Wireless Network", inline=1, **on), internet(**on),
            F("Upload", "enm", "u11", None, [F("", "unit")], **on, **rate, **limit), F("Download", "enm", "u12", None, [F("", "unit")], **on, **rate, **limit),
            *local(whole=False, **on), tab("Bridge", inline=1, on="bridge"), bridged(on="bridge"), *bridge_all(on="bridgeall"), *system()],
            [*cpe_when, ROUTED[0], ROUTED[1], *ROUTED[3:]], mode="cpe"),
        page("PTP Bridge AP", 3, [GRID, *ap, GRID, SETTINGS, bridged(), *system()], ap_when),
        page("PTP Bridge CPE", 9, [GRID, *ptp, GRID, SETTINGS, bridged(), *system()], ptp_when, commands=(1, 2)),
        page("WISP AP", 2, [
            GRID, *ap, GRID, IFACES, SFP, SETTINGS, MODE, tab("Internet", inline=1, **on), PORT, internet(**on), INTERNET_MAC,
            *firewall(**on), tab("Bridge", inline=1, on="bridge"), bridged(on="bridge"), *local(**on), *vpn(), *system()],
            [*ap_when, VPN_ON, *ROUTED, *guards(ROUTER)]),
        page("Home AP", 4, *household([*home(), *clients()], GUEST_ON, WPS, EXTERNAL), commands=(9,)),
        page("Home AP", 17, *household([*wave(NETWORK_NAME), *simple], GUEST_ON), mode="home"),
        page("Home AP Dual", 7, *household([*home_dual(), *clients()], GUEST_ON, WPS, EXTERNAL), commands=(9,)),
        page("Home AP Dual", 15, *household([*wave(heads(postfix=" "), names(postfix=" ")), *simple], GUEST_ON), mode="dual"),
        page("Home Mesh", 13, *household([*mesh(), *clients(address=False, network=True, buttons=False)], MESH_WPS), commands=(9,)),
        page("LTE", 5, *mobile([], identity=True), **lte),
        page("LTE AP", 10, *mobile([*home(), *clients()], GUEST_ON, WPS, EXTERNAL), commands=(9,), **lte),
        page("LTE AP", 19, *mobile([*wave(NETWORK_NAME), *simple], GUEST_ON), commands=(9,), **lte),
        page("LTE AP Dual", 11, *mobile([*home_dual(), *clients()], GUEST_ON, WPS, EXTERNAL), commands=(9,), **lte),
        page("LTE AP Dual", 16, *mobile([*wave(heads(postfix=" "), names(postfix=" ")), *simple], GUEST_ON), commands=(9,), **lte),
        page("LTE Mesh", 18, *mobile([*mesh(), *clients(address=False, network=True, buttons=False)], MESH_WPS), commands=(9,), **lte),
        page("W60G", 12, [GRID, tab("Wireless", inline=1), *choose, GRID, SETTINGS, bridged(), *system()]),
        ethernet,
        page("CAP", 14, [IFACES, tab("Bridge", inline=1), bridged(), *bridge_all(), WIFI_MAC, *system()], [ALL_FREE]),
    ]


# ---- the table of clients and its access list ----
def _print(menu):
    from openros_management import ApiError, execute
    try:
        return execute(menu + "/print", {}, encrypted=True)[0]
    except (ApiError, ValueError):
        return []


def client_rows():
    leases = {str(row.get("mac-address", "")).lower(): row for row in _print("ip/dhcp-server/lease")}
    listed = {str(row.get("mac-address", "")).lower() for row in _print("interface/wifi/access-list")}
    rows = []
    for row in _print("interface/wifi/registration-table"):
        mac = row["mac-address"].lower()
        lease_ = leases.get(mac, {})
        rows.append({".id": row.get(".id", mac), "name": lease_.get("host-name", ""), "mac-address": mac, "ssid": row.get("ssid", ""),
                     "address": lease_.get("address"), "uptime": row.get("uptime"), "signal": row.get("signal"), "wireless": "yes",
                     "listed": "yes" if mac in listed else "no", "interface": row["interface"]})
    return rows


def _chosen(request):
    mac = request.one(forms.R, 1)
    if mac is None or len(mac) != 6:
        raise ValueError("Select a client first")
    return mac.hex(":")


def list_client(request, reply, row):
    from openros_management import execute
    mac = _chosen(request)
    found = next((row for row in client_rows() if row["mac-address"] == mac), None)
    if found is None:
        raise ValueError("This client is not connected any more")
    execute("interface/wifi/access-list/add", {"interface": found["interface"], "mac-address": mac, "action": "accept"}, encrypted=True)


def unlist_client(request, reply, row):
    from openros_management import execute
    mac = _chosen(request)
    found = [row for row in _print("interface/wifi/access-list") if str(row.get("mac-address", "")).lower() == mac]
    if not found:
        raise ValueError("This client is not in the access list")
    for one in found:
        execute("interface/wifi/access-list/remove", {".id": one[".id"]}, encrypted=True)


def network_rows():
    from openros_quick_wireless import AROUND
    return [{**row, ".id": row["address"], "channel": str(row.get("frequency", "")), "private": "yes" if row.get("security") else "no"}
            for row in AROUND.read()]


def access_points():
    """Names a client can pick for the mobile network."""
    return [{".id": row.get(".id"), "name": row["apn"]} for row in _print("interface/lte/apn") if row.get("apn")]


APNS = dict(T("", "map", (120, 104), None, [F("Name", "string", "sfe0010", "name")], rows=access_points, nameval="Name"), name="")


def join(title, bit, run=RADIO_NEEDED):
    return T(title, "doit", (120, bit), None, [
        NETWORK_FIELD, F("WPA", "number", "b12e"), F("WiFi Password", "string", "s12d"), F("WDS", "number", "b12f"),
        F("ROS", "number", "b131"), F("Bridge", "number", "b130")], cmd=1, hide=1, run={1: run})


NETWORK_FIELD = F("Network Name", "string", "s12c")
TABS = _tabs()
ETHERNET, CPE = (next(one for one in TABS if one["title"] == title) for title in ("Ethernet", "CPE"))
CPE["_run"][2] = leave_network
for one in TABS:
    if one["path"][1] in (15, 17):
        one["_run"][9] = needs("a push button method that OpenROS does not have. Give the device the WiFi password")


def window():
    from openros_winbox_wireless_wifi import ALL_COUNTRIES, OLD_COUNTRIES
    who = F("MAC Address", "macaddr", "r1")
    return W("Quick Set", [
        *TABS, join("CPE Connect", 1, join_network), join("PTP Connect", 9),
        T("Copy To ACL", "doit", (120, 102), None, [who], cmd=7, hide=1, run={7: list_client}),
        T("Remove From ACL", "doit", (120, 102), None, [who], cmd=8, hide=1, run={8: unlist_client}),
        {"title": "Upgrade", "type": "doit", "path": [24, 24], "cmd": 3, "hide": 1, "c": []},
        OLD_COUNTRIES, ALL_COUNTRIES,
        {key: value for key, value in APNS.items() if key != "title"}],
        selector=1)


TABLES = W("Quick Set Tables", [
    T("Local Clients", "map", (120, 102), None, person(True, True), rows=client_rows, ro=1),
    T("Networks", "map", (120, 101), None, network_columns(), rows=network_rows, ro=1)], _internal=1)


def modes():
    """The kinds of router Quick Set offers here, one bit each."""
    from openros_quick_wireless import modes as wireless
    return 1 << 6 | sum(1 << {"cpe": 1, "home": 17, "dual": 15}[mode] for mode in wireless())
