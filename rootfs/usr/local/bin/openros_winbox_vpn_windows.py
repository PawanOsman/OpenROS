# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox windows of PPP, IPsec, MPLS and OpenFlow."""
from openros_system_resources import SERIAL_NAMES
import openros_winbox_vpn_data as data
from openros_winbox_extra_fields import FILE_LISTS, G, field_is, none_of, number_is, slot, typed, when
from openros_winbox_forms import (
    ABOUT, BROKEN, ENABLE, F, LINE, REMARK, T, W, command, default, dynamic, static, tab)
from openros_winbox_vpn_ipsec import IPSEC
from openros_winbox_vpn_mpls import MPLS, MPLS_SETTINGS, VPLS
from openros_winbox_vpn_openflow import OPENFLOW
from openros_winbox_vpn_te import TRAFFIC_ENG

PROFILES, POOLS, QUEUES, V6_POOLS = dynamic(27, 102), dynamic(84, 2), dynamic(20, 9), dynamic(30, 1)
METHODS = static(n1="mschap2", n2="mschap1", n3="chap", n4="pap")
KEYS = dynamic(19, 1, pred=typed("type", 1))
# Interfaces that can carry Ethernet frames.
ETHERNET = dynamic(20, 0, pred=slot("caps", {"type": "bitmap", "mask": 2, "value": 2}))
DEFAULTED = static(n0="no", n1="yes", n4294967295="default")
REQUIRED = static(n0="no", n1="yes", n2="required", n4294967295="default")
YES = {"true": "yes", "false": "no"}
UNSET, PROFILE_OF_FORM = 0xFFFFFFFF, 0xFFFFFFFE
TLS12 = {"only-1.2": "only v1.2"}
SSTP_CIPHERS = {"aes256-sha": "AES256-SHA", "aes256-gcm": "AES256-GCM-SHA384"}
OVPN_CIPHERS = {"aes128-gcm": "aes 128 gcm", "aes192-gcm": "aes 192 gcm", "aes256-gcm": "aes 256 gcm"}
ALL_FOUR = data.ALL_METHODS


def lacks(name, kind, id, c=None, *, value=None, why="", key="", **attrs):
    """A feature that the router does not have. The value says so, and another one is refused. key: its menu:property."""
    def write(chosen, attrs):
        if chosen not in ("", value):
            raise ValueError(why or key and data.reason(*key.split(":")) or f"{name} is not available on OpenROS")
    return F(name, kind, id, None, c, read=lambda row: value, write=write, **attrs)


def unset(name, id, values, **attrs):
    """A choice that a profile leaves to the service."""
    node = lacks(name, "enm", id, value="default", radio=1, values=values, **attrs)
    return {**node, "def": UNSET}


def shown(key, value):
    return lambda row: row.get(key) or value


# ---- pieces the tabs share ----
def size(name, id, key, top=16384, **attrs):
    return F(name, "number", id, key, max=top, **attrs)


def mrru(id, **attrs):
    return G("MRRU", "number", id, "mrru", init=0, min=1500, max=16384, opt=1, read=shown("mrru", "0"), **attrs)


def methods(name, id, key, init=30, **attrs):
    return G(name, "set", id, key, init=init, values=METHODS, **attrs)


def any_method(id, **attrs):
    """Without a choice pppd answers every method."""
    return methods("Allow", id, "allow", read=lambda row: row.get("allow") or ALL_FOUR, **attrs)


def segments(chosen, attrs):
    if chosen not in ("yes", "default"):
        raise ValueError("The router fits the TCP segment size to every PPP link")


def chosen_profile(name, id, key, init=None, **attrs):
    return G(name, "enm", id, key, init=init, values=PROFILES, read=lambda row: row.get(key) or "default", **attrs)


def certificate(name, id, key, **attrs):
    return F(name, "enm", id, key, values=default(0, "none", KEYS), read=lambda row: row.get(key) or "none", **attrs)


def hidden(name, type="string"):
    """A field of the general interface tab that this type does not have."""
    return F(name, type, nonpublic=1, override=1)


def fixed_mtu():
    return F("L2 MTU", "number", "u10065", nonpublic=1, override=1, ro=1)


def layer2():
    return G("L2 MTU", "number", "u10065", init=1500, nonpublic=1, override=1)


def route(checkbox, distance, key="add-default-route", init=None):
    return [G("Add Default Route", "bool", checkbox, key, init=init),
            G("Default Route Distance", "number", distance, "default-route-distance", init=1, min=1, max=255, on="route")]


def cookies(**attrs):
    return static(n0=attrs.pop("zero", "0 bytes"), n4="4 bytes", n8="8 bytes")


DIGESTS = static(n0="md5", n1="sha1", n99="none")
ROUTED = when("route", field_is("Add Default Route", "bool", 1))
SECURED = when("ipsec", field_is("Use IPsec", "bool", 1))
STATIC_ONLY = when("nondyn", field_is("dynamic", "bool", 0), makero=1)


def link(title, number, own, change=None, **attrs):
    """One type of PPP interface. Its rows come from its own menu and join the shared interface table."""
    menu, prefix = data.LINKS[number]
    attrs = {"name": "Interface", "hide": 1, "inherit": "ppp", "nonpublic": 1, "prefix": prefix, **attrs}
    return T(title, "map", None, menu, [tab("General", combine=1), *own], typevalue=number, ident="interface",
             rows=data.links(number), change=change or data.saver(menu), **{k: v for k, v in attrs.items() if v is not None})


def binding(title, number, *extra, prepare=None, **attrs):
    return link(title, number, [fixed_mtu(), F("User", "string", "sb0005", "user", on="nondyn"), *extra, STATIC_ONLY],
                data.saver(data.LINKS[number][0], prepare=prepare, live=True), **attrs)


# What a new form contains before anyone touched it is no choice. The first value is what the router does.
ONE_METHOD = {"allow": ("mschap2", ALL_FOUR)}
SERVER_METHOD = {"authentication": ("mschap2", ALL_FOUR)}
CLIENT_SIZES = ("max-mtu", "max-mru", "mrru")
L2TPV3 = {"l2tpv3-cookie-length": ("", "0-bytes", "0"), "l2tpv3-digest-hash": ("", "md5"), "l2tpv3-circuit-id": ("",)}


def looking_at(number):
    return F("Interface", "enm", "ufe0001", "interface", values=dynamic(20, 0, pred=typed("type", number)))


def files_of(name, id, key):
    plain = typed("family", 1)
    return [F("Old " + name, "string", id, key, title=name, on="oldfileman", opt=1, values=dynamic(72, pred=plain)),
            F(name, "string", id, key, on="newfileman", opt=1, values=dynamic(72, 5, pred=plain))]


# ---- PPP ----
PPP = W("PPP", [
    T("Interface", "map", None, None, [
        tab("Status", combine=1),
        F("Uptime", "age", "ub0002", "link-uptime", opt=1, ro=1, _past=1),
        F("User", "string", "sb0005", "link-user", ro=1),
        F("Caller ID", "string", "sb0006", "link-caller", iplist=1, ro=1),
        F("Encoding", "string", "sb0003", "encoding", ro=1),
        F("VID", "number", "ub000f", "vlan-id", opt=1, ro=1),
        LINE,
        F("MTU", "number", "u10064", "actual-mtu", opt=1, ro=1),
        F("MRU", "number", "ub0007", "actual-mru", opt=1, ro=1),
        LINE,
        F("Local Address", "ipaddr", "ub0009", "link-local", opt=1, ro=1),
        F("Remote Address", "ipaddr", "ub000a", "link-remote", opt=1, ro=1),
        F("Local IPv6 Address", "ip6addr", "ab000c", "link-local6", opt=1, ro=1),
        F("Remote IPv6 Address", "ip6addr", "ab000d", "link-remote6", opt=1, ro=1),
        F("Hw. Crypto", "flag", "bb000b", hint="H"),
        {"type": "statusbar", "c": [F("Status", "string", "sb0004", "link-status")]},
    ], generic="ppp", inherit="iface", nonaddable=1, typeon="type", typevalue=UNSET),

    link("PPP Server", 19, [
        layer2(), G("Max MTU", "number", "uca", "max-mtu", init=1500, min=512, max=1600),
        G("Max MRU", "number", "ucd", "max-mru", init=1500, min=512, max=1600), mrru("ud3"), LINE,
        F("Port", "enm", "uc8", "port", values=dynamic(52, 1), alias=SERIAL_NAMES), F("Data Channel", "number", "ud4", "data-channel"),
        F("Modem Init", "string", "sd1", "modem-init", on="null", opt=1), F("Null Modem", "bool", "bd0", "null-modem"),
        tab("Dial in"), methods("Authentication", "uce", "authentication"), chosen_profile("Profile", "ucf", "profile"), LINE,
        F("Ring Count", "number", "ud2", "ring-count", on="null"),
        tab("Status", combine=1), F("Connect Speed", "number", "u131", "connect-speed", opt=1, ro=1),
        when("null", field_is("Null Modem", "bool", 0)),
    ], data.saver("interface/ppp-server", SERVER_METHOD, empty=("mrru", "data-channel", "ring-count"))),

    link("PPP Client", 20, [
        layer2(), G("Max MTU", "number", "uca", "max-mtu", init=1500, min=512, max=1600, on="adv"),
        G("Max MRU", "number", "ucd", "max-mru", init=1500, min=512, max=1600, on="adv"), mrru("ue1", on="adv"), LINE,
        F("Port", "enm", "uc8", "port", values=dynamic(52, 1), alias=SERIAL_NAMES), F("Data Channel", "number", "ue2", "data-channel", on="adv"),
        F("Info Channel", "number", "ue4", "info-channel", on="adv"),
        F("Modem Init", "string", "sd1", "modem-init", on="adv", opt=1),
        F("Null Modem", "bool", "bd0", "null-modem", on="adv"), LINE,
        F("APN", "string", "se5", "apn", opt=1), F("PIN", "secret", "se6", opt=1),
        tab("PPP"), F("Phone", "string", "sd3", "phone", on="adv", opt=1),
        G("Dial Command", "string", "se0", "dial-command", init="ATDT", on="adv"), {**LINE, "on": "adv"},
        F("User", "string", "scb", "user"), F("Password", "secret", "scc", "password", opt=1),
        F("Remote Address", "ipaddr", "ue7", "remote-address", opt=1),
        chosen_profile("Profile", "ucf", "profile", on="adv"),
        G("Keepalive Timeout", "number", "ue9", "keepalive-timeout", init=30, opt=1, optval=0), LINE,
        G("Dial On Demand", "bool", "bd5", "dial-on-demand", init=1), G("Use Peer DNS", "bool", "bde", "use-peer-dns", init=1),
        *route("bd6", "uea", init=1), LINE,
        any_method("udf", on="adv"),
        tab("Status", combine=1), F("Connect Speed", "number", "u131", "connect-speed", opt=1, ro=1),
        hidden("User"), hidden("Caller ID"),
        {"name": "Scan...", "type": "contextmenu", "autostart": 1, "link": [{"dst": "Interface"}], "open": "PPP", "tab": "PPP Scanner"},
        {"name": "Info...", "type": "contextmenu", "autostart": 1, "link": [{"dst": "Interface"}], "open": "PPP", "tab": "PPP Info"},
        {"name": "umode", "type": "toggle", "id": 1001, "modes": ["Simple Mode", "Advanced Mode"]},
        when("null", field_is("Null Modem", "bool", 0)),
        when("adv", {"on": "umode", "pred": number_is(1)}, hidedynamicly=1), ROUTED,
    ], data.saver("interface/ppp-client", None, data.ppp_client, empty=("mrru", "data-channel", "info-channel"))),

    command("PPP Scanner", "query", (27, 2), data.ppp_scan, [looking_at(20)], [
        F("Operator", "string", "sb", "operator", width=100), F("Code", "string", "sc", "code", width=60),
        F("Access Technology", "string", "s10", "access-technology", width=60),
        F("Signal Strength", "string", "sa", "signal-strength", opt=1, postfix="dBm", width=60),
        F("current", "flag", "bd", "current", band=1, hint="C"), F("available", "flag", "be", "available", band=1, hint="A"),
        F("forbidden", "flag", "bf", "forbidden", band=1, hint="F"),
    ], name="Cell Operator", nameval="Operator", _needs=("read", "test")),

    command("PPP Info", "action", (27, 2), data.ppp_info, [looking_at(20)], [
        F("Status", "string", "s7", "status"), F("PIN Status", "string", "s1", "pin-status"),
        F("Functionality", "string", "s8", "functionality"), LINE,
        F("Manufacturer", "string", "s2", "manufacturer", cols=10), F("Model", "string", "s3", "model"),
        F("Revision", "string", "s4", "revision"), F("Serial Number", "string", "s5", "serial-number"), LINE,
        F("Current Operator", "string", "s9", "current-operator"), F("PHY Cell ID", "number", "u15", "phy-cell-id"),
        F("Current Cell ID", "number", "u13", "current-cell-id"), F("IMSI", "string", "s16", "imsi"),
        F("Access Technology", "string", "s10", "access-technology"),
        F("Signal Strength", "string", "sa", "signal-strength", opt=1),
        F("Frame Error Rate", "string", "s12", "frame-error-rate"),
        F("RSRP", "integer", "u1a", "rsrp", opt=1, postfix="dBm"), F("RSRQ", "integer", "u1b", "rsrq", opt=1, postfix="dB"),
        G("sinr", "number", "u1c", "sinr", init=1 << 31, nonpublic=1, opt=1, ro=1),
        G("SINR", "numbar", "u1c", "sinr", init=1 << 31, max=25, on="sinr", opt=1, postfix="dB", colors=[
            {"color": "#ff0000", "label": "poor", "level": 0}, {"color": "#ffb20d", "label": "fair", "level": 13},
            {"color": "#ffff48", "label": "good", "level": 20}, {"color": "#42d342", "label": "excelent", "level": 0x7FFFFFFF}]),
        F("EARFCN", "number", "u2c", "earfcn", opt=1),
        when("sinr", {"on": "sinr", "pred": none_of(number_is(1 << 31))}, hidedynamicly=1),
    ], start=2, poll=1, cancel=3, hide=1, _needs=("read", "test")),

    T("PPTP Server", "item", (27, 21), "interface/pptp-server/server", [
        F("Enabled", "bool", "bc8", "enabled"), size("Max MTU", "uca", "max-mtu", 1500, min=512),
        size("Max MRU", "ucb", "max-mru", 1500, min=512), mrru("ucf"),
        F("Keepalive Timeout", "number", "uce", "keepalive-timeout", opt=1),
        chosen_profile("Default Profile", "ucc", "default-profile"),
        F("Authentication", "set", "ucd", "authentication", values=METHODS),
    ], change=data.settings("interface/pptp-server/server", {**SERVER_METHOD, "mrru": ("0",)})),
    binding("PPTP Server Binding", 10),
    link("PPTP Client", 11, [
        layer2(), G("Max MTU", "number", "uca", "max-mtu", init=1450, min=512, max=1500),
        G("Max MRU", "number", "ucb", "max-mru", init=1450, min=512, max=1500), mrru("udc"),
        tab("Dial Out"), F("Connect To", "union", None, "connect-to", [
            F("", "ipaddr", "ud8", zeroinvalid=1), F("", "string", "se0", min=1)], single=1), LINE,
        F("User", "string", "sd7", "user"), F("Password", "secret", "sd6", "password", opt=1),
        chosen_profile("Profile", "ud9", "profile", PROFILE_OF_FORM),
        G("Keepalive Timeout", "number", "ude", "keepalive-timeout", init=60, opt=1, optval=0),
        F("Use Peer DNS", "enm", "ue1", "use-peer-dns", values=static("no", "yes", "exclusively"), alias=YES), LINE,
        F("Dial On Demand", "bool", "bdd", "dial-on-demand"), *route("bda", "udf"), LINE,
        methods("Allow", "udb", "allow"), hidden("User"), hidden("Caller ID"), ROUTED,
    ], data.saver("interface/pptp-client", ONE_METHOD, empty=CLIENT_SIZES)),

    T("SSTP Server", "item", (27, 61), "interface/sstp-server/server", [
        F("Enabled", "bool", "b3", "enabled"), F("Port", "number", "u1", "port", min=1, max=65535),
        size("Max MTU", "u2", "max-mtu", 1600, min=512), size("Max MRU", "u5", "max-mru", 1600, min=512), mrru("ua"),
        F("Keepalive Timeout", "number", "u9", "keepalive-timeout", opt=1),
        chosen_profile("Default Profile", "u4", "default-profile"),
        F("Authentication", "set", "u6", "authentication", values=METHODS), LINE,
        certificate("Certificate", "u7", "certificate"),
        F("TLS Version", "enm", "ud", "tls-version", values=static("any", "", "only-1.2")),
        F("Verify Client Certificate", "bool", "b8", "verify-client-certificate"),
        F("PFS", "enm", "uf", "pfs", values=static("no", "yes", "required")),
        F("Ciphers", "set", "ue", "ciphers", values=static(n0="AES256-SHA", n1="AES256-GCM-SHA384"), alias=SSTP_CIPHERS,
          read=data.sstp_ciphers),
    ], change=data.settings("interface/sstp-server/server", {**SERVER_METHOD, "mrru": ("0",)})),
    binding("SSTP Server Binding", 51),
    link("SSTP Client", 52, [
        layer2(), G("Max MTU", "number", "u6", "max-mtu", init=1500, min=512, max=1600), mrru("ud"),
        tab("Dial Out"), F("Connect To", "addr", "m19", "connect-to", allow="46Dv", req=1),
        G("Port", "number", "u2", "port", init=443, min=1, max=65535),
        F("Proxy", "union", None, "proxy", [
            F("", "ipaddr", "u4", opt=1, zeroinvalid=1), F("", "ip6addr", "a18", opt=1, zeroinvalid=1),
            F("", "string", "s16", min=1)], opt=1, single=1),
        G("Proxy Port", "number", "u5", "proxy-port", init=443), certificate("Certificate", "uc", "client-certificate"),
        F("TLS Version", "enm", "u15", "tls-version", values=static("any", "", "only-1.2")),
        F("Verify Server Certificate", "bool", "b10", "verify-server-certificate"),
        G("Verify Server Address From Certificate", "bool", "b11", "verify-server-address-from-certificate", init=1),
        F("Add SNI", "bool", "b1b", "add-sni"), F("PFS", "enm", "u1c", "pfs", values=static("no", "yes", "required")),
        F("Ciphers", "set", "u1a", "ciphers", values=static(n0="AES256-SHA", n1="AES256-GCM-SHA384"), alias=SSTP_CIPHERS,
          read=data.sstp_ciphers), LINE,
        F("User", "string", "s7", "user"), F("Password", "secret", "s8", "password", opt=1),
        chosen_profile("Profile", "u9", "profile", PROFILE_OF_FORM),
        G("Keepalive Timeout", "number", "u3", "keepalive-timeout", init=60, opt=1, optval=0), LINE,
        F("Dial On Demand", "bool", "bf", "dial-on-demand"), *route("ba", "u12"), LINE,
        methods("Allow", "ub", "allow"), hidden("User"), hidden("Caller ID"), ROUTED,
    ], data.saver("interface/sstp-client", {
        **ONE_METHOD, "verify-server-address-from-certificate": ("true", "false")}, data.sstp_client, empty=CLIENT_SIZES)),

    T("L2TP Server", "item", (27, 31), "interface/l2tp-server/server", [
        tab("General"), F("Enabled", "bool", "bc8", "enabled"),
        F("Protocol", "enm", "udf", "protocol", values=static(n0="all", n2="l2tpv2", n3="l2tpv3")),
        size("Max MTU", "uca", "max-mtu", 65535, min=512), size("Max MRU", "ucb", "max-mru", 65535, min=512), mrru("uce"),
        F("Keepalive Timeout", "number", "ucf", "keepalive-timeout", opt=1),
        chosen_profile("Default Profile", "ucc", "default-profile"), lacks("Max Sessions", "number", "ud2", value="0", opt=1, key="interface/l2tp-server/server:max-sessions"),
        F("Authentication", "set", "ucd", "authentication", values=METHODS), LINE,
        F("Use IPsec", "enm", "ud0", "use-ipsec", values=static("no", "yes", "required"), read=data.l2tp_sealed),
        F("IPsec Secret", "secret", "sd1", "ipsec-secret", on="ipsec"), LINE,
        F("Caller ID Type", "enm", "ud4", "caller-id-type", values=static("ip address", "number"), read=lambda row: "ip-address"),
        F("One Session Per Host", "bool", "bd5", "one-session-per-host", read=shown("one-session-per-host", "false")),
        lacks("Allow Fast Path", "bool", "bd3", value="false", key="interface/l2tp-server/server:allow-fast-path"),
        tab("L2TPv3"), lacks("L2TPv3 Circuit ID", "string", "sd9", value="", key="interface/l2tp-server/server:l2tpv3-circuit-id"),
        F("L2TPv3 Cookie Length", "enm", "udb", "l2tpv3-cookie-length", values=cookies(zero="0"), read=lambda row: "0"),
        F("L2TPv3 Digest Hash", "enm", "ud8", "l2tpv3-digest-hash", values=DIGESTS, read=lambda row: "md5"),
        lacks("L2TPv3 Ether Interface List", "opt", "bdc", [F("", "enm", "udd", values=dynamic(20, 90))], key="interface/l2tp-server/server:l2tpv3-ether-interface-list"),
        when("ipsec", {"on": "Use IPsec", "pred": none_of(number_is(0))}),
    ], change=data.settings("interface/l2tp-server/server", {
        **L2TPV3, "protocol": ("l2tpv2",), "authentication": ("mschap2", "mschap2,chap"), "caller-id-type": ("ip-address",)},
        data.l2tp_server)),
    binding("L2TP Server Binding", 33),
    link("L2TP Client", 34, [
        G("Max MTU", "number", "uca", "max-mtu", init=1450, min=512, max=65535),
        G("Max MRU", "number", "ucb", "max-mru", init=1450, min=512, max=65535), layer2(), mrru("udc"),
        tab("Dial Out"), F("Connect To", "addr", "mfd", "connect-to", allow="46Dv", req=1), LINE,
        F("User", "string", "sd7", "user"), F("Password", "secret", "sd6", "password", opt=1),
        chosen_profile("Profile", "ud9", "profile", PROFILE_OF_FORM),
        G("Keepalive Timeout", "number", "ude", "keepalive-timeout", init=60, opt=1, optval=0),
        F("Src. Address", "ipaddr", "ue4", "src-address", opt=1),
        F("Random Source Port", "bool", "bfe", "random-source-port"),
        F("Use Peer DNS", "enm", "ue5", "use-peer-dns", values=static("no", "yes", "exclusively"), alias=YES), LINE,
        F("Use IPsec", "bool", "be1", "use-ipsec"), F("IPsec Secret", "secret", "se2", "ipsec-secret", on="ipsec"), LINE,
        F("Allow Fast Path", "bool", "be3"), LINE,
        F("Dial On Demand", "bool", "bdd"), *route("bda", "udf"),
        tab("Advanced"), methods("Allow", "udb", "allow"), LINE,
        F("L2TP Protocol Version", "enm", "ue6", "l2tp-protocol-version", values=static("l2tpv2", "l2tpv3 ip", "l2tpv3 udp")),
        F("L2TPv3 Circuit ID", "string", "se9", "l2tpv3-circuit-id", min=1, on="l2tpv3"),
        F("L2TPv3 Cookie Length", "enm", "ueb", "l2tpv3-cookie-length", values=cookies(), on="l2tpv3"),
        F("L2TPv3 Digest Hash", "enm", "ue8", "l2tpv3-digest-hash", values=DIGESTS, on="l2tpv3"),
        hidden("User"), hidden("Caller ID"), SECURED, ROUTED,
        when("l2tpv3", {"on": "L2TP Protocol Version", "pred": none_of(number_is(0))}, hidedynamicly=1),
    ], data.saver("interface/l2tp-client", {**L2TPV3, "l2tp-protocol-version": ("l2tpv2",)}, data.l2tp_client, empty=CLIENT_SIZES)),

    command("Export .ovpn", "action", (27, 53), data.ovpn_export, [
        F("Server", "enm", "u1ac", "server", values=dynamic(27, 54), width=70),
        F("Server Public Address (IP or DNS)", "string", "s1a8", "address"),
        *files_of("CA Certificate", "s1a9", "ca"), *files_of("Client Certificate", "s1aa", "cert"),
        *files_of("Client Certificate Key", "s1ab", "key"), *FILE_LISTS,
    ], [F("Progress", "string", "s194", "progress", ro=1)], start=421, poll=423, cancel=422, hide=1),

    binding("OVPN Server Binding", 45, hidden("MRU", "number"), prepare=data.ovpn_binding),
    link("OVPN Client", 44, [
        F("MAC Address", "macaddr", "r3e9", "mac-address", randomdef=1), layer2(),
        G("Max MTU", "number", "uca", "max-mtu", init=1500, min=64, max=65535),
        tab("Dial Out"), F("Connect To", "addr", "me8", "connect-to", allow="46Dv", req=1),
        G("Port", "number", "udc", "port", init=1194, min=1, max=65535),
        F("Mode", "enm", "udb", "mode", values=static("ip", "ethernet")),
        G("Protocol", "enm", "ue3", "protocol", init=0, values=static(n0="tcp", n1="udp")), LINE,
        F("User", "string", "sd7", "user"), F("Password", "secret", "sd6", "password", max=1000, opt=1),
        chosen_profile("Profile", "ud9", "profile", UNSET), LINE,
        certificate("Certificate", "udd", "certificate"),
        F("Verify Server Certificate", "bool", "be1", "verify-server-certificate"),
        F("TLS Version", "enm", "ue4", "tls-version", values=static(n0="any", n2="only v1.2"), alias=TLS12),
        F("Auth.", "enm", "ude", "auth", values=static(n1="sha1", n2="md5", n4="null", n8="sha256", n16="sha512", n32="sha384")),
        F("Cipher", "enm", "udf", "cipher", alias=OVPN_CIPHERS, values=static(
            n1="blowfish 128", n2="aes 128 cbc", n4="aes 192 cbc", n8="aes 256 cbc", n16="aes 128 gcm", n32="aes 192 gcm",
            n64="aes 256 gcm", n128="null")),
        G("Use Peer DNS", "enm", "ue2", "use-peer-dns", init=1, values=static("no", "yes", "exclusively"), alias=YES), LINE,
        F("Add Default Route", "bool", "bda", "add-default-route"),
        G("Disconnect Notify", "bool", "be5", "disconnect-notify", init=1, on="udp"),
        hidden("MRU", "number"), hidden("User"), hidden("Caller ID"),
        F("Don't Add Pushed Routes (route-nopull)", "bool", "bed", "don-t-add-pushed-routes-route-nopull"),
        F("tls auth", "flag", "bb000e", hint="T"), F("tls crypt", "flag", "bb0010", hint="T"),
        when("udp", {"on": "Protocol", "pred": number_is(1)}, hidedynamicly=1),
    ], data.saver("interface/ovpn-client", None, data.ovpn_client)),

    command("Import .ovpn", "action", (27, 53), data.ovpn_import, [
        *files_of("File Name", "s195", "file"), F("Skip Certificate Import", "bool", "b196", "skip"),
        F("Private Key Passphrase", "string", "s197", "passphrase"), F("OVPN Client User", "string", "s198", "user"),
        F("OVPN Client Password", "string", "s199", "password"), *FILE_LISTS,
    ], [F("Progress", "string", "s194", "progress", ro=1)], start=401, poll=403, cancel=402),

    binding("PPPoE Server Binding", 16, F("Service", "string", "s15", "service", on="nondyn"), tab("Status", combine=1),
            F("Service", "string", "s15", "service", ro=1),
            F("Interface", "enm", "u17", "interface", opt=1, ro=1, values=dynamic(20, 0)),
            F("Vlan ID", "number", "u19", "vlan-id", ro=1), treeon="Interface"),
    link("PPPoE Client", 18, [
        layer2(), G("Max MTU", "number", "u1", "max-mtu", init=0, min=512, max=16384, opt=1),
        G("Max MRU", "number", "u2", "max-mru", init=0, min=512, max=16384, opt=1), mrru("u12"), LINE,
        F("Interfaces", "multinumber", "U13", "interfaces", [F("", "enm", values=ETHERNET)], min=1),
        tab("Dial Out"), F("Service", "string", "sf", "service", opt=1), F("AC Name", "string", "s10", "ac-name", opt=1),
        F("Host Uniq", "opt", "b1d", "host-uniq", [F("", "raw", "r1c")]), LINE,
        F("User", "string", "s6", "user"), F("Password", "secret", "s5", "password", opt=1),
        chosen_profile("Profile", "u4", "profile"),
        G("Keepalive Timeout", "number", "u14", "keepalive-timeout", init=10, opt=1, optval=0), LINE,
        F("Dial On Demand", "bool", "b7", "dial-on-demand"), F("Use Peer DNS", "bool", "bd", "use-peer-dns"),
        *route("b8", "u15", init=1), LINE, any_method("u11"),
        tab("Status", combine=1), LINE, F("Active Links", "number", "ub0008", "active-links", ro=1),
        F("Active Service Name", "string", "s1a", "active-service-name", ro=1),
        F("Active AC Name", "string", "s19", "active-ac-name", ro=1),
        F("AC MAC Address", "macaddr", "r1b", "active-ac-mac", opt=1, ro=1), hidden("User"), hidden("Caller ID"),
        {"name": "PPPoE Scan", "type": "contextmenu", "autostart": 1, "open": "PPP", "tab": "PPPoE Scan",
         "link": [{"conv": "u32vector_u32", "dst": "Interface", "src": "Interfaces"}]},
        BROKEN, ROUTED,
    ], data.saver("interface/pppoe-client", empty=CLIENT_SIZES)),

    command("PPPoE Scan", "query", (27, 15), data.pppoe_scan,
            [F("Interface", "enm", "u1", "interface", values=ETHERNET)],
            [F("Service", "string", "s1", "service", width=60), F("MAC Address", "macaddr", "r2", "mac-address", width=100),
             F("AC Name", "string", "s3", "ac-name", width=60)], name="PPPoE AC", nameval="MAC Address", _needs=("read", "test")),

    T("PPPoE Servers", "map", (27, 12), "interface/pppoe-server/server", [
        F("Service Name", "string", "s1", "service-name", width=70),
        F("Interface", "enm", "u2", "interface", values=default(PROFILE_OF_FORM, "<l2tp>", ETHERNET), width=80),
        G("Max MTU", "number", "ua", "max-mtu", init=0, min=512, max=16384, opt=1, width=55),
        G("Max MRU", "number", "ub", "max-mru", init=0, min=512, max=16384, opt=1, width=55), mrru("u11", width=55),
        G("Keepalive Timeout", "number", "ue", "keepalive-timeout", init=10, opt=1, optval=0),
        chosen_profile("Default Profile", "ud", "default-profile", width=70),
        F("Accept Empty Service", "bool", "b18", "accept-empty-service"),
        F("One Session Per Host", "bool", "bf", "one-session-per-host"),
        F("Max Sessions", "number", "u10", "max-sessions", opt=1),
        F("PADO Delay", "number", "u12", max=10000, opt=1, postfix="ms"),
        methods("Authentication", "uc", "authentication", width=100),
        F("PPPoE Over VLAN Range", "multinumberrange", "U1c", "pppoe-over-vlan-range",
          [F("", "numberrange", min=1, max=4094)], width=100),
        F("Accept Untagged", "bool", "b1d", "accept-untagged"), REMARK, ENABLE, BROKEN, ABOUT,
    ], name="PPPoE Service", nameval="Service Name", prefix="service",
      change=data.saver("interface/pppoe-server/server", {**SERVER_METHOD, "accept-empty-service": ("true", "false")},
                        data.pppoe_server, empty=CLIENT_SIZES)),

    T("OVPN Servers", "map", (27, 54), "interface/ovpn-server/server", [
        F("Name", "string", "sfe0010", "name", width=70), F("Port", "number", "uc9", "port", min=1, max=65535, width=55),
        F("Mode", "enm", "ucd", "mode", values=static("ip", "ethernet"), width=55),
        G("Protocol", "enm", "ud5", "protocol", init=0, values=static(n0="tcp", n1="udp"), width=55),
        F("Netmask", "netmask", "uce", "netmask", width=70), F("MAC Address", "macaddr", "rcf", "mac-address", width=100),
        F("Max MTU", "number", "uca", "max-mtu", min=64, max=65535, width=50),
        F("Keepalive Timeout", "number", "ud0", "keepalive-timeout", opt=1, width=50),
        chosen_profile("Default Profile", "ucc", "default-profile", width=70),
        F("Certificate", "enm", "ud1", "certificate", values=KEYS, width=70),
        F("Require Client Certificate", "bool", "bd2", "require-client-certificate", width=50),
        F("TLS Version", "enm", "ud6", "tls-version", values=static(n0="any", n2="only v1.2"), alias=TLS12, width=50),
        F("Authentication", "set", "ud3", "authentication", width=100,
          values=static("sha1", "md5", "null", "sha256", "sha512", "sha384")),
        F("Cipher", "set", "ud4", "cipher", alias=OVPN_CIPHERS, width=100, values=static(
            "blowfish 128", "aes 128 cbc", "aes 192 cbc", "aes 256 cbc", "aes 128 gcm", "aes 192 gcm", "aes 256 gcm", "null")),
        G("Key Renegotiate Sec", "number", "uee", "key-renegotiate-sec", init=3600, width=50),
        F("Redirect Gateway", "set", "uec", "redirect-gateway", values=static("disabled", "def1", "ipv6"), width=70,
          read=lambda row: {"both": "def1,ipv6"}.get(row.get("redirect-gateway"), row.get("redirect-gateway"))),
        F("Push Routes", "string", "sef", "push-routes", width=100),
        G("VRF", "enm", "uf0", "vrf", init=0, values=dynamic(20, 101)),
        F("User Authentication Method", "enm", "uf2", "user-authentication-method", values=static(n2="mschap2", n16="pap"), width=50),
        F("Enable Tun IPv6", "bool", "be9", "enable-tun-ipv6", width=50),
        F("Tun Server IPv6", "ip6addr", "aea", "tun-server-ipv6", width=70),
        F("Server IPv6 Prefix Length", "number", "ueb", "server-ipv6-prefix-length", min=1, max=128, width=50),
        F("Push Routes IPv6", "string", "sf3", "push-routes-ipv6", width=100), REMARK, ENABLE,
        {"name": "Export .ovpn", "type": "contextmenu", "link": [{"dst": "Server"}], "open": "PPP", "tab": "Export .ovpn"},
    ], name="OVPN Server", nameval="Name", prefix="ovpn-server",
      change=data.saver("interface/ovpn-server/server", None, data.ovpn_server, empty=("port", "max-mtu"))),

    T("Secrets", "map", (27, 101), "ppp/secret", [
        F("Name", "string", "s1", "name", min=1, width=70), F("Password", "secret", "s2", "password", opt=1, width=70),
        F("Service", "enm", "u3", "service", alias={"ppp": "async"}, width=55, values=static(
            n0="any", n1="async", n2="pptp", n3="pppoe", n5="l2tp", n6="ovpn", n7="sstp")),
        F("Caller ID", "string", "s4", "caller-id", iplist=1, opt=1, width=80), chosen_profile("Profile", "u5", "profile", width=70), LINE,
        F("Local Address", "opt", "b6a", "local-address", [F("", "ipaddr", "u6")], width=85),
        F("Remote Address", "opt", "b6b", "remote-address", [F("", "ipaddr", "u7")], width=85),
        F("Remote IPv6 Prefix", "opt", "b6f", "remote-ipv6-prefix", [F("", "network6", "ab", deflen=0, maskid="uc")], on="ipv6"), LINE,
        F("Routes", "string", "s8", "routes", opt=1, width=60), F("IPv6 Routes", "string", "se", "ipv6-routes", on="ipv6", opt=1), LINE,
        F("Limit Bytes In", "bigunit", "q9", "limit-bytes-in", opt=1), F("Limit Bytes Out", "bigunit", "qa", "limit-bytes-out", opt=1), LINE,
        F("Last Logged Out", "dateandtime", "ud", "last-logged-out", read=data.logged_out, opt=1, ro=1, width=130),
        F("Last Caller ID", "string", "sf", opt=1, ro=1, width=80),
        F("Last Disconnect Reason", "enm", "u10", opt=1, ro=1, width=60, values=static(
            "", "peer request", "hung up", "", "idle timeout", "session timeout", "reset", "reboot", "port error", "nas error",
            "nas request")),
        ENABLE, REMARK, {"name": "ipv6", "type": "cond", "hide": 1, "c": [{"pred": {"type": "addon", "value": "ipv6"}}]},
    ], name="PPP Secret", nameval="Name", prefix="ppp"),

    T("PPP Authentication&Accounting", "item", (27, 104), "ppp/aaa", [
        F("Use Radius", "bool", "b1", "use-radius"),
        F("Accounting", "bool", "b2", "accounting"),
        lacks("Use Circuit ID in NAS Port ID", "bool", "b4", value="false", key="ppp/aaa:use-circuit-id-in-nas-port-id"),
        lacks("Enable IPv6 Accounting", "bool", "b5", value="false", key="ppp/aaa:enable-ipv6-accounting"), LINE,
        F("Interim Update", "interval", "u3", "interim-update", opt=1),
    ]),

    T("Profiles", "map", (27, 102), "ppp/profile", [
        tab("General"), F("Name", "string", "s1", "name", min=1, on="def", width=90),
        F("Local Address", "opt", "b6b", "local-address", [F("", "union", c=[
            F("", "ipaddr", "u7"), F("", "enm", "u8", values=POOLS)], single=1)], width=90),
        F("Remote Address", "opt", "b6e", "remote-address", [F("", "union", c=[
            F("", "ipaddr", "ua"), F("", "enm", "u9", values=POOLS)], single=1)], width=90),
        F("Remote IPv6 Prefix Pool", "string", "s36", "remote-ipv6-prefix-pool", on="ipv6", opt=1, values=V6_POOLS),
        F("Remote IPv6 Prefix Reuse", "opt", "b92", "remote-ipv6-prefix-reuse", [F("", "bool", "b42")], on="ipv6"),
        F("DHCPv6 PD Pool", "string", "s21", "dhcpv6-pd-pool", on="ipv6", opt=1, values=V6_POOLS),
        lacks("DHCPv6 Use Radius", "opt", "b91", [F("", "bool", "b41")], on="ipv6",
              why="The DHCPv6 server of this router has no way to ask a RADIUS server"),
        F("DHCPv6 Lease Time", "opt", "b90", "dhcpv6-lease-time", [F("", "interval", "u40")], on="ipv6"), LINE,
        lacks("Bridge", "opt", "b80", [F("", "enm", "u1c", values=dynamic(20, 0, pred=typed("type", 12)))], width=60, key="ppp/profile:bridge"),
        lacks("Bridge Port Priority", "opt", "b87", [G("", "number", "u23", init=128, max=255, postfix="hex", radix=16)], key="ppp/profile:bridge-port-priority"),
        lacks("Bridge Path Cost", "opt", "b88", [F("", "number", "u24", min=1, max=200000000)], key="ppp/profile:bridge-path-cost"),
        lacks("Bridge Horizon", "opt", "b8c", [G("", "number", "u28", init=1, min=1)], key="ppp/profile:bridge-horizon"),
        {**lacks("Bridge Learning", "enm", "u37", value="default", values=DEFAULTED, key="ppp/profile:bridge-learning"), "def": UNSET},
        lacks("Bridge Port VID", "opt", "b8e", [G("", "number", "u3c", init=1, min=1, max=4094)], key="ppp/profile:bridge-port-vid"),
        lacks("Bridge Port Trusted", "opt", "b8f", [F("", "bool", "b3d")], key="ppp/profile:bridge-port-trusted"), LINE,
        F("Incoming Filter", "opt", "b74", "incoming-filter", [F("", "string", "s10", values=dynamic(20, 2))]),
        F("Outgoing Filter", "opt", "b75", "outgoing-filter", [F("", "string", "s11", values=dynamic(20, 2))]),
        F("Address List", "multistring", "S22", "address-list", [F("", "string", values=dynamic(20, 34))]),
        F("Interface List", "opt", "b8d", "interface-list", [F("", "enm", "u35", values=dynamic(20, 90))]), LINE,
        F("DNS Server", "multiipaddr", "U15", "dns-server", [F("", "ipaddr")], max=2),
        F("WINS Server", "multiipaddr", "U13", "wins-server", [F("", "ipaddr")], max=2),
        G("Change TCP MSS", "enm", "u1b", init=UNSET, radio=1, values=DEFAULTED,
          read=lambda row: "yes" if row["default"] else "default", write=segments),
        unset("Use UPnP", "u32", DEFAULTED),
        tab("Protocols"), G("Use IPv6", "enm", "u1e", "use-ipv6", init=1, on="ipv6", radio=1, values=REQUIRED,
                            read=lambda row: row.get("use-ipv6") or ("yes" if row["default"] else "default")),
        unset("Use MPLS", "u1f", REQUIRED),
        unset("Use Compression", "u17", DEFAULTED),
        G("Use Encryption", "enm", "u18", "use-encryption", init=UNSET, radio=1, values=REQUIRED),
        tab("Limits"), F("Session Timeout", "opt", "b66", "session-timeout", [F("", "interval", "u2")]),
        F("Idle Timeout", "opt", "b67", "idle-timeout", [F("", "interval", "u3")]), LINE,
        F("Rate Limit (rx/tx)", "opt", "b7a", "rate-limit", [F("", "string", "s16")], width=60), LINE,
        G("Only One", "enm", "u19", "only-one", init=UNSET, radio=1, values=DEFAULTED, width=60, read=shown("only-one", "default")),
        tab("Queue"), F("Insert Queue Before", "opt", "b89", "insert-queue-before", [G("", "enm", "u25", init=UNSET, values={
            "type": "pair", "c": [QUEUES, static(n0="first", n4294967295="bottom")]})]),
        F("Parent Queue", "opt", "b8a", "parent-queue", [F("", "enm", "u26", values=default(0, "none", QUEUES))]),
        F("Queue Type Rx/Tx", "opt", "b8b", "queue-type", [F("Queue Type Rx/Tx", "tuple", c=[
            G("Upload Queue Type", "enm", "u3f", init=PROFILE_OF_FORM, values=dynamic(20, 10)),
            G("Download Queue Type", "enm", "u3e", init=PROFILE_OF_FORM, values=dynamic(20, 10)),
        ], postfix=" ", sep=" ", separate=1)]),
        tab("Up"), F("On Up", "script", "s33", "on-up"), tab("Down"), F("On Down", "script", "s34", "on-down"),
        {"type": "preset"}, REMARK, when("def", field_is("default", "bool", 0), makero=1),
        {"name": "ipv6", "type": "cond", "hide": 1, "c": [{"pred": {"type": "addon", "value": "ipv6"}}]},
    ], name="PPP Profile", nameval="Name", prefix="profile", rows=data.profiles,
       change=data.by_reference("ppp/profile")),

    T("Active Connections", "map", (27, 103), None, [
        tab("General"), F("Name", "string", "s1", "name", width=70),
        F("Service", "enm", "u2", "service", alias={"ppp": "async"}, width=45, values=static(
            n0="any", n1="async", n2="pptp", n3="pppoe", n5="l2tp", n6="ovpn", n7="sstp")),
        F("Caller ID", "string", "s3", "caller-id", iplist=1, width=75), F("Encoding", "string", "s5", "encoding", width=55),
        F("Address", "ipaddr", "u7", "address", width=90), F("Uptime", "age", "u6", "uptime", width=60, _past=1),
        F("Session ID", "number", "ub", "session-id", postfix="hex", radix=16),
        F("Limit Bytes In", "bignumber", "q9", "limit-bytes-in", opt=1, ro=1), F("Limit Bytes Out", "bignumber", "qa", "limit-bytes-out", opt=1, ro=1),
        F("local", "flag", "b8", "radius", band=1, hint="L", inv=1), F("RADIUS", "flag", "b8", "radius", band=1, hint="R"),
        {"name": "Ping", "type": "contextmenu", "autostart": 1, "group": "Tools", "open": "Ping", "tab": "Ping",
         "link": [{"dst": "Ping To", "src": "Address"}]}, REMARK,
    ], name="PPP Active User", nameval="Name", removable=1, ro=1, rows=data.sessions, change=data.end_session),

    link("L2TP Ethernet", 73, [
        G("Max MTU", "number", "uca", "max-mtu", init=0, min=512, max=65535, opt=1, width=60),
        F("Connect To", "addr", "mfd", "connect-to", allow="46Dv", opt=1, req=1, width=60),
        F("MAC Address", "opt", "bec", "mac-address", [F("", "macaddr", "r3e9")]),
        F("Unmanaged Mode", "bool", "bf8", "unmanaged-mode"),
        F("Local Address", "union", None, "local-address", [F("", "ipaddr", "ue4"), F("", "ip6addr", "af1")], on="unman", single=1),
        LINE, F("Use Ipsec", "bool", "be1"), F("Ipsec Secret", "secret", "se2"), LINE,
        G("L2TP Protocol Version", "enm", "ue6", "encapsulation", init=2, values=static("", "l2tpv3 ip", "l2tpv3 udp"),
          alias={"ip": "l2tpv3 ip", "udp": "l2tpv3 udp"}),
        F("Cookie Length", "enm", "ueb", "cookie-length", values=cookies(zero="0"), alias={"4-bytes": "4 bytes", "8-bytes": "8 bytes"}),
        F("Digest Hash", "enm", "ue8", "l2tpv3-digest-hash", values=DIGESTS), F("Circuit ID", "string", "se9"),
        F("Use L2 Specific Sublayer", "bool", "bf0", "use-l2-specific-sublayer"), F("Allow Fast Path", "bool", "be3"),
        tab("Unmanaged", on="unman"),
        F("Local Tunnel Id", "number", "uf2", "local-tunnel-id", max=65535, on="unman", opt=1),
        F("Local Session Id", "number", "uf3", "local-session-id", max=65535, on="unman", opt=1),
        F("Remote Tunnel Id", "number", "uf4", "remote-tunnel-id", max=65535, on="unman", opt=1),
        F("Remote Session Id", "number", "uf5", "remote-session-id", max=65535, on="unman", opt=1),
        F("Peer Cookie", "string", "sf6", "peer-cookie", max=16, on="unman", opt=1),
        F("Send Cookie", "string", "sf7", "send-cookie", max=16, on="unman", opt=1),
        tab("Status", combine=1), F("Active Circuit ID", "string", "s130002", ro=1),
        F("Active Cookie Length", "opt", None, "cookie-length", [F("", "number", "u130003")], ro=1,
          read=lambda row: row.get("cookie-length", "0")[0]),
        F("Header Format", "string", "s130004", ro=1), F("L2 Sublayer", "bool", "b130005", "use-l2-specific-sublayer", ro=1),
        F("Active Remote Session ID", "opt", None, "remote-session-id", [F("", "number", "u130006")], ro=1),
        F("Active Local Session ID", "opt", None, "local-session-id", [F("", "number", "u130007")], ro=1),
        F("Control Connection ID", "opt", None, "local-tunnel-id", [F("", "number", "u130008")], ro=1),
        F("Peer Address", "string", "s13000a", "connect-to", ro=1), F("Encoding", "string", "s13000b", ro=1),
        F("Uptime", "age", "u13000c", ro=1), {"type": "statusbar", "c": [F("Status", "string", "s130001", "status")]},
        F("unmanaged", "flag", "b130009", "unmanaged-mode", hint="U"),
        when("unman", field_is("Unmanaged Mode", "bool", 1), hidedynamicly=1),
    ], data.saver("interface/l2tp-ether", {
        "l2tpv3-digest-hash": L2TPV3["l2tpv3-digest-hash"], "unmanaged-mode": ("true",)}, data.l2tp_ether, empty=("max-mtu",)),
        inherit="iface", hide=None, nonpublic=None),

    T("L2TP Secrets", "map", (27, 33), "interface/l2tp-server/l2tp-secret", [
        F("Address", "union", None, "address", [F("Address", "network", "u1", maskid="u2"),
                                               F("IPv6 Address", "network6", "a4", deflen=0, maskid="u5")], width=120),
        F("Secret", "secret", "s3", "secret", width=80), REMARK,
    ], name="L2TP Secret", nameval="Address"),
], icon=17, prio=101)

WINDOWS = [PPP, IPSEC, MPLS, VPLS, TRAFFIC_ENG, MPLS_SETTINGS, OPENFLOW]
