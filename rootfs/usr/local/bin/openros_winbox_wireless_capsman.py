# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The older CAPsMAN window. OpenROS has one controller for its access points, so this window shows the profiles,
the rules and the CAPs of the WiFi window in the words of the older one."""
from __future__ import annotations

import openros_winbox_forms as forms
from openros_winbox_forms import ENABLE, F, INTERFACES, LINE, REMARK, T, W, command, default, dynamic, pair, static, tab
from openros_winbox_wireless_legacy import (OLD_BANDS, RATES, READ, VHT, band_choice, enum, extension, keep_suites, never, number_in,
                                            level, older_suites, ordered, spans, suites_for, times, tuned)
from openros_winbox_wireless_quickset import isnot, number, opens, refused, slot, truth
from openros_winbox_wireless_wifi import (ANY_RADIO, BRIDGES, CONFIG, COUNTRY_NAME, DATAPATH, OPENFLOW, OWN_CERTIFICATES, PROVISIONING,
                                          configurations, controller, countries, country_name, fixed, grace, in_range, limit,
                                          networks_of, opt, printed, provision, ranges, rename_cap, saves, settled, timed, upgrade_cap, watch, whole)

CAPS = "caps-man"
MADE = dynamic(20, 0, pred=slot("type", number(61)))
CA = dynamic(19, 1, pred=slot("Type", number(2)))
CHAINS = static(*"0123")
TAGS = static(n0="no tag", n1="use tag", n2="use service tag")
SPEEDS = static(**{f"n{n}": name for n, name in RATES.items()})
PLACES = static(**{f"n{n}": word for n, word in enumerate((
    "disabled", "Ce", "eC", "Ceee", "eCee", "eeCe", "eeeC", "XX", "XXXX", *("e" * n + "C" + "e" * (7 - n) for n in range(8)), "X" * 8))})
OLDER_BANDS = static(**{f"n{n}": word for n, word in enumerate((
    "2ghz-b", "2ghz-onlyg", "2ghz-b/g", "5ghz-a", "5ghz-onlyn", "5ghz-a/n", "2ghz-onlyn", "2ghz-b/g/n", "5ghz-a/n/ac", "5ghz-onlyac",
    "2ghz-g/n", "5ghz-n/ac"))})


def tied(name, id, values, key, **attrs):
    """A profile another one names."""
    return opt(name, F("", "enm", id, values=values), key, width=80, **attrs)


def held(nodes):
    """A CAP shows what its configuration says."""
    shown = []
    for node in nodes:
        if node["type"] in ("opt", "multinumber") and node.get("name") not in ("Skip DFS Channels", "Interface List"):
            node = {**node, "showdef": 1}
        shown.append({key: found for key, found in node.items() if key not in ("_key", "_read", "_write")})
    return shown


# ---- the groups of settings ----
def older_country(new, attrs):
    code = next((code for code, name in countries().items() if name.lower() == new), None)
    if new not in ("", "no_country_set") and code is None:
        raise ValueError("Unknown country")
    attrs["country"] = code or ""


def radio_part():
    seconds_ = {"low": 0, "high": 1500, "postfix": "s", "scale": 100}
    return [opt("Mode", enum("", "u1003", n0="ap"), **fixed("ap", "A CAP is always an access point")),
            opt("SSID", F("", "string", "s1004", max=32), "ssid", width=100), opt("Hide SSID", F("", "bool", "b1005"), "hide-ssid", width=60),
            opt("Load Balancing Group", F("", "string", "s1013", values=dynamic(88, 163)), "load-balancing-group", width=60), LINE,
            opt("Distance", F("", "enm", "u1014", None, [F("", "number")], values=static(n0="indoors", n4294967295="dynamic"), postfix="km")),
            opt("Hw. Retries", F("", "number", "u1015", max=15)),
            opt("Hw. Protection Mode", enum("", "u1016", "none", "rts cts", "cts to self")),
            opt("Frame Lifetime", F("", "fixedpoint", "u1017", **seconds_)), opt("Disconnect Timeout", F("", "fixedpoint", "u1018", **seconds_)),
            opt("Keepalive Frames", enum("", "b101a", "enabled", "disabled")), LINE,
            opt("Country", F("", "enm", "u1012", values=dynamic(88, 35)), width=60, write=older_country,
                read=lambda row: (country_name(row.get("country")) or "").lower() or None),
            opt("Installation", enum("", "u101b", n0="any", n1="indoor", n2="outdoor"), width=45), LINE,
            opt("Max Station Count", F("", "number", "u1006", min=1, max=2007), "max-clients"),
            opt("Multicast Helper", enum("", "u1007", "default", "disabled", "full"), write=copies,
                read=lambda row: {True: "full", False: "disabled"}.get(row.get("multicast-enhance"))), LINE,
            opt("HT Tx Chains", F("", "set", "u100e", compact=1, values=CHAINS), "tx-chains"),
            opt("HT Rx Chains", F("", "set", "u100f", compact=1, values=CHAINS), "chains"),
            opt("HT Guard Interval", enum("", "u1011", "any", "long"))]


def copies(new, attrs):
    attrs["multicast-enhance"] = {"full": "yes", "disabled": "no"}.get(new, "")


def one(new, attrs):
    if new and not new.isdecimal():
        raise ValueError("Choose one frequency in whole MHz. OpenROS does not search for a free channel by itself")
    attrs["frequency"] = new


def second(new, attrs):
    attrs["secondary-frequency"] = "" if new == "disabled" else new


def placed(row):
    if not row.get("channel-width"):
        return None
    if not row.get("frequency") and row["channel-width"] != "20mhz":
        return "XX" if row["channel-width"] == "40mhz" else "XXXX"
    return extension(row)


def channel_part(wide=False):
    width, mhz = {"width": 100} if wide else {}, {"postfix": "MHz", "scale": 1000, "trimzeros": 1}
    return [F("Frequency", "multinumber", "U6008", "frequency", [F("", "fixedpoint", inlinepostfix=1, **mhz)], opt=1, width=100, write=one),
            F("Secondary Frequency", "multinumber", "U6009", "secondary-frequency", [
                F("", "enm", None, None, [F("", "fixedpoint", scale=1000, trimzeros=1)], values=static("disabled"), postfix="MHz")],
              opt=1, width=100, write=second),
            opt("Control Channel Width", enum("", "u6001", n5000="5MHz", n10000="10Mhz", n20000="20Mhz", n40000="40Mhz turbo"), **width,
                **fixed("20mhz", "The control channel is 20 MHz wide. Use the extension channel for a wider one")),
            opt("Band", F("", "enm", "u6002", values=OLDER_BANDS), width=100, read=lambda row: OLD_BANDS.get(row.get("band")), write=band_choice),
            opt("Extension Channel", F("", "enm", "u6003", values=PLACES), read=placed,
                write=lambda new, attrs: attrs.__setitem__("extension", new or "disabled"), **width),
            opt("Tx Power", F("", "integer", "u6004", min=4294967266, max=40), None if wide else "tx-power", **({"width": 80} if wide else {})),
            opt("Save Selected", F("", "bool", "b6005")), opt("Reselect Interval", F("", "interval", "u6006", min=1, max=25920000)),
            opt("Skip DFS Channels", F("", "bool", "b6007"),
                **fixed("true", "OpenROS access points stay off the channels that radar uses"))]


def highest(new, attrs):
    if new:
        raise ValueError("OpenROS access points offer every MCS rate their radio has")


def rates_part(bound=False, wide=False):
    first, other = {"width": 120} if wide else {}, {"width": 100} if wide else {}
    mcs = static(*map(str, range(24)))
    rate, every = ({"key": "basic-rates"}, {"key": "supported-rates"}), {"read": lambda row: None, "write": highest}
    groups = [("Basic Rates", "ua000", SPEEDS, rate[0] if bound else {}), ("Supported Rates", "ua001", SPEEDS, rate[1] if bound else {}),
              ("HT Basic MCS", "ua002", mcs, every), ("HT Supported MCS", "ua003", mcs, every)]
    return [*(F(name, "group", None, None, [F(name, "set", id, values=values, columns=6, small=1, **first, **more)])
              for name, id, values, more in groups),
            *(F(name, "group", None, None, [F(name, "multinumber", id, None, [F(name, "enm", values=VHT)], **other)])
              for name, id in (("VHT Basic MCS", "Ua004"), ("VHT Supported MCS", "Ua005")))]


def tagged(new, attrs):
    if new == "use-service-tag":
        raise ValueError("OpenROS tags the stations of an access point with 802.1Q")
    if new == "no-tag":
        attrs["vlan-id"] = ""


def crossing(key, flag):
    """Whether stations reach each other, which OpenROS keeps as the opposite."""
    return {"read": lambda row: None if row.get(key) in (None, "") else str(row[key]).lower() not in ("true", "yes"),
            "write": lambda new, attrs: attrs.__setitem__(key, {"true": "no", "false": "yes"}.get(new, ""))}


def datapath_part(wide=False):
    sixty = {"width": 60}
    some, eighty = sixty if wide else {}, {"width": 80} if wide else {}
    return [opt("MTU", F("", "number", "u10064", min=32, max=2290), "mtu" if wide else None), opt("L2 MTU", F("", "number", "u10065", max=65536)),
            opt("ARP", enum("", "u3ea", "disabled", "enabled", "proxy-arp", "reply-only", "local-proxy-arp")), LINE,
            opt("Bridge", F("", "enm", "u8000", values=BRIDGES), "bridge", width=80),
            opt("Bridge Cost", F("", "number", "u8001", min=1, max=200000000), "bridge-cost"),
            opt("Bridge Horizon", F("", "number", "u8002")), LINE,
            opt("OpenFlow Switch", F("", "enm", "u8003", values=dynamic(125, 1)), on="openflow", **eighty), dict(LINE, on="openflow"),
            opt("Local Forwarding", F("", "bool", "b8005"), **some, **fixed(
                "true", "A CAP of OpenROS puts its stations in its own bridge. It does not send their traffic to the controller")),
            opt("Client To Client Forwarding", F("", "bool", "b8004"), **some, **crossing("client-isolation", "b8004")), LINE,
            opt("VLAN Mode", F("", "enm", "u8006", values=TAGS), read=lambda row: "use tag" if row.get("vlan-id") else None, write=tagged, **sixty),
            opt("VLAN ID", F("", "number", "u8007", min=1, max=4095), "vlan-id", **sixty),
            opt("Interface List", F("", "enm", "u8008", values=dynamic(20, 90)))]


def security_part(wide=False):
    width = {"width": 100} if wide else {}
    ciphers = static(n0="aes ccm", n1="tkip")
    aes = fixed("aes-ccm", "OpenROS access points encrypt with CCMP")
    return [opt("Authentication Type", F("", "set", "u2001", compact=1, values=static(n0="WPA PSK", n1="WPA2 PSK", n2="WPA EAP", n3="WPA2 EAP")),
                "authentication-types", read=older_suites, **width),
            opt("Encryption", F("", "set", "u2002", compact=1, values=ciphers), **width, **aes),
            opt("Group Encryption", F("", "enm", "u2003", values=ciphers), **width, **aes),
            opt("Group Key Update", F("", "interval", "u2009", min=30, max=86400), "group-key-update", **width, **whole("group-key-update")),
            opt("Passphrase", F("", "secret", "s2004", min=8, max=64), "passphrase", **width),
            opt("Disable PMKID", F("", "bool", "b200a"), "disable-pmkid"),
            F("EAP Methods", "multinumber", "U2005", None, [
                F("", "enm", values=static(n13="EAP-TLS", n4294967295="passthrough"), **{"def": forms.NONE})], opt=1, **width),
            opt("EAP Radius Accounting", F("", "bool", "b2008"), "eap-accounting"),
            opt("TLS Mode", enum("", "u2006", n0="verify certificate", n1="dont verify certificate", n2="no certificates",
                                 n3="verify certificate with crl")),
            opt("TLS Certificate", F("", "enm", "u2007", values=default(forms.NONE, "none", OWN_CERTIFICATES)))]


# ---- tabs ----
def cap_interface():
    master = default(forms.NONE, "none", MADE)
    scan = opens("Scan...", "CAPsMAN", "CAPs Scanner", [{"dst": "Interface"}], group="Wireless", autostart=1)
    return T("CAP Interface", "map", None, None, [
        tab("General", combine=1), F("MAC Address", "macaddr", "r3e9"), F("ARP Timeout", "interval", "u1003b", opt=1), LINE,
        F("Radio MAC", "macaddr", "r4005"), F("Radio Name", "string", "s4006"), F("Master Interface", "enm", "u4004", values=master),
        tab("Wireless"), opt("Configuration", F("", "enm", "u4001", values=dynamic(88, 152))), LINE, *held(radio_part()),
        tab("Channel"), tied("Channel", "u4007", dynamic(88, 157), None), LINE, *held(channel_part()),
        tab("Rates"), {**tied("Rate", "u4009", dynamic(88, 164), None), "showdef": 1}, *rates_part(),
        tab("Datapath"), tied("Datapath", "u4008", dynamic(88, 160), None), LINE, *held(datapath_part()),
        tab("Security"), tied("Security", "u4002", dynamic(88, 150), None), LINE, *held(security_part()),
        tab("Status", combine=1), F("Current State", "string", "s7006", ro=1), F("Current Channel", "string", "s7003", ro=1, width=80),
        F("Current Rate Set", "string", "s7004", ro=1), F("Current Basic Rate Set", "string", "s7005", ro=1), LINE,
        F("Current Registered Clients", "number", "u7009", ro=1), F("Current Authorized Clients", "number", "u700a", ro=1, width=100),
        F("master", "flag", "b7002", hint="M"), F("bound", "flag", "b7001", hint="B"), F("inactive", "flag", "b7000", hint="I"), scan,
        F("Reselect Channel", "doit", cmd=3, path=[88, 153], errorprefix="Couldn't reselect channel"), OPENFLOW],
        name="Interface", inherit="iface", prefix="cap", treeon="Master Interface", typevalue=61, rows=list,
        change=never("A provisioning rule gives a CAP its configuration. Its radios are in the Radio tab"), **{"def": "m7008"})


def chosen(id, name, values, **attrs):
    return F(name, "enm", id, values=default(0, "auto", values), opt=1, **attrs, **{"def": forms.NONE})


UPGRADES = "OpenROS does not upgrade CAPs. Do that on each of them"


def manage(verb, attrs, row):
    return controller("set", attrs, row) if attrs else None


def verified(new, attrs):
    if new not in ("", "true"):
        raise ValueError("OpenROS always checks the certificate of a CAP")


def manager():
    none = {**READ, "values": dynamic(19, 1, pred=slot("type", number(1)))}
    return T("Manager", "item", (88, 155), CAPS + "/manager", [
        F("Enabled", "bool", "b1", "enabled"), chosen("u2", "Certificate", OWN_CERTIFICATES, key="certificate"), F("CA Certificate", "enm", "u4", values=default(forms.NONE, "none", CA),
          **refused("none", "The authority of the manager comes with its own certificate")),
        F("Require Peer Certificate", "bool", "b3", read=lambda row: True, write=verified), LINE,
        F("Generated Certificate", "enm", "u5", **none), F("Generated CA Certificate", "enm", "u6", **READ, values=CA), LINE,
        F("Package Path", "string", "s7", **refused("", UPGRADES)),
        F("Upgrade Policy", "enm", "u8", values=static(n0="none", n1="suggest same version", n2="require same version"), **refused("none", UPGRADES)),
        opens("Interfaces", "CAPsMAN", "CAPs Manager Interfaces", group="Wireless", autostart=1), forms.ABOUT], name="CAPs Manager", change=manage)


def listening():
    now = printed("interface/wifi/capsman")[0]
    return [{".id": "*1", "interface": now["interfaces"], "disabled": False}] if now.get("interfaces") else []


def listen(verb, attrs, row):
    """OpenROS answers on one interface. The table has that one, and none before it is chosen."""
    if verb in ("enable", "disable") or str(attrs.get("disabled")).lower() in ("true", "yes"):
        raise ValueError("Turn the manager off in its own window")
    if verb == "add" and listening():
        raise ValueError("OpenROS listens on one interface. Change the entry that is there")
    if verb == "remove":
        return controller("set", {"interfaces": "", "listen-address": ""}, None)
    port = attrs.get("interface")
    if port == "all" or not port and verb == "add":
        raise ValueError("Choose the interface the CAPs are on")
    return controller("set", {"interfaces": port}, None) if port else None


def allowed(new, attrs):
    if new == "true":
        raise ValueError("OpenROS answers only on the interface in this table, so nothing has to be forbidden")


def listeners():
    return T("CAPs Manager Interfaces", "map", (88, 165), None, [
        F("Interface", "enm", "u1", "interface", values=default(forms.NONE, "all", INTERFACES), width=100),
        F("Forbid", "bool", "b2", width=65, read=lambda row: False, write=allowed), ENABLE, REMARK, {"type": "preset"}],
        name="CAPs Manager Interface", hide=1, nameval="Interface", rows=listening, change=listen)


def interim(new, attrs):
    span = new and round(forms.seconds(new))
    attrs.update({"interim-update": str(span) if span else "", "accounting": "yes" if span else "no"})


def aaa():
    formats = {"default": "mac:ssid"}
    return T("AAA", "item", (88, 162), CAPS + "/aaa", [
        F("MAC Format", "string", "s3", "mac-format", read=lambda row: row.get("mac-format") or "XX-XX-XX-XX-XX-XX"), F("MAC Mode", "enm", "u4", values=static("as username", "as username and password"),
          **refused("as username and password", "The access point always sends the MAC address as the password too")),
        F("MAC Caching", "interval", "u1", opt=1),
        F("Interim Update", "interval", "u2", opt=1, read=lambda row: f"{row.get('interim-update') or 0}s", write=interim),
        F("Called ID Format", "enm", "u5", values=static(n0="mac:ssid", n1="mac", n2="ssid"),
          read=lambda row: formats.get(row.get("called-id-format"), row.get("called-id-format")),
          write=lambda new, attrs: attrs.__setitem__("called-id-format", new))], name="CAPs AAA", change=accounts)


def accounts(verb, attrs, row):
    """The settings belong to the AAA profile of CAPs, which is made when the first of them is set."""
    from openros_management import execute
    attrs = settled(attrs, row)
    return execute(CAPS + "/aaa/set", attrs, encrypted=True)[1] if attrs else None


MODES = {"5ghz-a": "a", "5ghz-n": "an", "5ghz-ac": "ac", "2ghz-g": "g", "2ghz-n": "gn"}


def rules():
    kinds = static(n1="a", n2="a turbo", n3="an", n5="ac", n17="b", n18="g", n19="g turbo", n20="gn")
    return T("Provisioning", "map", (88, 154), CAPS + "/provisioning", [
        F("Radio MAC", "macaddr", "r5000", "radio-mac", width=120, write=lambda new, attrs: attrs.__setitem__("radio-mac", new or ANY_RADIO)),
        F("Hw. Supported Modes", "multinumber", "U500e", "supported-bands", [F("", "enm", values=kinds, alias=MODES)]),
        F("Identity Regexp", "string", "s5010", "identity-regexp", width=80), F("Common Name Regexp", "string", "s5011", "common-name-regexp", width=80),
        F("IP Address Ranges", "multinetwork", "U5012", None, [F("", "network", range=1)], read=ranges, write=networks_of),
        F("Action", "enm", "u500a", "action", values=static(n0="none", n1="create enabled", n2="create disabled", n3="create dynamic enabled"), width=60),
        F("Master Configuration", "enm", "u500b", "master-configuration", values=dynamic(88, 152), width=100), LINE,
        F("Slave Configuration", "multinumber", "U500c", None, [F("", "enm", values=dynamic(88, 152))], width=160), LINE,
        enum("Name Format", "u500f", n0="cap", n1="prefix", n2="identity", n3="prefix identity"), F("Name Prefix", "string", "s500d", opt=1),
        ENABLE, REMARK], name="CAPs Provisioning", nameval="Radio MAC", ordered=1,
        change=saves(PROVISIONING, disabled="no", action="none"))


def configuration_tab():
    def change(verb, attrs, row):
        return tuned(CONFIG, disabled="no")(verb, suited(attrs, row), row)
    return T("Configurations", "map", (88, 152), CAPS + "/configuration", [
        tab("Wireless"), F("Name", "string", "sfe0010", "name", width=100), *radio_part(),
        tab("Channel"), tied("Channel", "u100d", dynamic(88, 157), "channel"), LINE, *channel_part(),
        tab("Rates"), tied("Rate", "u1019", dynamic(88, 164), "rate"), *rates_part(),
        tab("Datapath"), tied("Datapath", "u1010", dynamic(88, 160), "datapath"), LINE, *datapath_part(),
        tab("Security"), tied("Security", "u1001", dynamic(88, 150), "security"), LINE, *security_part(), REMARK, OPENFLOW],
        name="CAPs Configuration", nameval="Name", prefix="cfg", rows=configurations, change=change)


def suited(attrs, row):
    """Key methods in the words of WPA3 stay with a profile this window changes."""
    return suites_for(attrs, row) if attrs.get("authentication-types") else attrs


NAMED = F("Name", "string", "sfe0010", "name", width=100)


def profiles():
    return [
        T("Channels", "map", (88, 157), CAPS + "/channel", [NAMED, *channel_part(True), REMARK], name="CAPs Channel", nameval="Name",
          prefix="channel", rows=lambda: printed("interface/wifi/channel"), change=tuned("interface/wifi/channel", disabled="no")),
        T("Datapaths", "map", (88, 160), CAPS + "/datapath", [NAMED, *datapath_part(True), REMARK, OPENFLOW],
          name="CAPs Datapath Configuration", nameval="Name", prefix="datapath", change=saves(DATAPATH, disabled="no")),
        T("Security Cfg.", "map", (88, 150), CAPS + "/security", [NAMED, *security_part(True), REMARK], name="CAPs Security Configuration",
          nameval="Name", prefix="security", change=keep_suites)]


def access_list():
    interface = default(0, "any", pair(MADE, dynamic(20, 90)))
    ends, signal = {"low": 4294967176, "high": 120, "deflow": 4294967176, "defhigh": 120}, level("signal-range")
    return T("Access List", "map", (88, 161), CAPS + "/access-list", [
        opt("MAC Address", F("", "macaddr", "r9000"), "mac-address", width=115), opt("MAC Mask", F("", "macaddr", "r9001"), "mac-address-mask", width=115),
        opt("Interface", F("", "enm", "u9002", values=interface), width=100,
            read=lambda row: "any" if row.get("interface") == "all" else row.get("interface"),
            write=lambda new, attrs: attrs.__setitem__("interface", "all" if new in ("", "any") else new)),
        opt("SSID Regexp", F("", "string", "s9008"), "ssid-regexp"),
        opt("Signal Range", F("", "integerrange", "u9003", idhigh="u9004", **ends), width=60, write=signal["write"],
            read=lambda row: signal["read"](row) if row.get("signal-range") else None),
        opt("Allow Signal Out Of Range", F("", "interval", "u9012", values=static("always")), "allow-signal-out-of-range", write=grace), times("u9006", "u9007", "u9005"), LINE,
        opt("Action", F("", "enm", "u900a", values=static(n0="accept", n1="reject", n2="query radius")), "action", width=60,
            write=lambda new, attrs: attrs.__setitem__("action", new or "accept")), LINE,
        opt("AP Tx Limit", F("", "unit", "u900b"), **limit("ap-tx-limit")), opt("Client Tx Limit", F("", "unit", "u900c"), **limit("client-tx-limit")), LINE,
        opt("Private Passphrase", F("", "secret", "s900d"), "passphrase"), LINE,
        opt("Client To Client Forwarding", F("", "bool", "b9011"), width=80, **crossing("client-isolation", "b9011")),
        opt("RADIUS Accounting", F("", "bool", "b9010")), LINE, opt("VLAN Mode", F("", "enm", "u900e", values=TAGS), width=60),
        opt("VLAN ID", F("", "number", "u900f", min=1, max=4095), width=60), ENABLE, REMARK], name="CAPs Access Rule", nameval="MAC Address",
        ordered=1, icons={"0": 64}, change=timed(in_range("signal-range", ordered("interface/wifi/access-list", interface="all", action="accept"))))


def rates():
    return T("Rates", "map", (88, 164), CAPS + "/rates", [F("Name", "string", "sfe0010", "name", width=120), *rates_part(True, True), REMARK],
             name="CAPs Rate", nameval="Name", prefix="rate", change=saves(CAPS + "/rates"))


# ---- CAPs and their stations ----
def remote():
    menu = CAPS + "/remote-cap"
    return T("Remote CAP", "map", (88, 158), menu, [
        F("Address", "union", None, "address", [F("", "ip6addr", "a4", allowipv4=1), F("", "macaddr", "r5")], width=120), F("Port", "number", "u6"),
        F("Name", "string", "s2", "identity", width=80), F("Board", "string", "s7", width=80), F("Serial", "string", "s8", width=80),
        F("Version", "string", "sa", width=60), F("Identity", "string", "sb", "identity", width=80),
        F("Base MAC", "string", "s9", width=100, read=lambda row: row.get("base-mac") or row.get("radio-mac")), LINE,
        F("State", "string", "s1", "state", width=100), F("Radios", "number", "u3", "radios", width=60), F("Provision", "doit", cmd=1),
        F("Upgrade", "doit", cmd=2), opens("Set Identity", "CAPsMAN", "Set Identity", [{"dst": "Remote AP"}], group="Wireless", globalbutton=1)],
        name="CAPs Remote AP", nameval="Name", removable=1, ro=1, run={1: provision(menu), 2: upgrade_cap, 3: rename_cap})


def radios():
    menu = CAPS + "/radio"
    return T("Radio", "map", (88, 159), menu, [
        F("Radio MAC", "macaddr", "r3", "radio-mac", width=120), F("Remote CAP Name", "string", "s4", "remote-cap-name", width=100),
        F("Remote CAP Identity", "string", "s6", "remote-cap-identity", width=100),
        F("Interface", "enm", "u5", "interface", values=INTERFACES, opt=1, width=100), F("local", "flag", "b1", hint="L"),
        F("provisioned", "flag", "b2", hint="P", read=lambda row: str(row.get("state", "")).lower() in ("running", "provisioned", "active")),
        F("Provision", "doit", cmd=1)], name="CAPs Radio", nameval="Radio MAC", ro=1, run={1: provision(menu)})


def level_of(key):
    return {"read": lambda row: number_in(row, key)}


def stations():
    return T("Registration Table", "map", (88, 156), CAPS + "/registration-table", [
        F("Interface", "enm", "u2", "interface", values=INTERFACES, width=100), F("SSID", "string", "sd", width=100),
        F("MAC Address", "macaddr", "r1", "mac-address", width=120), F("EAP Identity", "string", "sf", width=80), LINE,
        F("Tx Rate", "string", "s4", "tx-rate", width=60), F("Rx Rate", "string", "s3", "rx-rate", width=60), F("Tx Rate Set", "string", "s8"), LINE,
        F("Tx Signal", "integer", "u6", width=60), F("Rx Signal", "integer", "u5", width=60, **level_of("rx-signal")), LINE,
        F("Uptime", "interval", "u7", scale=100, width=60, read=lambda row: spans(row, "uptime")), LINE,
        F("Tx/Rx Packets", "tuple", None, "tx-rx-packets", [F("", "bigdecimal", "q9"), F("", "bigdecimal", "qb")], opt=1, width=100),
        F("Tx/Rx Bytes", "tuple", None, "tx-rx-bytes", [F("", "bigbytes", "qa"), F("", "bigbytes", "qc")], opt=1, width=100),
        F("Last IP", "ipaddr", "u12", opt=1), REMARK,
        opens("Copy to Access List", "CAPsMAN", "Access List", [{"src": "MAC Address", "dst": "MAC Address"}], group="Wireless", autostart=1)],
        name="CAPs AP Client", nameval="MAC Address", autorefresh=5000, refreshfilter=2, removable=1, ro=1,
        change=never("The CAP holds this connection. Add an access rule to keep the station out"))


def scanner():
    """What the enrolled CAPs report. Their radios stay on the channel they serve."""
    def work(task):
        watch(task, lambda: [(row["address"], {**row, "active": True}) for row in printed(CAPS + "/caps-scanner") if row.get("address")])
    either = {"type": "or", "pred": [isnot(slot("type", number(61))), isnot(slot("master", truth()))]}
    flags = (("active", "b11", "A"), ("privacy", "bc", "P"), ("routeros network", "bd", "R"), ("nstreme", "be", "N"), ("tdma", "bb", "T"),
             ("wds", "bf", "W"), ("bridge", "b10", "B"))
    return command("CAPs Scanner", "query", (88, 153), work, [F("Interface", "enm", "ufe0001", "interface", values=dynamic(20, 0, pred=isnot(either)))], [
        F("Address", "macaddr", "r3", "address", width=100), F("SSID", "string", "s4", "ssid", width=60),
        F("Channel", "string", "s5", "channel", width=50), F("Signal Strength", "integer", "u8", "signal-strength", width=40),
        F("Noise Floor", "integer", "u9", "noise-floor", width=40), F("Signal To Noise", "integer", "ua", "signal-to-noise", width=40),
        F("Radio Name", "string", "s6", "radio-name", width=90), F("RouterOS Version", "version", "s7", width=55),
        *(F(name, "flag", id, "active" if name == "active" else None, hint=hint, **({"band": 1} if name in ("nstreme", "tdma") else {}))
          for name, id, hint in flags)], start=4, cancel=5, rows=6, name="Wireless AP", nameval="Address",
        run={3: never("OpenROS access points stay on the channel their configuration names")})


def window():
    return W("CAPsMAN", [
        cap_interface(), manager(), aaa(), rules(), configuration_tab(), *profiles(), access_list(), rates(), remote(),
        T("Set Identity", "doit", (88, 158), None, [F("Remote AP", "enm", "ufe0001", values=dynamic(88, 158)), F("Identity", "string", "s1")],
          cmd=3, hide=1, nonpublic=1), radios(), stations(),
        T("Load Balancing Group", "map", (88, 163), None, [COUNTRY_NAME], name="Load Balancing Group", nameval="Name", hide=1, nonpublic=1,
          ro=1, rows=list), listeners(), scanner()], group="Wireless")
