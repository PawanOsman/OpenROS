# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox windows of the IoT menu."""
import openros_iot_lora as lora
import openros_iot_modbus as modbus
import openros_sections as sections
from openros_system_resources import SERIAL_NAMES
from openros_winbox_extra_fields import (
    G, NONE, any_of, bare, button, certificates, chosen, field_is, group, none_of, number_is, said, shown_only, slot, typed, when)
from openros_winbox_forms import ENABLE, F, REMARK, T, W, default, dynamic, static, tab, text

BLE, MQTT, LORA, WILIOT = "iot/bluetooth/", "iot/mqtt/", "iot/lora/", "iot/wiliot"
RADIOS, BROKERS = dynamic(141, 1), dynamic(143, 2)
ADDRESSES = static("public", "random-static", "rpa-fallback-to-public", "rpa-fallback-to-random")


# ---- shared ----
def _verb(menu, verb):
    """A command for a whole menu."""
    def run(request, reply, row):
        sections.change(menu, verb, {})
    return run


def _fixed(name, type, id, value, **attrs):
    """A choice of which OpenROS has one value only."""
    return shown_only(F(name, type, id, read=lambda row: value, **attrs))[0]


def _names(row, key):
    return [part.strip() for part in text(row.get(key)).split(",") if part.strip()]


def _of(name, field, *numbers, kind="number"):
    return when(name, field_is(field, kind, list(numbers) if kind == "number" else numbers[0]), hidedynamicly=1)


# ---- Bluetooth ----
def _adapters(menu, **defaults):
    """One row for each adapter, as the original has. OpenROS keeps a record once something is set."""
    def rows():
        kept = {row["device"]: row for row in sections.read(BLE + menu)}
        found = []
        for adapter in sections.read(BLE + "devices"):
            row = kept.pop(adapter["name"], {"device": adapter["name"], "disabled": True, **defaults})
            found.append({**row, ".id": adapter[".id"], "name": adapter["name"], "record": row.get(".id")})
        return found + [{**row, "name": row["device"], "record": row[".id"]} for row in kept.values()]
    return rows


def _adapter(menu):
    def change(verb, attrs, row):
        if row["record"]:
            return sections.change(BLE + menu, verb, {".id": row["record"], **attrs})
        if verb == "disable":
            return None
        return sections.change(BLE + menu, "add", {"device": row["device"], "disabled": "false" if verb == "enable" else "true", **attrs})
    return change


BEACONS = ("unknown", "mikrotik", "ibeacon", "eddystone-uid", "eddystone-url", "eddystone-tlm", "eddystone-eid")
SENSED = ("reed", "tilt", "free-fall", "impact-x", "impact-y", "impact-z")
PARTS = {"short-name": "Short local name", "name": "Complete local name", "service16": "Service data", "manufacturer": "Manufacturer data"}


def _beacons(row):
    kinds = [part.lower() for part in _names(row, "beacon-types")]
    return ",".join(part if part in BEACONS else "unknown" for part in kinds) or None


def _sensed(row):
    kinds = [part.replace("reed-switch", "reed") for part in _names(row, "trigger")]
    return ",".join(part for part in kinds if part in SENSED) or None


def _at_1m(row):
    """The beacon says its strength at no distance. The first metre costs 41 dB."""
    return None if row.get("rssi-at-0m") is None else str(row["rssi-at-0m"] - 41)


def _beacon(title, on, *c):
    return [tab(title, inline=1, on=on), *({**node, "on": on, "ro": 1} for node in c)]


PERIPHERAL = [
    F("Name", "string", "sfe0010", "name", min=1, width=80), F("Persist", "bool", "b8", "persist"),
    F("Address", "macaddr", "r2", "address", ro=1, width=80), F("RSSI", "integer", "u5", "rssi", ro=1, width=10),
    F("Last PDU", "string", "s3", "last-pdu", ro=1, width=80),
    F("Beacon Types", "multinumber", "U6", "beacon-types", [F("", "enm", values=static(*BEACONS))], read=_beacons, ro=1, width=80),
    F("Last update", "dateandtime", "u4", "last-update", ro=1, width=80),
    *_beacon("Mikrotik beacon", "mtik-beacon",
             F("version", "number", "ub", "version"), F("encrypted", "bool", "bc", "encrypted"),
             *(F("acc-" + axis, "fixedpoint", id, "acc-" + axis, postfix="g", scale=1000) for axis, id in (("x", "ud"), ("y", "ue"), ("z", "uf"))),
             F("temperature", "fixedpoint", "u10", "temperature", postfix="C", scale=1000),
             F("uptime", "number", "u11", "uptime", postfix="s"),
             F("flags", "multinumber", "U12", "trigger", [F("", "enm", values=static(*SENSED))], read=_sensed),
             F("battery", "number", "u13", "battery", postfix="%")),
    *_beacon("IBeacon beacon", "ibeacon-beacon",
             F("uuid", "string", "s14", "uuid"), F("major", "number", "u15", "major"), F("minor", "number", "u16", "minor"),
             F("rssi-at-1m", "integer", "u17", "rssi-at-1m", postfix="dBm")),
    *_beacon("Eddystone-uid beacon", "eddy-uid-beacon",
             F("namespace", "string", "s19", "namespace"), F("instance", "string", "s1a", "instance"),
             F("rssi-at-1m", "integer", "u18", "rssi-at-0m", read=_at_1m, postfix="dBm")),
    *_beacon("Eddystone-tlm beacon", "eddy-tlm-beacon",
             F("version", "number", "u1d", "version"),
             F("battery-voltage", "fixedpoint", "u1e", "battery-voltage", postfix="V", scale=1000,
               read=lambda row: None if row.get("battery-voltage") is None else str(row["battery-voltage"] / 1000)),
             F("temperature", "fixedpoint", "u1f", "temperature", postfix="C", scale=1000),
             F("packet-count", "number", "u20", "advertisements"),
             F("uptime", "fixedpoint", "u21", "uptime", postfix="s", scale=10)),
    *(when(name + "-beacon", field_is("Beacon Types", "numarrayany", number), hidedynamicly=1) for number, name in enumerate(
        ("mtik", "ibeacon", "eddy-uid", "eddy-url", "eddy-tlm", "eddy-eid"), 1)),
]

BLUETOOTH = W("Bluetooth", [
    T("Devices", "map", (141, 1), BLE + "devices", name="Device", run={2: "reset-counters"}, autorefresh=1000, fulltitle="Bluetooth devices",
      nameval="Name", nonaddable=1, refreshfilter=2, c=[
        tab("General"), F("Name", "string", "sfe0010", "name", min=1, width=80),
        F("Public address", "macaddr", "r1", "public-address", ro=1, width=140),
        F("Random static address", "macaddr", "r3", width=140),
        F("Antenna", "enm", "u4", on="ant", values=static("internal", "external"), width=80),
        tab("Stats"),
        *(F(name, "number", id, slug_, ro=1) for name, id, slug_ in (
            ("Rx Bytes", "u5", "rx-bytes"), ("Tx Bytes", "u6", "tx-bytes"), ("Rx Errors", "u7", "rx-errors"), ("Tx Errors", "u8", "tx-errors"),
            ("Rx Events", "u9", "rx-events"), ("Tx Commands", "ua", "tx-commands"), ("Rx ACL", "ub", "rx-acl"), ("Tx ACL", "uc", "tx-acl"))),
        F("offline", "flag", "bfe000a", hint="X"), button("Reset Counters", 2),
        when("ant", {"pred": any_of(*({"type": "board", "re": 0, "value": "RB924i" + kind + "-2nD-BT5&BG77"} for kind in ("", "R")))}, hide=1)]),
    T("Peripheral Devices", "map", (141, 7), BLE + "peripheral-devices", PERIPHERAL, name="Peripheral Device", autorefresh=1000,
      fulltitle="Peripheral devices", nameval="Name"),
    T("Advertisers", "map", (141, 5), BLE + "advertisers", name="Advertiser", rows=_adapters("advertisers"), change=_adapter("advertisers"),
      fulltitle="Bluetooth advertisers", nameval="Device", nonaddable=1, c=[
        F("Device", "enm", "ufe0001", "device", ro=1, values=RADIOS, width=80),
        F("Minimum interval", "number", "u1", "minimum-interval", max=10240, min=20, postfix="ms", width=80),
        F("Maximum interval", "number", "u2", "maximum-interval", max=10240, min=20, postfix="ms", width=80),
        _fixed("Own address", "enm", "u4", "public", values=ADDRESSES, width=80),
        _fixed("Channel map", "set", "u7", "37,38,39", compact=1, values=static("37", "38", "39"), width=80),
        F("AD structures", "multinumber", "Ua", "ad-structures", [F("", "enm", values=dynamic(141, 6))], width=80),
        {"type": "statusbar", "c": [F("AD size", "decimal", "ub", "bytes")]}, ENABLE]),
    T("AD structures", "map", (141, 6), BLE + "ad-structures", name="Structure", fulltitle="Bluetooth advertising structures", nameval="Name", c=[
        F("Name", "string", "sfe0010", "name", min=1, width=80),
        F("Type", "enm", "u1", "type", alias=PARTS, width=80,
          values=static(n8="Short local name", n9="Complete local name", n22="Service data", n255="Manufacturer data")),
        F("Data", "string", "s2", "data", width=200)]),
    T("Scanners", "map", (141, 2), BLE + "scanners", name="Scanner", rows=_adapters("scanners", type="passive", **{"filter-duplicates": "off"}),
      change=_adapter("scanners"), run={1: _verb(BLE + "advertising-reports", "clear")}, fulltitle="Bluetooth scanners", nameval="Device",
      nonaddable=1, c=[
        F("Device", "enm", "ufe0001", "device", ro=1, values=RADIOS, width=80),
        F("Type", "enm", "u1", "type", values=static("passive", "active"), width=80),
        F("Interval", "number", "u2", "interval", max=10240, min=3, postfix="ms", width=80),
        F("Window", "number", "u3", "window", max=10240, min=3, postfix="ms", width=80),
        _fixed("Own address", "enm", "u4", "public", values=ADDRESSES, width=80),
        _fixed("Filter policy", "enm", "u5", "whitelist", values=static("default", "whitelist"), width=80),
        F("Filter duplicates", "enm", "u6", "filter-duplicates", values=static("off", "keep-oldest", "keep-newest", "keep-unique"), width=100),
        ENABLE]),
    T("Advertising reports", "map", (141, 3), BLE + "advertising-reports", name="Report", autorefresh=1000, fulltitle="Bluetooth advertisement reports",
      ro=1, c=[
        F("Device", "enm", "u1", "device", values=RADIOS, width=80),
        F("PDU type", "enm", "u2", "pdu-type", alias={"le-device-found": "unknown"}, width=120,
          values=static("adv-ind", "adv-direct-ind", "adv-scan-ind", "adv-noconn-ind", "scan-rsp", "unknown")),
        F("Time", "dateandtime", "u3", "time", width=140), F("Epoch (ms)", "bignumber", "q4", "epoch-ms"),
        F("Address type", "enm", "u5", "address-type", values=static("public", "random"), width=100),
        F("Address", "macaddr", "r6", "address", width=120), F("RSSI (dBm)", "integer", "u9", "rssi-dbm", width=80),
        F("Length", "number", "u7", "length", width=80), F("Advertisement (hex)", "string", "s8", "advertisement-hex", width=200),
        F("Filter comment", "string", "sfe0009", "filter-comment"), button("Clear", 1, (141, 2), **{"global": 1})]),
    T("Whitelist", "map", (141, 4), BLE + "whitelist", name="Filter", fulltitle="Bluetooth device whitelist", c=[
        F("Device", "enm", "u1", "device", values=RADIOS, width=80),
        F("Address type", "enm", "u2", "address-type", values=static("public", "random", "any"), width=100),
        F("Address", "string", "s3", "address", width=120), ENABLE, REMARK]),
], "IoT", groupIcon=44)


# ---- MQTT ----
PUBLISH = [F("Broker", "enm", "ufe0001", values=BROKERS), F("Topic", "string", "s2", "topic", min=1), F("Message", "string", "s3", "message"),
           G("QoS", "number", "u5", "qos", init=0), F("Retain", "bool", "b6", "retain")]


def _broker(verb):
    def run(request, reply, row):
        broker = chosen((143, 2), request)
        sections.change(MQTT + "brokers", verb, {".id": broker[".id"]})
    return run


def _publish(request, reply, row):
    broker = chosen((143, 2), request)
    sections.change(MQTT + "brokers", "publish", {".id": broker[".id"], "message": "", **said(request, *PUBLISH[1:])})


def _alive(value, attrs):
    attrs["keep-alive"] = "60" if value == "true" else "0"


MESSAGES = W("MQTT", [
    T("Brokers", "map", (143, 2), MQTT + "brokers", name="Broker", autorefresh=3000, nameval="Name", c=[
        F("Name", "string", "sfe0010", "name", min=1, width=80), F("Address", "string", "s1", "address", min=1, width=140),
        F("Port", "number", "u2", "port", width=40), F("SSL", "bool", "b3", "ssl", width=40), F("Username", "string", "s5", "username"),
        F("Password", "secret", "s6", "password"), F("Client Id", "string", "s4", "client-id"),
        G("Certificate", "enm", "u7", "certificate", init=NONE, values=certificates(), read=lambda row: row.get("certificate") or "none",
          write=lambda value, attrs: attrs.update(certificate="" if value == "none" else value)),
        F("Auto connect", "bool", "b9", "auto-connect", width=40),
        F("Keep alive", "bool", "ua", "keep-alive", read=lambda row: "true" if row["keep-alive"] else "false", write=_alive, width=40),
        G("Parallel script limit", "number", "uf", "parallel-script-limit", init=3, max=1000, min=3, width=40),
        tab("Will message", inline=1), F("Will topic", "string", "s10", "will-topic"), F("Will message", "string", "s11", "will-message"),
        G("Will message QoS", "number", "u12", "will-message-qos", init=0, max=2), F("Retain Will message", "bool", "b13", "retain-will-message"),
        F("connected", "flag", "b8", "connected", hint="C"),
        F("will message enabled", "flag", "b14", hint="W", read=lambda row: "true" if row.get("will-topic") else "false"),
        button("Connect", 2, (143, 1)), button("Disconnect", 3, (143, 1))]),
    T("Publish", "doit", (143, 1), cmd=1, c=PUBLISH, run={1: _publish, 2: _broker("connect"), 3: _broker("disconnect"),
                                                          5: _verb(MQTT + "subscriptions/data", "clear")}),
    T("Subscriptions", "map", (143, 3), MQTT + "subscriptions", name="Subscription", c=[
        F("Broker", "enm", "ub", "broker", values=BROKERS, width=100), F("Topic", "string", "sc", "topic", width=200),
        F("QoS", "number", "ud", "qos", width=40), F("On message script", "script", "sb", "on-message", width=100)]),
    T("Subscription data", "map", (143, 4), MQTT + "subscriptions/data", autorefresh=1000, nonaddable=1, ro=1, c=[
        tab("General"), F("Time", "dateandtime", "uc", "time", width=120), F("Broker", "enm", "ub", "broker", values=BROKERS, width=100),
        F("Topic", "string", "sc", "topic", width=120), F("data", "string", "sb", "data", width=120),
        button("Clear", 5, (143, 1), **{"global": 1})]),
], "IoT")


# ---- Modbus ----
SERIAL = W("Modbus", [
    T("Modbus", "item", (142, 1), "iot/modbus", [
        F("Hardware port", "enm", "u1", "hardware-port", values=dynamic(52, 1), alias=SERIAL_NAMES),
        F("TCP port", "number", "u2", "tcp-port", max=65535, min=1), F("Timeout", "number", "u3", "timeout", max=1000, postfix="ms"),
        _fixed("Disable security rules", "bool", "b5", "false"), ENABLE,
        when("filter-fcodes", field_is("Disable security rules", "bool", 0), hidedynamicly=1)]),
    T("Security rules", "map", (142, 2), "iot/modbus/security", name="Security rule", fulltitle="Security rules", c=[
        F("IP range", "network", "u6", "ip-range", maskid="u7", range=1, width=120),
        F("Allowed function codes", "multinumber", "U4", "allowed-function-codes", [F("", "number", max=127, min=1)],
          read=lambda row: ",".join(modbus._codes(row)), width=120), ENABLE]),
], "IoT")


# ---- LoRa ----
PLANS = ("Custom", "US 915 Sub 1", "EU 868", "AU 915 Sub 1", "AS 923", "KR 920", "IN 865", "RU 864", "US 915 Sub 2", "RU 864 Midband",
         "AU 915 Sub 2", "2.4 GHz", "IL 917", *(f"US 915 Sub {number}" for number in range(3, 9)))
# Which band a plan belongs to and which bit of the region allows it.
PLACES = {3: (1, 2), 7: (1, 32), 8: (1, 64), 10: (1, 64), 2: (2, 1), 4: (2, 4), 5: (2, 8), 6: (2, 16), 9: (2, 1), 11: (2, 4), 13: (2, 128),
          **{number: (2, 1) for number in range(14, 20)}}
PLAN = {"type": "enumfilter", "values": static(**{f"n{number}": name for number, name in enumerate(PLANS, 1)}), "filters": [
    {"id": 1, "pred": typed("Channel plan", 1)},
    *({"id": number, "pred": none_of(any_of(none_of(typed("band", band)), none_of(slot("region", {"type": "bitmap", "mask": bit, "value": bit}))))}
      for number, (band, bit) in PLACES.items()),
    {"id": 12, "pred": typed("band", 3)}]}
KINDS = {"join-request": "Join-request", "rejoin-request": "Rejoin-request", "confirmed-up": "Confirmed Data Up",
         "unconfirmed-up": "Unconfirmed Data Up"}
RESULT = {"rx": "Rx", "tx": "Tx"}


def _lora_devices():
    """The band follows from the plan, or from the channels of a custom one."""
    channels = sections.read(LORA + "channels")
    for row in sections.read(LORA + "devices"):
        plan = row.get("channel-plan", "custom")
        used = [channel["freq"] for channel in channels if channel["device"] == row["name"]]
        low, high = min(used, default=0), max(used, default=0)
        europe = plan == "EU868" or 863_000_000 <= low <= high <= 870_000_000
        america = plan in ("US915", "AU915") or 902_000_000 <= low <= high <= 928_000_000
        yield {**row, "band-number": 1 if europe else 2 if america else 0, "region-bits": 2 if europe else 5 if america else 0}


def _plan(value, attrs):
    if value not in ("custom", "eu-868"):
        raise ValueError("Set this channel plan in the console. OpenROS takes US915 and AU915 as a whole")
    attrs["channel-plan"] = {"eu-868": "EU868"}.get(value, value)


def _uplinks(value, attrs):
    """The original forwards to every server that is chosen."""
    attrs.update({"network-servers": value, "forward": "uplink" if value else "none"})


def _reset_devices(request, reply, row):
    devices = sections.read(LORA + "devices")
    for device in devices:
        sections.change(LORA + "devices", "set", {".id": device[".id"], "disabled": "true", "forward": "none", "network-servers": "",
                                                  "channel-plan": "custom"})
    for radio in sections.read(LORA + "radios"):
        if radio.get("calibrated"):
            sections.change(LORA + "radios", "reset", {".id": radio[".id"]})
    for channel in sections.read(LORA + "channels"):
        sections.change(LORA + "channels", "remove", {".id": channel[".id"]})


def _reset_servers(request, reply, row):
    for device in sections.read(LORA + "devices"):
        if device.get("network-servers"):
            sections.change(LORA + "devices", "set", {".id": device[".id"], "forward": "none", "network-servers": ""})
    for server in sections.read(LORA + "servers"):
        sections.change(LORA + "servers", "remove", {".id": server[".id"]})


def _kilohertz(value, attrs):
    if value not in ("125-khz", "250-khz", "500-khz"):
        raise ValueError("Choose a bandwidth of 125, 250 or 500 kHz")
    attrs["bandwidth"] = value.removesuffix("-khz")


def _down(value, attrs):
    if attrs.get("up-port") != value:
        raise ValueError("OpenROS uses one port both ways. Change Up port, and Down port with it")


def _moment(row):
    return row["time"] if isinstance(row.get("time"), str) else None


def _spans(path):
    return lambda row: ",".join("-".join(pair) for pair in lora._bounds(path, row))


def _span(title, path, number):
    key = path.split("/")[-1] + "-range"
    return T(title, "map", (136, number), path, name="Lora", icons={"0": 72}, nameval="Name", prefix="Range", c=[
        G("Name", "string", "sfe0010", "name", init=title + "-range", min=1, width=80), F("Logging", "bool", "b3", "logging"),
        G("Type", "enm", "u7", "type", init=2, radio=1, values=static(n1="Whitelist", n2="Blacklist")),
        F(title + " range", "multi", "M2", key, [F("", "tuple", c=[F("", "string", "s0", max=16, min=1), F("", "string", "s1", max=16, min=1)], sep="-")],
          read=_spans(path)), REMARK])


def _is(name, field, *words):
    tests = [{"type": "string", "value": word} for word in words]
    return when(name, {"on": field, "pred": tests[0] if len(tests) == 1 else any_of(*tests)}, hide=1)


def _filled(name, field):
    return when(name, {"on": field, "pred": none_of({"type": "string", "value": ""})}, hide=1)


LORA_DEVICE = [
    tab("General"), F("region", "number", "u2c", "region-bits", nonpublic=1, ro=1), F("legacy-mode", "bool", "b11", nonpublic=1, ro=1),
    F("Status", "string", "s3", "status", ro=1, width=100), F("Name", "string", "s5", "name", min=1, width=100),
    F("Gateway ID", "string", "sa", "gateway-id", max=16, min=16, on="has-eui", width=100),
    F("Version", "string", "s2c", "version", on="has-ver", ro=1), F("Firmware ID", "string", "s2a", on="has-fw", ro=1),
    F("Band", "enm", "u23", ro=1, values=static("unknown", "863-870", "902-928", "2.4 GHz"),
      read=lambda row: ("unknown", "863-870", "902-928")[row["band-number"]]),
    F("Network Servers", "multinumber", "U13", "network-servers", [F("", "enm", values=dynamic(136, 5))], write=_uplinks),
    F("band", "integer", "u23", nonpublic=1, ro=1),
    G("Channel plan", "enm", "ue", "channel-plan", init=1, values=PLAN, write=_plan, width=100,
      read=lambda row: {"custom": "Custom", "EU868": "EU 868"}.get(row.get("channel-plan"))),
    G("Antenna Gain", "integer", "uf", init=2, max=127, postfix="dBi"),
    G("TX immediate delay", "integer", "u1b", init=1400000, max=2147483647, postfix="us"),
    {**_fixed("Forward", "set", "u10", "CRC validation,DevAddr validation", small=1,
              values=static(n0="CRC validation", n3="DevAddr validation", n4="Proprietary traffic")), "def": 9},
    G("Network", "enm", "u11", init=1, radio=1, values=static(n1="Public", n2="Private")),
    F("ext-antenna-support", "bool", "bf", nonpublic=1, ro=1),
    G("Antenna", "enm", "u2b", init=0, on="ext-antenna", radio=1, values=static("Internal", "External")),
    group("LBT", F("Listen Time", "number", "u20", on="custom-lbt", postfix="us"),
          F("Listen time", "enm", "u20", on="predefined-lbt", values=static(n128="128 us", n5000="5000 us")),
          F("RSSI Threshold", "integer", "u21", postfix="dBm"), id="b12"),
    group("Spoof GPS", F("Latitude", "fixedpoint", "u27", scale=1000000), F("Longitude", "fixedpoint", "u28", scale=1000000),
          F("Altitude", "integer", "u29", postfix="m"), id="b26"),
    tab("Stats"), F("RX packets", "integer", "u15", "rx-packets", ro=1), F("TX packets", "integer", "u19", "tx-packets", ro=1),
    F("TX time on air", "number", "u1a", postfix="ms", ro=1),
    button("Reset devices", 1, (136, 10), confirm="Return every LoRa device to its defaults and remove its channels?", **{"global": 1}), ENABLE,
    _filled("has-fw", "Firmware ID"), _filled("has-ver", "Version"),
    when("has-eui", field_is("legacy-mode", "bool", 1), makero=1),
    when("custom-lbt", field_is("legacy-mode", "bool", 1), hidedynamicly=1), when("predefined-lbt", field_is("legacy-mode", "bool", 0), hidedynamicly=1),
    when("ext-antenna", field_is("ext-antenna-support", "bool", 1), hidedynamicly=1),
]


FRAMES = ("Unconfirmed Data Up", "Unconfirmed Data Down", "Confirmed Data Up", "Confirmed Data Down")
PACKET = [
    tab("General"), F("Type", "string", "s1", "type", read=lambda row: RESULT.get(row.get("type"), row.get("type")), width=40),
    F("Time", "dateandtime", "u2", "time", read=_moment, width=120), F("Gateway ID", "string", "s3", "gateway-id", width=120),
    F("Message Type", "string", "sa", "message-type", read=lambda row: KINDS.get(row.get("message-type"), row.get("message-type")), width=120),
    F("Major Version", "string", "sb", "major-version"), F("Join EUI", "string", "s14", "join-eui", on="has-join-eui"),
    F("Dev EUI", "string", "s15", "dev-eui", on="has-dev-eui"), F("Dev Nonce", "string", "s16", "dev-nonce", on="join"),
    F("Join Nonce", "string", "s1e", on="accept"), F("Home Net ID", "string", "s1f", "home-net-id", on="accept"),
    F("Rejoin Type", "string", "s28", "rejoin-type", on="rejoin"), F("Net ID", "string", "s29", "net-id", on="rejoin-0-2"),
    F("Dev Addr", "string", "s20", "dev-addr", on="dev-addr", width=70),
    tab("Meta"), F("Freq (MHz)", "fixedpoint", "u12c", "freq-mhz", scale=1000, width=80), F("Modulation", "string", "s12d", "modulation", width=70),
    F("Bandwidth", "string", "s12e", "bandwidth", width=70), F("Datarate", "string", "s12f", "datarate", width=60),
    F("Coderate", "string", "s130", "coderate", width=60), F("Fcnt", "integer", "u135", "fcnt", width=60),
    F("IF Chain", "string", "s65", "if-chain", on="rx"), F("CRC Status", "string", "s66", "crc-status", on="rx", width=80),
    F("TX Mode", "string", "sc9", on="tx"), F("Counter (us)", "string", "s131", "counter-us"), F("RF Chain", "string", "s132", "rf-chain"),
    F("RSSI (dB)", "string", "s6d", "rssi-db", on="rx", width=80), F("SNR (dB)", "string", "s6e", "snr-db", on="rx", width=80),
    F("SNR Min (dB)", "string", "s6f", "snr-min-db", on="rx"), F("SNR Max (dB)", "string", "s70", "snr-max-db", on="rx"),
    F("CRC", "string", "s71", "crc", on="rx"),
    *(F(name, "string", id, on="tx") for name, id in (("RF Power (dBm)", "scc"), ("Invert pol.", "sd1"), ("Freq. dev. (kHz)", "sd2"),
                                                       ("Preamble len.", "sd3"), ("No CRC", "sd4"), ("No Header", "sd5"))),
    F("Size", "string", "s133", "size"), F("Payload", "string", "s134", "payload"), button("Clear", 1, (136, 3), **{"global": 1}),
    {"type": "filter", "filteron": "Dev Addr", "values": dynamic(136, 4)},
    _is("rx", "Type", "Rx"), _is("tx", "Type", "Tx"), _is("join", "Message Type", "Join-request"), _is("accept", "Message Type", "Join-accept"),
    _is("rejoin", "Message Type", "Rejoin-request"), _is("rejoin-0-2", "Rejoin Type", "0", "2"), _is("rejoin-1", "Rejoin Type", "1"),
    _is("data", "Message Type", *FRAMES), _filled("has-join-eui", "Join EUI"), _filled("has-dev-eui", "Dev EUI"),
    _is("dev-addr", "Message Type", *FRAMES, "Join-accept"),
]


def _nodes():
    """The device addresses that the packet list can be narrowed to."""
    return [{**row, "name": row["dev-addr"]} for row in sections.read(LORA + "lora") if row.get("dev-addr")]


GATEWAY = W("LoRa", [
    T("Devices", "map", (136, 10), LORA + "devices", LORA_DEVICE, name="LoRa Device", rows=lambda: list(_lora_devices()), run={1: _reset_devices},
      autorefresh=5000, fulltitle="LoRa Devices", nonaddable=1),
    T("Channels", "map", (136, 12), LORA + "channels", name="Channel", autorefresh=5000, fulltitle="Channels", nonaddable=1, ordered=1, c=[
        ENABLE, F("Device", "string", "s2", "device", ro=1, width=70),
        F("Type", "enm", "ua", ro=1, values=static(n1="MSF", n2="LoRa", n3="FSK"), read=lambda row: "LoRa", width=40),
        F("Radio", "enm", "ub", "radio", values=static(**{f"n{number}": f"radio{number}" for number in range(4)}), width=40),
        F("Freq. Off", "integer", "uc", "freq-off"),
        F("Freq.", "fixedpoint", "u10", "freq", postfix="MHz", ro=1, scale=1000, read=lambda row: str(row["freq"] / 1e6), width=80),
        F("Bandwidth", "enm", "ud", "bandwidth", read=lambda row: f"{row['bandwidth']} kHz", write=_kilohertz, width=80, values=static(**{
            f"n{number}": f"{width} kHz" for number, width in ((1, 500), (2, 250), (3, 125), (4, 62.5), (5, 31.2), (6, 15.6), (7, 7.8), (8, 200),
                                                             (10, 400), (12, 800), (13, 1600))})),
        F("Spread Factor", "enm", "ue", "spread-factor", on="lora", values=static(n2="SF7", n4="SF8", n8="SF9", n16="SF10", n32="SF11", n64="SF12",
                                                                                n128="SF5", n129="SF6"), write=lambda value, attrs: attrs.update({"spread-factor": value.upper()})),
        F("Data rate", "number", "uf", on="fsk"), F("Histogram", "multilinestring", "s11", "histogram", lines=16, ro=1),
        when("lora", field_is("Type", "number", [2]), hide=1), when("fsk", field_is("Type", "number", [3]), hide=1)]),
    T("Radios", "map", (136, 11), LORA + "radios", autorefresh=5000, fulltitle="LoRa radios", nonaddable=1, ordered=1, ro=1, c=[
        F("Name", "string", "s2", "name", min=1, width=100),
        F("Type", "enm", "ua", values=static(n1="SX1255", n2="SX1257", n3="SX1272", n4="SX1276", n5="SX1250", n6="SX1280")),
        F("Center Freq", "number", "ub", "center-freq"), F("Min Freq", "number", "ue", "min-freq"), F("Max Freq", "number", "uf", "max-freq"),
        F("RSSI offset", "integer", "uc", "rssi-offset", read=lambda row: str(round(float(row["rssi-offset"]))))]),
    T("Traffic", "map", (136, 3), LORA + "traffic", PACKET, name="Packet", run={1: "clear"}, nonaddable=1, ro=1),
    T("Traffic Options", "item", (136, 6), LORA + "traffic-options", [
        F("Show CRC errors", "bool", "b191", "show-crc-errors"),
        G("Limit number of packets in log", "number", "u192", lora.LIMIT, init=128, max=1024, min=1)]),
    bare((136, 4), _nodes, F("Dev Addr", "string", "s20", "dev-addr"), name="LoRa", nameval="Dev Addr"),
    T("Servers", "map", (136, 5), LORA + "servers", name="Lora", run={1: _reset_servers}, fulltitle="Network Servers", nameval="Name", c=[
        button("Reset servers", 1, (136, 5), confirm="Remove every network server?", **{"global": 1}),
        G("Name", "string", "sfe0010", "name", init="my-server", min=1, width=80),
        G("Address", "string", "s2", "address", init="localhost", min=1, width=150),
        G("Protocol", "enm", "u7", "protocol", init=0, radio=1, values=static(n0="UDP", n1="LNS", n2="CUPS")),
        G("Port", "number", "u8", init=8887, max=65535, min=1, on="lns&cups", width=60),
        G("Up port", "number", "u3", "up-port", init=1700, max=65535, min=1, on="udp", width=60),
        G("Down port", "number", "u4", "port", init=1700, max=65535, min=1, on="udp", width=60, write=_down),
        F("Auth key", "secret", "sb", on="lns&cups", width=80), G("SSL", "bool", "ba", init=1, on="lns&cups", width=40),
        G("Certificate", "enm", "u9", init=NONE, on="lns&cups", values=certificates()),
        G("Refresh interval", "interval", "uc", init=86400, min=600, on="cups"),
        F("NetID", "multinumber", "U5", "netid", [F("", "enm", values=dynamic(136, 7))]),
        F("JoinEUI", "multinumber", "U6", "joineui", [F("", "enm", values=dynamic(136, 8))]),
        _of("udp", "Protocol", 0), _of("cups", "Protocol", 2),
        when("lns&cups", {"on": "Protocol", "pred": any_of(number_is(2), number_is(1))}, hidedynamicly=1)]),
    _span("JoinEUI", lora.JOIN, 8), _span("NetID", lora.NET, 7),
], "IoT")


# ---- Wiliot ----
def _reset_brokers(request, reply, row):
    if sections.read(WILIOT)[0].get("mqtt-server"):
        raise ValueError("Take the MQTT server off the gateway first")
    for server in sections.read(WILIOT + "/servers"):
        sections.change(WILIOT + "/servers", "remove", {".id": server[".id"]})


def _or_none(key):
    return lambda row: row.get(key) or "none"


TAGS = W("Wiliot", [
    T("Wiliot", "item", (59, 1), WILIOT, run={4: "clear"}, c=[
        tab("General"), F("Status", "string", "s4", "status", ro=1, width=120), F("Gateway ID", "string", "s3", "gateway-id", min=1, ro=1, width=120),
        F("Type", "string", "sb", "type", ro=1), F("Owner", "string", "s1", "owner", ro=1, width=120, read=lambda row: row.get("owner", "")),
        G("Features", "set", "u2", init=1, ro=1, small=1, values=static(n0="Gateway", n1="Bridge"), read=lambda row: "Gateway"),
        G("MQTT Server", "enm", "u8", "mqtt-server", init=0, values=dynamic(59, 3), read=_or_none("mqtt-server")),
        F("Scanner", "enm", "ub", "scanner", values=dynamic(141, 2), read=_or_none("scanner")),
        F("Advertiser", "enm", "ua", "advertiser", values=dynamic(141, 5), read=_or_none("advertiser")),
        F("WiFi", "enm", "u1", "wifi", values=default(NONE, "none", dynamic(20, 0, pred=typed("type", 68))), read=_or_none("wifi")),
        group("Spoof GPS", F("Latitude", "fixedpoint", "u3", scale=1000000), F("Longitude", "fixedpoint", "u4", scale=1000000), id="b1"),
        button("Clear", 4, (59, 1)), ENABLE]),
    T("Bluetooth traffic", "map", (59, 4), WILIOT + "/bluetooth-traffic", run={4: "clear"}, autorefresh=1000, nonaddable=1, ro=1, c=[
        tab("General"), F("Device", "enm", "u1", "device", values=RADIOS, width=80), F("Time", "dateandtime", "u2", "time", width=120),
        F("RSSI (dBm)", "integer", "u3", "rssi-dbm", width=80), F("Address", "macaddr", "r1", "address", width=120), F("Payload", "string", "s1", "payload"),
        button("Clear", 4, (59, 4), **{"global": 1})]),
    T("MQTT traffic", "map", (59, 5), WILIOT + "/mqtt-traffic", run={4: "clear"}, autorefresh=1000, nonaddable=1, ro=1, c=[
        tab("General"), F("Time", "dateandtime", "uc", "time", width=120), F("Topic", "string", "sc", "topic", width=120),
        F("data", "multilinestring", "s3", "data", lines=1, width=350), button("Clear", 4, (59, 5), **{"global": 1})]),
    T("Options", "item", (59, 6), WILIOT + "/options", [
        *(G(f"{name} traffic log packet limit", "number", id, name.lower() + "-traffic-log-packet-limit", init=128, max=1024, min=10, width=100)
          for name, id in (("Bluetooth", "u1"), ("MQTT", "u2"))),
        G("Token refresh handicap", "number", "u3", init=7200, max=2147483647, width=60)]),
    T("Servers", "map", (59, 3), WILIOT + "/servers", name="Servers", run={3: _reset_brokers}, fulltitle="Network Servers", nameval="Name", c=[
        F("Name", "string", "sfe0010", "name", min=1, width=80), G("Address", "string", "s1", "address", init="localhost", min=1, width=150),
        G("Port", "number", "u2", "port", init=7, max=65535, min=1, width=60), G("SSL", "bool", "b1", "ssl", init=1, width=40),
        G("Certificate", "enm", "u3", "certificate", init=NONE, values=certificates(), read=lambda row: row.get("certificate") or "none",
          write=lambda value, attrs: attrs.update(certificate="" if value == "none" else value)),
        button("Reset servers", 3, (59, 3), confirm="Remove every server?", **{"global": 1})]),
], "IoT")

WINDOWS = [BLUETOOTH, MESSAGES, SERIAL, GATEWAY, TAGS]
