# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Manage a configured physical RouterBOARD using verified RouterOS v7 HTTPS.

No polling, remote writes on boot, arbitrary paths or cached credentials in
responses. A remote edit consumes a short-lived, serial-bound snapshot.
"""
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import time

import openros_provider as provider
import openros_routeros_rest as ros
import openros_board_qos as qos
import openros_board_rules as rules
from openros_network import atomic
from openros_routerboard import BAUD

BASE = "system/routerboard/peer"
POWER = "system/routerboard/poe-settings"
POWER_GLOBAL = "interface/ethernet/poe/settings"
POWER_BUDGET = "routerboard-max-self-power,poe-out-limit-power,psu1-max-power,psu2-max-power,psu1-poe-out-max-power,psu2-poe-out-max-power"
MODE, RESET = "system/routerboard/mode-button", "system/routerboard/reset-button"
SWOS = "system/swos"
ESIM = "interface/lte/esim"
MAC = "tool/mac-server"
MACWIN, MACPING, MACSESS = MAC + "/mac-winbox", MAC + "/ping", MAC + "/sessions"
ROMON, ROMON_PORT = "tool/romon", "tool/romon/port"
NSTREME, PACKING = "interface/wireless/nstreme-dual", "ip/packing"
MANAGED_ROWS = {NSTREME, PACKING, ROMON_PORT}
RADIO_RATES = {"rates-b": ("1", "2", "5.5", "11"),
               "rates-a-g": ("6", "9", "12", "18", "24", "36", "48", "54")}
SWOS_POLICY = {"address-acquisition-mode": "swos-mode", "static-ip-address": "swos-address",
               "allow-from": "swos-network", "allow-from-ports": "swos-port", "allow-from-vlan": "swos-vlan"}
SWOS_MODES = ("dhcp", "dhcp-with-fallback", "static")
RADIO_STATS = ("rx-signal-strength tx-signal-strength rx-rate tx-rate packets-tx-rx bytes-tx-rx "
               "frames-tx-rx frame-bytes-tx-rx hw-frames-tx-rx hw-frame-bytes-tx-rx tx-retries-timeout "
               "tx-retries-lost rx-bad-seqs rx-duplicates connected").split()
NETWORK = {
    MAC: ("allow-mac-policy", "allowed-interface-list", "allowed-interface-list !list-status !members"),
    MACWIN: ("allow-mac-policy", "allowed-interface-list", "allowed-interface-list !list-status !members"),
    MACPING: ("allow-mac-policy", "enabled,mac-ping-server-enabled", "?enabled ?mac-ping-server-enabled"),
    MACSESS: ("", "interface,src-address,uptime", "!interface !src-address !uptime"),
    ROMON: ("allow-romon-policy", "enabled,id,current-id", "?enabled id !current-id"),
    ROMON_PORT: ("allow-romon-policy", ".id,interface,forbid,cost,disabled,comment", "interface ?forbid #cost !disabled comment"),
    PACKING: ("allow-packing", ".id,interface,packing,unpacking,aggregated-size,disabled",
              "interface packing unpacking #aggregated-size ?disabled"),
    NSTREME: ("allow-framing", ".id,name,mac-address,tx-radio,rx-radio,remote-mac,tx-band,rx-band,"
              "tx-frequency,rx-frequency,tx-channel-width,rx-channel-width,framer-policy,framer-limit,disabled,"
              + "disable-csma,rates-b,rates-a-g," + ",".join(RADIO_STATS),
              "!name !mac-address !tx-radio !rx-radio !remote-mac !tx-band !rx-band "
              "!tx-frequency !rx-frequency !tx-channel-width !rx-channel-width framer-policy #framer-limit !disabled "
              "?disable-csma rates-b rates-a-g "
              + " ".join("!" + key for key in RADIO_STATS)),
}
EXTRA_LISTS = {"system/routerboard/" + part for part in ("mem-data-rate", "boot-devices", "sim-slots", "sim-links")}
EXTENDED = {
    **NETWORK,
    POWER: ("allow-input-power", "version,ether1-poe-in-long-cable," + POWER_BUDGET,
            "!version ?ether1-poe-in-long-cable !source " + " ".join("!" + key for key in POWER_BUDGET.split(","))),
    MODE: ("allow-buttons", "enabled,hold-time", "?enabled hold-time"),
    RESET: ("allow-buttons", "enabled,hold-time", "?enabled hold-time"),
    SWOS: ("allow-swos-identity", "address-acquisition-mode,static-ip-address,identity,allow-from,allow-from-ports,allow-from-vlan",
           "address-acquisition-mode static-ip-address identity allow-from allow-from-ports #allow-from-vlan"),
    ESIM: ("", "interface,nickname,profile-name,spn", "!interface !nickname !profile-name !spn"),
    **{p: ("", "name", "!name") for p in sorted(EXTRA_LISTS)},
}
SETTINGS, POE, HEALTH, FANS = (BASE+"/"+k for k in ("settings","poe","health","fans"))
CHIP, PORT, L3HW = (BASE+"/"+k for k in ("switch","switch-port","l3hw-settings"))
ISOLATION = BASE+"/port-isolation"
CHIP_PATHS = {CHIP,PORT,L3HW,ISOLATION}
PORT_GRANTS = ("allow-qos","allow-shared-qos","allow-switch-rules","allow-port-vlan","allow-port-isolation",
               "allow-mirror")
VLAN_FIELDS = {"vlan-mode","vlan-header","default-vlan-id"}
MIRROR_FIELDS = {"mirror-source","mirror-ingress","mirror-egress"}
SWITCH_L3 = "interface/ethernet/switch/l3hw-settings"
CHIP_FLAGS = {"l3-hw-offloading","qos-hw-offloading","limit-broadcasts","limit-unknown-unicasts",
              "limit-unknown-multicasts","ipv6-hw","icmp-reply-on-error","fasttrack-hw","supports-fasttrack-hw",
              "cpu-flow-control","mirror-ingress","mirror-egress","rspan","autorestart"}
RUN = Path("/run/openros-board-peer")
SINGLE = set()
SECRET_FIELDS = {BASE:{"password"}}
SCHEMAS = {
    BASE: (provider.EDIT + " refresh", "*name *serial-number " + ros.FIELDS +
           " ?disabled ?allow-settings ?allow-fans poe-port switch-chip switch-port ?allow-switch-settings "
           "?allow-l3hw ?allow-qos ?allow-shared-qos ?allow-switch-rules ?allow-port-vlan ?allow-port-isolation "
           "?allow-mirror monitor-port ?allow-cpu-flow-control ?include-board-controls ?allow-input-power "
           "?allow-buttons ?allow-swos-identity ?allow-swos-policy swos-mode swos-address swos-network swos-port #swos-vlan "
           "?include-network-controls ?allow-mac-policy mac-management-list mac-management-members "
           "?allow-romon-policy ?allow-framing ?allow-packing network-interface comment !model !revision !firmware-type "
           "!current-firmware !factory-firmware !upgrade-firmware !last-refresh !status !unavailable"),
    SETTINGS: ("set", "!board !serial-number ?silent-boot baud-rate boot-delay enter-setup-on cpu-mode "
               "boot-protocol !boot-device !boot-os !cpu-frequency !last-refresh !?editable"),
    POE: ("set", "!board !serial-number !name poe-out #poe-priority !poe-voltage !poe-out-status "
          "!poe-out-current !poe-out-power !last-refresh !?editable"),
    HEALTH: ("","!board !serial-number !name !value !type !last-refresh"),
    CHIP: ("set","!board !serial-number !name !type ?l3-hw-offloading ?qos-hw-offloading "
           "?cpu-flow-control mirror-source !mirror-target !mirror-egress-target !?rspan !last-refresh !?editable"),
    PORT: ("set","!board !serial-number !name !switch default-vlan-id vlan-mode vlan-header "
           "?mirror-ingress ?mirror-egress !mirror-ingress-target "
           "ingress-rate egress-rate #storm-rate ?limit-broadcasts ?limit-unknown-unicasts "
           "?limit-unknown-multicasts ?l3-hw-offloading !last-refresh !?editable"),
    ISOLATION: ("set","!board !serial-number !name !switch forwarding-override !current-forwarding-override "
                "!last-refresh !?editable"),
    L3HW: ("set","!board !serial-number ?fasttrack-hw ?ipv6-hw ?icmp-reply-on-error ?autorestart !?supports-fasttrack-hw "
           "!route-queue-limit-low !route-queue-limit-high !last-refresh !?editable"),
    FANS: ("set","!board !serial-number fan-mode fan-switch #fan-min-speed-percent !fan-target-temp "
           "!fan-full-speed-temp !fan-control-interval !fan-on-threshold !last-refresh !?editable"),
}
HINTS = {
    BASE:"Add a trusted RouterOS v7 www-ssl endpoint and its exact board serial number. Enable and refresh "
         "explicitly. All remote edits are opt-in. Choose a chip and physical port to load ASIC QoS. "
         "Enable each physical control separately. VLAN and isolation edits can disconnect management. "
         "For mirroring, authorize a dedicated monitor-port already configured as the destination. "
         "Include Board Controls loads buttons, power, SIM and SwOS. Include Network Controls loads "
         "MAC services, RoMON and existing packing and Nstreme records. Grant write permissions separately.",
    SETTINGS:"Changes apply to the selected physical board. Some require a later reboot. No automatic reboots.",
    POE:"Only the explicitly named port may be edited. Choose off or auto-on. Turning off a port can disconnect a device.",
    HEALTH:"Last refreshed RouterOS sensor readings. Missing sensor families depend on the board.",
    CHIP:"External switch settings. Requires switch-chip and allow-switch-settings. Enabling hardware forwarding "
         "can bypass CPU firewall traversal. L3 changes additionally require allow-l3hw.",
    PORT:"Select one physical switch-chip and switch-port in the board profile. Rates are in bit/s, with optional "
         "k, M or G. Storm control uses a percentage of negotiated link speed. Port VLAN and mirror edits "
         "require additional permissions and support from the selected chip.",
    ISOLATION:"Hardware port isolation on the selected board. Use comma-separated physical egress ports "
              "on the same switch. Use none to remove an existing override. Keep independent management access.",
    L3HW:"Global L3 hardware controls require a single switch and allow-l3hw. Review firewall, routing and "
         "hardware limits before enabling IPv6 or FastTrack offload.",
    FANS:"Enable automatic fan control, request continuous operation or raise the minimum fan speed.",
}
SCHEMAS[SWITCH_L3] = ("set",SCHEMAS[L3HW][1] + " !source !ipv4-offloaded !ipv6-offloaded !offload-failed !trapped")
SCHEMAS.update(qos.SCHEMAS)
HINTS.update(qos.HINTS)
SCHEMAS.update(rules.SCHEMAS)
HINTS.update(rules.HINTS)
for _path, (_permission, _, _spec) in EXTENDED.items():
    ops = "set refresh" if _permission else "refresh"
    if _path == NSTREME:
        ops += " reset-counters"
    if _path == PACKING:
        ops += " add remove enable disable"
    if _path == ROMON_PORT:
        ops += " add"
    board = "board" if _path in (PACKING, ROMON_PORT) else "!board"
    SCHEMAS[_path] = (ops, board + " !serial-number !last-refresh !editable !snapshot-age !stale !changed-fields " + _spec)
    HINTS[_path] = ("RouterBOARD peer hardware only. Select Include Board Controls in the pinned profile, "
                    "then Refresh. Missing menus are listed on the peer. " +
                    ("Changes require " + _permission + " and a fresh matching snapshot." if _permission else
                     "Inventory only. No firmware, SIM or profile provisioning operations."))
HINTS[SWITCH_L3] = ("Local counts show Linux hardware route flags in the main table. Remote settings come from "
                    "explicitly refreshed RouterBOARD profiles. Changes target only the selected physical board.")
HINTS[BASE] += (" For MAC management, pin the exact comma-separated static list members before selecting a list. "
                "SwOS policy changes require separate approval of each target value and independent management access.")
HINTS[POWER] = ("Refresh a pinned board to view its power budget and long-cable state. "
                "Only restoration of short detection is supported. Firmware remains under local control.")
HINTS[SWOS] = ("Keep independent management access. Authorize each SwOS policy target in the board profile. "
               "Only tighter access limits can be applied. Identity changes have a separate permission.")
HINTS[MODE] = HINTS[RESET] = ("The physical button uses the script already selected on the board. "
                             "Use a hold range from 0s to 1m, for example 3s..5s.")
HINTS[ROMON] += " Set the locally administered ID only while disabled. Use 00:00:00:00:00:00 for automatic selection."
HINTS[ROMON_PORT] += " Add accepts a board and its approved interface and creates an explicit exclusion."
HINTS[PACKING] += (" Add creates a disabled record on the board profile's approved interface. "
                   "Only disabled records can be removed.")
HINTS[NSTREME] += " While disabled, set supported rates in Mbps or restore CSMA."
for _path, _text in {
    MAC: "Set none to stop MAC Telnet or use the exact management interface list approved in the board profile.",
    MACWIN: "Set none to stop MAC WinBox or choose the previously approved management interface list.",
    MACPING: "Enable or disable MAC ping replies on the selected remote device.",
    MACSESS: "Last refreshed MAC management sessions on the board.",
    ROMON: "Disable participation on the board. Enabling and secret management require independent provisioning.",
    ROMON_PORT: "Adjust cost or exclude the named network interface. Wildcard rules are protected.",
    PACKING: "On the approved link, disable an existing packing rule before changing modes or aggregate size. Use matching settings at both endpoints.",
    NSTREME: "Adjust aggregation policy and frame limit on the named dual-radio interface. Frequency and regulatory settings are read only.",
}.items():
    HINTS[_path] = "RouterBOARD peer only. Enable Include Network Controls and refresh the board. " + _text
DEFAULTS = {BASE:{**ros.DEFAULTS,"allow-settings":False,"allow-fans":False,"disabled":True,"poe-port":""}}
INFO = "routerboard,serial-number,model,revision,firmware-type,current-firmware,factory-firmware,upgrade-firmware"
PATHS = {SETTINGS:"system/routerboard/settings", POE:"interface/ethernet/poe",
         CHIP:"interface/ethernet/switch",PORT:"interface/ethernet/switch/port",
         ISOLATION:"interface/ethernet/switch/port-isolation",
         L3HW:"interface/ethernet/switch/l3hw-settings",
         HEALTH:"system/health", FANS:"system/health/settings"}
FIELDS = {SETTINGS:"silent-boot,baud-rate,boot-delay,enter-setup-on,cpu-mode,boot-protocol,boot-device,boot-os,cpu-frequency",
          CHIP:".id,name,type,l3-hw-offloading,qos-hw-offloading,cpu-flow-control,mirror-source,mirror-target,"
               "mirror-egress-target,rspan",
          ISOLATION:".id,name,switch,forwarding-override,current-forwarding-override",
          PORT:".id,name,switch,default-vlan-id,vlan-mode,vlan-header,ingress-rate,egress-rate,storm-rate,"
               "mirror-ingress,mirror-egress,mirror-ingress-target,"
               "limit-broadcasts,limit-unknown-unicasts,limit-unknown-multicasts,l3-hw-offloading",
          L3HW:"fasttrack-hw,ipv6-hw,icmp-reply-on-error,autorestart,supports-fasttrack-hw,route-queue-limit-low,route-queue-limit-high",
          POE:".id,name,poe-out,poe-priority,poe-voltage,poe-out-status,poe-out-current,poe-out-power",
          HEALTH:"name,value,type", FANS:"fan-mode,fan-switch,fan-min-speed-percent,fan-target-temp,"
          "fan-full-speed-temp,fan-control-interval,fan-on-threshold"}


def _port_names(value):
    if isinstance(value, list):
        value = ",".join(_scalar(v) for v in value)
    result = [name.strip() for name in str(value).split(",")]
    if (len(result) > 32 or len(result) != len(set(result)) or len(",".join(result)) > 256
            or any(not provider.LABEL.fullmatch(name) or name.lower() in ("all", "none", "dynamic", "static")
                   for name in result)):
        raise ValueError("Pin up to 32 distinct named interfaces")
    return sorted(result)


def _swos_target(key, value):
    if key == "address-acquisition-mode" and value in SWOS_MODES:
        return value
    if key == "static-ip-address" and isinstance(value, str):
        addr = ipaddress.IPv4Address(value)
        if addr.is_global or addr.is_private:
            if not (addr.is_loopback or addr.is_multicast or addr.is_reserved or int(addr) < 1 << 24):
                return str(addr)
    if key == "allow-from" and isinstance(value, str):
        network = ipaddress.IPv4Network(value)
        if network.prefixlen and not (network.is_multicast or network.is_loopback or network.is_reserved):
            return str(network)
    if key == "allow-from-ports" and isinstance(value, str):
        ports = _port_names(value)
        if len(ports) == 1:
            return ports[0]
    if key == "allow-from-vlan" and type(value) is int and 1 <= value <= 4094:
        return value
    raise ValueError("Invalid SwOS target for " + key)


def _authorize_swos(row, old, attrs):
    if "identity" in attrs and not row.get("allow-swos-identity"):
        raise ValueError("Authorize SwOS identity changes first")
    for key in attrs.keys() & SWOS_POLICY.keys():
        pinned = row.get(SWOS_POLICY[key])
        if not row.get("allow-swos-policy") or not pinned or attrs[key] != _swos_target(key, pinned):
            raise ValueError("Select the exact authorized SwOS target for " + key)
        if key == "allow-from" and not ipaddress.IPv4Network(attrs[key]).subnet_of(ipaddress.IPv4Network(old[key])):
            raise ValueError("SwOS management can only be restricted to a subnet of its current range")
        if key == "allow-from-ports" and old[key] not in ("", "all") and attrs[key] not in _port_names(old[key]):
            raise ValueError("Choose a currently allowed SwOS port")
        if key == "allow-from-vlan" and old[key] not in (0, attrs[key]):
            raise ValueError("Changing an existing SwOS management VLAN requires local approval")
    mode = attrs.get("address-acquisition-mode")
    if mode in ("static", "dhcp-with-fallback") and (
            not row.get("swos-address") or attrs.get("static-ip-address", old.get("static-ip-address")) != row["swos-address"]):
        raise ValueError("Pin the exact static or fallback address before changing the SwOS mode")


def _button_hold(value):
    def seconds(part):
        match = re.fullmatch(r"([0-9]{1,2})(?:s)?|1m(?:0s)?|(?:00:)?0([01]):([0-5][0-9])", part)
        if match:
            n = int(match[1]) if match[1] else (int(match[2])*60 + int(match[3]) if match[2] else 60)
            if 0 <= n <= 60:
                return n
        raise ValueError("Enter a hold interval from 0s through 1m")
    parts = str(value).split("..")
    low, high = seconds(parts[0]), seconds(parts[-1])
    if len(parts) > 2 or low > high:
        raise ValueError("Button hold time must be an ordered interval")
    return f"{low}s..{high}s"


def _radio_rates(key, value):
    values = value if isinstance(value, list) else str(value).split(",")
    rates = [str(rate).strip().lower().removesuffix("mbps") for rate in values]
    if not rates or len(rates) != len(set(rates)) or set(rates).difference(RADIO_RATES[key]):
        raise ValueError("Select distinct supported Mbps values for " + key)
    return ",".join(rate + "Mbps" for rate in RADIO_RATES[key] if rate in rates)


def _validate(tables):
    if len(tables[BASE]) > 8:
        raise ValueError("Up to eight remote board profiles")
    serials = set()
    for row in tables[BASE]:
        ros.validate(row)
        if any(row.get(perm) for path, (perm, _, _) in EXTENDED.items() if perm and path not in NETWORK) and not row.get("include-board-controls"):
            raise ValueError("Enable board controls before granting extended hardware permissions")
        if any(row.get(perm) for perm, _, _ in NETWORK.values() if perm) and not row.get("include-network-controls"):
            raise ValueError("Enable network controls before granting network permissions")
        if row.get("allow-swos-policy") and (not row.get("include-board-controls")
                                              or not any(row.get(k) for k in SWOS_POLICY.values())):
            raise ValueError("Include board controls and pin at least one SwOS target")
        for key, target in SWOS_POLICY.items():
            if row.get(target) not in ("", None):
                _swos_target(key, row[target])
        if row.get("mac-management-members"):
            _port_names(row["mac-management-members"])
            if not row.get("mac-management-list"):
                raise ValueError("Select the MAC management list for the pinned interfaces")
        for field in ("mac-management-list", "network-interface"):
            value = row.get(field, "")
            if value and (not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", value) or
                          value.lower() in ("all", "none", "dynamic", "static")):
                raise ValueError("Specify one non-wildcard interface or management list name")
        if (row.get("allow-packing") or row.get("allow-framing")) and not row.get("network-interface"):
            raise ValueError("Select an existing remote network interface for packing or radio framing")
        serial = row["serial-number"]
        if not re.fullmatch("[a-zA-Z0-9-]{4,64}",serial) or serial in serials:
            raise ValueError("Use a distinct physical board serial number")
        serials.add(serial)
        if row["poe-port"] and not re.fullmatch(r"[\w. -]{1,63}",row["poe-port"]):
            raise ValueError("Enter one PoE port name")
        for key in ("switch-chip","switch-port","monitor-port"):
            if row.get(key) and not re.fullmatch(r"[\w. -]{1,63}",row[key]):
                raise ValueError("Supply an exact switch or port name")
        if not row.get("switch-chip") and any(row.get(k) for k in ("allow-switch-settings","allow-l3hw","switch-port","monitor-port")):
            raise ValueError("Select a switch chip before authorizing switch changes")
        if any(row.get(k) for k in PORT_GRANTS) and (not row.get("switch-port") or "cpu" in row["switch-port"].lower()
                                     or not row.get("allow-switch-settings")):
            raise ValueError("Select one physical switch port and enable switch settings for port controls")
        if row.get("allow-mirror") and (row.get("monitor-port","").lower() in ("","none","cpu")
                or "cpu" in row["monitor-port"].lower() or row["monitor-port"] == row["switch-port"]):
            raise ValueError("Authorize a separate physical monitor port")
        if row.get("allow-cpu-flow-control") and not row.get("allow-switch-settings"):
            raise ValueError("Authorize switch settings before changing CPU flow control")
        if row.get("allow-shared-qos") and not row.get("allow-qos"):
            raise ValueError("Allow QoS changes before allowing shared QoS changes")


DB = provider.Database("board-peer",SCHEMAS,DEFAULTS,SINGLE,_validate,secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def _file(row):
    return RUN / (row[".id"][1:] + ".json")


def _snapshot(row):
    if not row["disabled"] and _file(row).exists():
        return json.loads(_file(row).read_text())
    return {}


def _scalar(value):
    if isinstance(value,bool):
        return "true" if value else "false"
    if isinstance(value,(str,int,float)) and str(value).isprintable() and len(str(value).encode()) <= 256:
        return str(value)
    raise ValueError("Invalid RouterOS field")


def _identity(client,row):
    records = client.print("system/routerboard",INFO)
    if (len(records) != 1 or records[0].get("serial-number") != row["serial-number"]
            or _scalar(records[0].get("routerboard")) not in ("yes","true","1")):
        raise ValueError("RouterBOARD serial number or hardware type does not match")
    return {k:_scalar(v) for k,v in records[0].items() if k != "routerboard" and v not in (None,"")}


def _rate(value):
    parts = re.fullmatch(r"([0-9]{1,13})([kKmMgG]?)(?:bps)?",str(value))
    if not parts:
        raise ValueError("Specify a rate in bit/s, k, M or G")
    rate = int(parts[1])*{"":1,"k":1000,"m":10**6,"g":10**9}[parts[2].lower()]
    if rate > 10**12:
        raise ValueError("Switch rate exceeds 1 Tbit/s")
    return str(rate)


def _management_members(client, name):
    provider.label(name)
    if name.lower() in ("none", "all", "static", "dynamic"):
        raise ValueError("Select a named static membership list")
    records = client.print("interface/list", "name,include,exclude,dynamic", ["name=" + name])
    if len(records) != 1 or records[0].get("name") != name:
        raise ValueError("The approved management list is unavailable")
    target = records[0]
    if (target.get("include") or target.get("exclude")
            or _scalar(target.get("dynamic", False)) not in ("false", "no", "0")):
        raise ValueError("Use an explicit list without inherited or dynamic membership")
    members = client.print("interface/list/member", "list,interface,dynamic,disabled", ["list=" + name])
    values = []
    for member in members:
        if member.get("list") != name or any(
                _scalar(member.get(key, False)) not in ("false", "no", "0") for key in ("dynamic", "disabled")):
            raise ValueError("Only explicitly enabled static members can be approved")
        values.append(member.get("interface"))
    return _port_names(values)


def _mac_scope(client, row, name):
    if name == "none":
        return {"list-status": "disabled", "members": ""}
    if not name or name != row.get("mac-management-list"):
        return {"list-status": "outside approved list", "members": ""}
    try:
        members = _management_members(client, name)
    except ValueError:
        return {"list-status": "cannot verify static membership", "members": ""}
    expected = row.get("mac-management-members")
    status = "members unpinned" if not expected else "approved" if members == _port_names(expected) else "membership differs"
    return {"list-status": status, "members": ",".join(members)}


def _collect(client,row,path):
    endpoint = path
    if path == POWER:
        try:
            items = client.print(path, EXTENDED[path][1])
        except ValueError as exc:
            if str(exc) not in ("RouterOS REST returned HTTP 404", "RouterOS REST returned HTTP 400"):
                raise
            items = []
        if not any(items):
            endpoint = POWER_GLOBAL
            items = client.print(endpoint, EXTENDED[path][1])
    else:
        items = (client.print(path, EXTENDED[path][1]) if path in EXTENDED else client.print(PATHS[path],FIELDS[path]))
    if len(items) > (256 if path in (POE,HEALTH,CHIP,PORT,ISOLATION,ESIM,MACSESS) or path in EXTRA_LISTS | MANAGED_ROWS else 1):
        raise ValueError("Unexpected RouterOS table size")
    result = []
    for i,raw in enumerate(items):
        if path in EXTENDED and not raw:
            continue
        if path == MACPING and "mac-ping-server-enabled" in raw:
            flag = raw.pop("mac-ping-server-enabled")
            if "enabled" in raw and raw["enabled"] != flag:
                raise ValueError("Inconsistent MAC ping state")
            legacy = "enabled" not in raw
            raw["enabled"] = flag
        else:
            legacy = False
        if path == SWOS:
            for key in ("allow-from", "allow-from-ports"):
                if isinstance(raw.get(key), list):
                    raw[key] = ",".join(_scalar(v) for v in raw[key])
            if raw.get("allow-from"):
                raw["allow-from"] = str(ipaddress.IPv4Network(_scalar(raw["allow-from"])))
        if path in (MODE, RESET) and raw.get("hold-time"):
            raw["hold-time"] = _button_hold(_scalar(raw["hold-time"]))
        if path == ISOLATION:
            for key in ("forwarding-override","current-forwarding-override"):
                values = raw.get(key)
                if isinstance(values,list):
                    values = ",".join(_scalar(v) for v in values)
                if values is not None:
                    raw[key] = ",".join(sorted(v.strip() for v in _scalar(values).split(",") if v.strip())) or "none"
        if path == CHIP and raw.get("mirror-source") == "":
            raw["mirror-source"] = "none"
        if path == NSTREME:
            for field in RADIO_RATES:
                if raw.get(field):
                    raw[field] = _radio_rates(field, raw[field])
                else:
                    raw.pop(field, None)
            for field in RADIO_STATS:
                if isinstance(raw.get(field), list):
                    raw[field] = ",".join(_scalar(v) for v in raw[field])
        item = {k:_scalar(v) for k,v in raw.items() if v not in (None,"")}
        ref = item.pop(".id","")
        if path in EXTENDED and not item:
            continue
        if path == SWOS and raw.get("allow-from-ports") == "":
            item["allow-from-ports"] = ""
        if path in (MODE, RESET) and raw.get("hold-time") == "":
            item["hold-time"] = ""
        if path == POWER:
            item["source"] = endpoint
        if legacy:
            item["_legacy"] = True
        if path in (MAC, MACWIN):
            item.update(_mac_scope(client, row, item.get("allowed-interface-list")))
        if path == ROMON:
            for key in ("id", "current-id"):
                if key in item:
                    item[key] = item[key].upper()
        if path in MANAGED_ROWS:
            if not re.fullmatch(r"\*[0-9a-fA-F]{1,16}", ref) or not item.get("name" if path == NSTREME else "interface"):
                raise ValueError("Incomplete managed interface record")
            item["_selector"] = ref
        if path in (POE,CHIP,PORT,ISOLATION):
            if not re.fullmatch(r"\*[0-9a-fA-F]{1,16}",ref) or not item.get("name"):
                continue
            item["_selector"] = ref
        qualifier = item.get("name", "")
        if path == MACSESS:
            qualifier = item.get("interface", "") + "/" + item.get("src-address", "")
        token = f"{row['.id']}/{path}/{ref or (qualifier if path in EXTRA_LISTS | {MACSESS} else i)}/{qualifier}"
        item[".id"] = "*" + hashlib.sha256(token.encode()).hexdigest()[:12].upper()
        for flag in (CHIP_FLAGS | {"silent-boot", "ether1-poe-in-long-cable", "enabled", "forbid", "disabled",
                                   "disable-csma", "connected"}) & item.keys():
            if item[flag] not in ("true","false","yes","no","1","0"):
                del item[flag]
            else:
                item[flag] = item[flag] in ("true","yes","1")
        for field in ("ingress-rate","egress-rate"):
            if field in item:
                try:
                    item[field] = _rate(item[field])
                except ValueError:
                    del item[field]
        for field in ("fan-min-speed-percent","poe-priority","storm-rate","cost","framer-limit","aggregated-size",
                      "allow-from-vlan", "tx-frequency", "rx-frequency", "rx-duplicates", "rx-bad-seqs",
                      "tx-retries-timeout", "tx-retries-lost"):
            if field in item:
                if item[field].isdecimal():
                    item[field] = int(item[field])
                else:
                    del item[field]
        result.append(item)
    return result


def _refresh(row):
    if row["disabled"]:
        raise ValueError("Enable the board profile first")
    _file(row).unlink(missing_ok=True)
    with ros.Client(row, bind_leaf=True) as client:
        info = _identity(client,row)
        data = {"info":info,"time":time.monotonic(),"stamp":int(time.time()),"unavailable":[]}
        for path in PATHS:
            try:
                data[path] = _collect(client,row,path)
            except ValueError:
                data[path] = []
            if not data[path]:
                data["unavailable"].append(path.split("/")[-1])
        for item in data[L3HW]:
            item["_single"] = len(data[CHIP]) == 1 and data[CHIP][0].get("name") == row.get("switch-chip")
        fingerprint = client.peer_fingerprint
    data["_leaf"] = fingerprint
    for enabled, paths in (("include-board-controls", sorted(EXTENDED.keys() - NETWORK.keys())),
                           ("include-network-controls", (MAC, MACWIN, MACPING, MACSESS)),
                           ("include-network-controls", (ROMON, ROMON_PORT, NSTREME, PACKING))):
        if not row.get(enabled):
            continue
        with ros.Client({**row, "certificate-fingerprint": fingerprint}, bind_leaf=True) as client:
            _identity(client, row)
            for path in paths:
                try:
                    data[path] = _collect(client, row, path)
                except ValueError:
                    data[path] = []
                    data["unavailable"].append(path)
                else:
                    if path in (PACKING, ROMON_PORT):
                        data.setdefault("_readable", []).append(path)
                    elif not data[path]:
                        data["unavailable"].append(path)
    qos.refresh(row, data, fingerprint)
    rules.refresh(row, data, fingerprint)
    RUN.mkdir(mode=0o700,parents=True,exist_ok=True)
    atomic(_file(row),json.dumps(data))
    return {".id":row[".id"],"model":info.get("model",""),"last-refresh":data["stamp"],
            "unavailable":",".join(data["unavailable"])}


def _editable(row,path,item):
    if path in NETWORK:
        permission = NETWORK[path][0]
        if not permission or not row.get("include-network-controls") or not row.get(permission):
            return False
        if path in MANAGED_ROWS:
            return item.get("name" if path == NSTREME else "interface") == row.get("network-interface")
        return True
    if path in EXTENDED:
        permission = EXTENDED[path][0]
        if path == SWOS and row.get("include-board-controls") and row.get("allow-swos-policy"):
            return True
        if path == POWER and "ether1-poe-in-long-cable" not in item:
            return False
        return bool(permission and row.get("include-board-controls") and row.get(permission))
    if path in rules.SCHEMAS:
        return rules.editable(row,path,item)
    if path in qos.SCHEMAS:
        return qos.editable(row,path,item)
    if path in CHIP_PATHS:
        if not row.get("switch-chip") or not row.get("allow-switch-settings"):
            return False
        if path == CHIP:
            return item.get("name") == row["switch-chip"]
        if path == L3HW:
            return bool(item.get("_single") and row.get("allow-l3hw"))
        if path == ISOLATION and not row.get("allow-port-isolation"):
            return False
        return bool(row.get("switch-port") and item.get("switch") == row["switch-chip"]
                    and item.get("name") == row["switch-port"] and "cpu" not in row["switch-port"].lower())
    if path == POE:
        return bool(row["poe-port"]) and item.get("name") == row["poe-port"]
    return (path == SETTINGS and row["allow-settings"]) or (path == FANS and row["allow-fans"])


def _clock(data, path):
    return data.get("_clocks", {}).get(path, data)


def _fresh(data, path=None):
    return 0 <= time.monotonic() - _clock(data, path).get("time", -1000) <= 300


def _publish_table(row, data, path, table):
    # The caller holds the profile lock and has authenticated both the TLS
    # certificate and board serial. Never renew a sibling table's edit window.
    old = {r[".id"]: r for r in data.get(path, [])}
    if len({r[".id"] for r in table}) != len(table):
        raise ValueError("Duplicate board entry. Refresh the entire board profile")
    changes = {}
    for item in table:
        key = item[".id"]
        prior = old.get(key)
        if prior is None:
            changes[key] = "new entry"
            continue
        names = {k for k in prior.keys() | item.keys() if not k.startswith((".", "_"))}
        if path == NSTREME:
            names = names.difference(RADIO_STATS)
        changes[key] = ",".join(sorted(k for k in names if prior.get(k) != item.get(k)))
    data[path] = table
    stamp = int(time.time())
    data.setdefault("_clocks", {})[path] = {"stamp": stamp, "time": time.monotonic(), "changes": changes}
    unavailable = [p for p in data.get("unavailable", []) if p != path]
    data["unavailable"] = unavailable if table or path in (PACKING, ROMON_PORT) else unavailable + [path]
    atomic(_file(row), json.dumps(data))
    return stamp


def read(path):
    if path == SWITCH_L3:
        from openros_switch_asic import l3_status
        return [l3_status(), *({**item,"source":"RouterOS peer"} for item in read(L3HW))]
    result = []
    with provider.locked(DB.name):
        for row in DB.load()[BASE]:
            data = _snapshot(row)
            clock = _clock(data, path)
            stamp = clock.get("stamp","")
            if path == BASE:
                state = "disabled" if row["disabled"] else "refresh required" if not data else (
                    "cached" if _fresh(data) else "stale")
                result.append({**DB.public(path,row),**data.get("info",{}),"last-refresh":stamp,
                               "status":state,"unavailable":",".join(data.get("unavailable",[]))})
                continue
            for raw in data.get(path,[]):
                public = {k:v for k,v in raw.items() if not k.startswith("_")}
                public.update({"board":row["name"],"serial-number":row["serial-number"],"last-refresh":stamp})
                if path != HEALTH:
                    public["editable"] = _fresh(data, path) and _editable(row,path,raw)
                if path in EXTENDED:
                    public.update({"snapshot-age": max(0, int(time.monotonic() - clock["time"])),
                                   "stale": not _fresh(data, path),
                                   "changed-fields": clock.get("changes", {}).get(raw[".id"], "")})
                if path == MACPING and "enabled" in raw:
                    public["mac-ping-server-enabled"] = raw["enabled"]
                if path == ROMON_PORT:
                    public.setdefault("comment", "")
                result.append(public)
    return result


def _payload(path,old,attrs):
    if path in NETWORK:
        optional = {"comment"} if path == ROMON_PORT else set()
        if not attrs or attrs.keys() - old.keys() - optional:
            raise ValueError("Select properties reported by this board")
        for k, v in attrs.items():
            if path in (MAC, MACWIN) and k == "allowed-interface-list":
                continue  # Checked against the pinned profile in _edit.
            if (path, k) in ((MACPING, "enabled"), (PACKING, "disabled")) and type(v) is bool:
                continue
            if path == ROMON:
                if k == "enabled" and v is False:
                    continue
                if (k == "id" and old.get("enabled") is False and isinstance(v, str)
                        and re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", v)
                        and (v == "00:00:00:00:00:00" or int(v[:2], 16) & 3 == 2)):
                    continue
            if path == ROMON_PORT and (k == "forbid" and v is True or k == "cost" and type(v) is int and 1 <= v <= 65535):
                continue
            if path == ROMON_PORT and k == "comment" and isinstance(v, str) and len(v.encode()) <= 128 and (not v or v.isprintable()):
                continue
            if path == PACKING:
                if not old.get("disabled") or attrs.get("disabled") is False:
                    raise ValueError("Disable the packing rule before changing aggregation settings")
                if k == "aggregated-size" and type(v) is int and 20 <= v <= 16384:
                    continue
                if k in ("packing", "unpacking") and v in ("simple", "none", "compress-all", "compress-headers"):
                    continue
            if path == NSTREME and (k == "framer-policy" and v in ("none", "best-fit", "dynamic-size", "exact-size")
                                    or k == "framer-limit" and type(v) is int and 64 <= v <= 4000):
                continue
            if path == NSTREME and old.get("disabled") is True:
                if k in RADIO_RATES and _radio_rates(k, v) == v or k == "disable-csma" and v is False:
                    continue
            raise ValueError("Unsupported device policy or framing setting")
        return {k: _scalar(v) if v != "" else "" for k, v in attrs.items()}
    if path in EXTENDED:
        if not attrs or attrs.keys() - old.keys():
            raise ValueError("Select properties reported by this physical board")
        for key, value in attrs.items():
            if path == POWER and key == "ether1-poe-in-long-cable":
                if value is not False:
                    raise ValueError("Disabling PoE short detection requires an on-site hardware review")
                continue
            if path == SWOS and key == "identity" and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", value):
                continue
            if path == SWOS and key in SWOS_POLICY and _swos_target(key, value) == value:
                continue
            if path in (MODE, RESET):
                if key == "enabled" and type(value) is bool:
                    continue
                if key == "hold-time" and value == _button_hold(value):
                    continue
            raise ValueError("Unsupported board setting or hold interval")
        return {k: _scalar(v) for k, v in attrs.items()}
    if path in CHIP_PATHS:
        if not attrs or any(k not in old for k in attrs):
            raise ValueError("Select properties reported by this switch chip")
        for key,value in attrs.items():
            if path == PORT and key == "vlan-mode" and value in ("disabled","fallback","check","secure"):
                continue
            if path == PORT and key == "vlan-header" and value in ("leave-as-is","always-strip","add-if-missing"):
                continue
            if path == PORT and key == "default-vlan-id" and (value == "auto" or
                    re.fullmatch(r"0|[1-9][0-9]{0,3}",value) and int(value)<=4094):
                continue
            if path == CHIP and key == "mirror-source":
                continue  # Source and destination are checked against physical ports below.
            if path == ISOLATION and key == "forwarding-override":
                if value == "none":
                    return {"forwarding-override":""}
                names = [name.strip() for name in value.split(",")]
                if len(names)>32 or len(set(names))!=len(names) or any(
                        not re.fullmatch(r"[\w. -]{1,63}",name) or name=="none" for name in names):
                    raise ValueError("Choose distinct physical ports or none")
                attrs[key] = ",".join(sorted(names))
                continue
            if key in CHIP_FLAGS - {"supports-fasttrack-hw"} and type(value) is bool:
                if key == "fasttrack-hw" and value and old.get("supports-fasttrack-hw") is False:
                    raise ValueError("The switch does not support FastTrack offload")
                continue
            if path == PORT and key == "storm-rate" and type(value) is int and 0 <= value <= 100:
                continue
            if path == PORT and key in ("ingress-rate","egress-rate"):
                attrs[key] = _rate(value)
                continue
            raise ValueError("Unsupported switch setting or range")
        return {k:_scalar(v) for k,v in attrs.items()}
    allowed = {
        SETTINGS:{"silent-boot":(True,False),"enter-setup-on":("any-key","delete-key"),
                  "cpu-mode":("power-save","regular"),"boot-protocol":("bootp","dhcp"),
                  "baud-rate":BAUD,"boot-delay":tuple(f"{i}s" for i in range(1,10))},
        POE:{"poe-out":("off","auto-on"),"poe-priority":range(100)},
        FANS:{"fan-mode":("auto",),"fan-switch":("auto","on"),
              "fan-min-speed-percent":range(max(1,old.get("fan-min-speed-percent",0)),101)},
    }[path]
    if not attrs or any(k not in old or k not in allowed or v not in allowed[k] for k,v in attrs.items()):
        raise ValueError("Unsupported change for this board or missing property. Check the permitted settings")
    return {k:_scalar(v) for k,v in attrs.items()}


def _ports_for_change(row,data,chip,ports,attrs):
    """Pin every referenced hardware endpoint to its original selector."""
    def physical(name):
        cached = [p for p in data[PORT] if p["name"] == name]
        live = [p for p in ports if p["name"] == name]
        if (not name or "cpu" in name.lower() or len(cached)!=1 or cached!=live
                or live[0].get("switch") != chip["name"]):
            raise ValueError("Physical switch port absent, ambiguous or changed. Refresh this board")
        return live[0]
    source = physical(row["switch-port"])
    if "forwarding-override" in attrs and attrs["forwarding-override"] != "none":
        for target in attrs["forwarding-override"].split(","):
            if physical(target) == source:
                raise ValueError("Cannot forward back to the ingress port")
    if not MIRROR_FIELDS.intersection(attrs):
        return
    monitor = physical(row["monitor-port"])
    if monitor == source or chip.get("rspan"):
        raise ValueError("Mirroring needs a separate, local hardware target with RSPAN off")
    if "mirror-source" in attrs:
        allowed = ("none",source["name"])
        if chip.get("mirror-source") not in allowed or attrs["mirror-source"] not in allowed:
            raise ValueError("Only the explicitly selected source can be enabled or released")
        if chip.get("mirror-target") != monitor["name"]:
            raise ValueError("The existing mirror target must match the authorized monitor port")
    for key in ("mirror-ingress","mirror-egress"):
        if key not in attrs:
            continue
        target = (source.get("mirror-ingress-target",chip.get("mirror-target")) if key=="mirror-ingress"
                  else chip.get("mirror-egress-target",chip.get("mirror-target")))
        if target != monitor["name"]:
            raise ValueError("The configured direction must already target the authorized monitor port")


def _same_table(left, right):
    ids = {r[".id"] for r in left}
    return (len(ids) == len(left) == len(right)
            and sorted(left, key=lambda r: r[".id"]) == sorted(right, key=lambda r: r[".id"]))


def _require_interface(client, name, endpoint="interface"):
    entries = client.print(endpoint, "name,dynamic", ["name=" + name])
    if (len(entries) != 1 or entries[0].get("name") != name
            or _scalar(entries[0].get("dynamic", False)) not in ("false", "no", "0")):
        raise ValueError("Select a fixed interface on the approved board")


def _add_network(rows, path, values):
    attrs = dict(values)
    board = attrs.pop("board", None)
    interface = attrs.pop("interface", None)
    authorized = [r for r in rows if not r["disabled"] and r["name"] == board
                  and r.get("network-interface") == interface and interface
                  and _editable(r, path, {"interface": interface})]
    if len(authorized) != 1:
        raise ValueError("Specify the enabled board name and its authorized network interface")
    row = authorized[0]
    data = _snapshot(row)
    if not _fresh(data, path) or not data.get("_leaf") or path not in data.get("_readable", []):
        raise ValueError("Refresh this board successfully before adding a record")
    if path == PACKING:
        wanted = {"disabled": True, "packing": "none", "unpacking": "none", "aggregated-size": 1500}
        if attrs.get("disabled", True) is not True:
            raise ValueError("New packing records must start disabled")
    elif path == ROMON_PORT:
        wanted = {"forbid": True}
        if attrs.get("forbid", True) is not True:
            raise ValueError("Only explicit RoMON exclusions can be added")
    else:
        raise ValueError("This device table cannot be extended")
    model = {**wanted, **({"cost": 100, "comment": ""} if path == ROMON_PORT else {})}
    wanted.update(attrs)
    payload = _payload(path, model, wanted)
    payload["interface"] = interface
    with ros.Client({**row, "certificate-fingerprint": data["_leaf"]}, bind_leaf=True) as client:
        _identity(client, row)
        _require_interface(client, interface)
        before = _collect(client, row, path)
        if (len(before) >= 256 or any(i.get("interface") == interface for i in before)
                or not _same_table(before, data[path])):
            raise ValueError("Refresh the board and choose an interface without a matching rule")
        _file(row).unlink(missing_ok=True)
        client.request("PUT", path, payload)
        table = _collect(client, row, path)
        candidates = [i for i in table if i.get("interface") == interface]
        if (len(candidates) != 1 or not _same_table(before, [i for i in table if i not in candidates])
                or any(candidates[0].get(k, "" if k == "comment" else None) != v for k, v in wanted.items())
                or path == ROMON_PORT and candidates[0].get("disabled") is not False):
            raise ValueError("Add sent but readback differs. Refresh the board before retrying")
        stamp = _publish_table(row, data, path, table)
        return {".id": candidates[0][".id"], "interface": interface, "board": board,
                "status": "added and read back", "last-refresh": stamp, **wanted}


def _edit(rows,path,attrs,verb="set"):
    attrs = dict(attrs)
    if verb == "add":
        return _add_network(rows, path, attrs)
    ref = attrs.pop(".id",None)
    if path == PACKING and verb in ("enable", "disable"):
        if attrs:
            raise ValueError("Select one packing rule")
        attrs["disabled"] = verb == "disable"
    if path == NSTREME:
        for key in attrs.keys() & RADIO_RATES.keys():
            attrs[key] = _radio_rates(key, attrs[key])
    if path in (MODE, RESET) and "hold-time" in attrs:
        attrs["hold-time"] = _button_hold(attrs["hold-time"])
    if path == ROMON and "id" in attrs:
        attrs["id"] = str(attrs["id"]).upper()
    if path == SWOS:
        for key in attrs.keys() & SWOS_POLICY.keys():
            attrs[key] = _swos_target(key, attrs[key])
    if path == MACPING and "mac-ping-server-enabled" in attrs:
        flag = attrs.pop("mac-ping-server-enabled")
        if attrs.get("enabled", flag) != flag:
            raise ValueError("Conflicting MAC ping settings")
        attrs["enabled"] = flag
    matches = []
    for row in rows:
        data = _snapshot(row)
        if _fresh(data, path) or (verb == "refresh" and path in EXTENDED):
            matches.extend((row,item) for item in data.get(path,[]) if item[".id"] == ref)
    if len(matches) != 1:
        raise ValueError("Refresh the board and select one entry within five minutes")
    row,old = matches[0]
    if path in (PACKING, ROMON_PORT) and verb == "set":
        if attrs.pop("board", row["name"]) != row["name"] or attrs.pop("interface", old["interface"]) != old["interface"]:
            raise ValueError("Existing rules cannot be moved to another interface or board")
    if verb == "refresh":
        if attrs or path not in EXTENDED or row["disabled"]:
            raise ValueError("Select an enabled board entry")
        data = _snapshot(row)
        grant = "include-network-controls" if path in NETWORK else "include-board-controls"
        if not row.get(grant) or not data.get("_leaf"):
            raise ValueError("Enable this control group and refresh the board profile first")
        with ros.Client({**row, "certificate-fingerprint": data["_leaf"]}, bind_leaf=True) as client:
            _identity(client, row)
            table = _collect(client, row, path)
        stamp = _publish_table(row, data, path, table)
        if not any(item[".id"] == ref for item in table):
            raise ValueError("The selected entry is no longer reported by the board")
        return {".id": ref, "board": row["name"], "last-refresh": stamp,
                "changed-fields": _clock(data, path)["changes"][ref]}
    if not _editable(row,path,old):
        raise ValueError("This remote control is disabled in the board profile")
    if path in qos.SCHEMAS:
        return qos.edit(row,_snapshot(row),path,old,attrs)
    data = _snapshot(row)
    if path in rules.SCHEMAS:
        return rules.edit(row,data,path,old,attrs)
    if path in CHIP_PATHS:
        for fields,permission in ((VLAN_FIELDS,"allow-port-vlan"),(MIRROR_FIELDS,"allow-mirror"),
                                  ({"cpu-flow-control"},"allow-cpu-flow-control")):
            if fields.intersection(attrs) and not row.get(permission):
                raise ValueError("Missing board permission "+permission)
    if path in CHIP_PATHS and "l3-hw-offloading" in attrs and not row.get("allow-l3hw"):
        raise ValueError("Allow L3 hardware changes in the board profile first")
    reset = path == NSTREME and verb == "reset-counters"
    deleting = path == PACKING and verb == "remove"
    if deleting and (attrs or old.get("disabled") is not True):
        raise ValueError("Remove one disabled packing record at a time")
    if reset and attrs:
        raise ValueError("Counter reset takes one selected radio pair")
    payload = {} if reset or deleting else _payload(path,old,attrs)
    if path == SWOS:
        _authorize_swos(row, old, attrs)
    if path == MACPING and old.get("_legacy"):
        payload = {"mac-ping-server-enabled": payload["enabled"]}
    if path in (MAC, MACWIN):
        chosen = payload["allowed-interface-list"]
        if not chosen or chosen != "none" and chosen != row.get("mac-management-list"):
            raise ValueError("Select none or the preauthorized management interface list")
    if not data.get("_leaf"):
        raise ValueError("Refresh the board to establish the HTTPS certificate binding")
    with ros.Client({**row,"certificate-fingerprint":data["_leaf"]},bind_leaf=True) as client:
        _identity(client,row)
        if path in (MAC, MACWIN) and chosen != "none":
            if _mac_scope(client, row, chosen)["list-status"] != "approved":
                raise ValueError("Pin the exact static management list members before selecting this list")
        if path == SWOS and "allow-from-ports" in attrs:
            _require_interface(client, attrs["allow-from-ports"], "interface/ethernet")
        if path in (PACKING, ROMON_PORT):
            _require_interface(client, row["network-interface"])
        if path in CHIP_PATHS:
            chips = _collect(client,row,CHIP)
            selected = [c for c in chips if c.get("name") == row["switch-chip"]]
            if (len(selected) != 1 or path == L3HW and len(chips) != 1
                    or selected != [c for c in data[CHIP] if c.get("name")==row["switch-chip"]]):
                raise ValueError("The authorized switch chip is missing or ambiguous")
            if path in (PORT,ISOLATION) or MIRROR_FIELDS.intersection(attrs):
                ports = _collect(client,row,PORT)
                _ports_for_change(row,data,selected[0],ports,attrs)
        before = _collect(client,row,path)
        current = [item for item in before if item[".id"] == ref]
        if path in (PACKING, ROMON_PORT) and (
                not _same_table(before, data[path])
                or sum(i.get("interface") == row["network-interface"] for i in before) != 1):
            raise ValueError("Network rules changed or the authorized interface is ambiguous")
        if len(current) != 1 or any(current[0].get(k) != old.get(k) for k in attrs):
            raise ValueError("Hardware state changed. Refresh the board before editing")
        def stable(entry):
            return {k: v for k,v in entry.items() if path != NSTREME or k not in RADIO_STATS}
        if (path in (CHIP,PORT,ISOLATION) or path in EXTENDED) and (
                stable(current[0]) != stable(old) or not _editable(row,path,current[0])):
            raise ValueError("Hardware settings or assignment changed")
        _file(row).unlink(missing_ok=True)
        if deleting:
            client.request("DELETE", path + "/" + current[0]["_selector"])
            table = _collect(client, row, path)
            if not _same_table([i for i in before if i[".id"] != ref], table):
                raise ValueError("Removal sent but readback differs. Refresh this board")
            stamp = _publish_table(row, data, path, table)
            return {".id": ref, "removed": True, "board": row["name"], "last-refresh": stamp}
        if reset:
            client.request("POST", NSTREME + "/reset-counters", {"numbers": current[0]["_selector"]})
        elif path in MANAGED_ROWS:
            client.request("PATCH",path+"/"+current[0]["_selector"],payload)
        elif path in (POE,CHIP,PORT,ISOLATION):
            client.request("PATCH",PATHS[path]+"/"+current[0]["_selector"],payload)
        elif path == POWER:
            endpoint = current[0].get("source")
            if endpoint not in (POWER, POWER_GLOBAL):
                raise ValueError("Refresh the board to locate its power controls")
            client.request("POST", endpoint + "/set", payload)
        else:
            client.request("POST",(path if path in EXTENDED else PATHS[path])+"/set",payload)
        table = _collect(client,row,path)
        after = [item for item in table if item[".id"] == ref]
        if len(after) != 1 or any(after[0].get(k, "" if k == "comment" else None) != v for k,v in attrs.items()):
            raise ValueError("Change sent but readback differs. Refresh the hardware before retrying")
        if path in EXTENDED:
            derived = {"members", "list-status"} if path in (MAC, MACWIN) else {"current-id"} if path == ROMON else set()
            if path in (MAC, MACWIN) and chosen != "none" and after[0].get("list-status") != "approved":
                raise ValueError("Management list changed during the operation. Review the board independently")
            if any(after[0].get(k) != v for k, v in stable(old).items() if k not in attrs and k not in derived):
                raise ValueError("Change sent but other settings also changed. Refresh the board profile")
            if path in (PACKING, ROMON_PORT) and not _same_table(
                    [i for i in before if i[".id"] != ref], [i for i in table if i[".id"] != ref]):
                raise ValueError("Other network records changed. Refresh the board")
            stamp = _publish_table(row, data, path, table)
            return {".id": ref, "board": row["name"], "last-refresh": stamp,
                    "status": "reset requested" if reset else "applied and read back",
                    "changed-fields": _clock(data, path)["changes"][ref]}
    return {".id":ref,"board":row["name"],"status":"applied, refresh required"}


def change(path,verb,attrs):
    if path == SWITCH_L3:
        path = L3HW
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported board action")
    if path != BASE or verb == "refresh":
        with provider.locked(DB.name):
            rows = DB.load()[BASE]
            if path != BASE:
                return _edit(rows,path,attrs,verb)
            if set(attrs) == {".id"}:
                for row in rows:
                    if row[".id"] == attrs[".id"]:
                        return _refresh(row)
            raise ValueError("Select a board profile")
    def protect(after,before):
        if verb == "set":
            old = next(r for r in before[BASE] if r[".id"] == attrs[".id"])
            new = next(r for r in after[BASE] if r[".id"] == attrs[".id"])
            ros.protect(old,new,attrs)
            if (any(old.get(k) != new.get(k) for k in ("mac-management-list", "mac-management-members"))
                    and new.get("allow-mac-policy") and "allow-mac-policy" not in attrs):
                raise ValueError("Renew MAC permission for the new management list")
            if (any(old.get(k) != new.get(k) for k in SWOS_POLICY.values())
                    and new.get("allow-swos-policy") and "allow-swos-policy" not in attrs):
                raise ValueError("Renew SwOS policy permission for the new management settings")
            if old.get("network-interface") != new.get("network-interface") and any(
                    new.get(k) and k not in attrs for k in ("allow-packing", "allow-framing", "allow-romon-policy")):
                raise ValueError("Renew network permissions for the new interface")
            if old["serial-number"] != new["serial-number"] and "password" not in attrs:
                raise ValueError("Re-enter the password to change board identity")
            if any(old.get(k) != new.get(k) for k in ("address", "port", "serial-number", "certificate-fingerprint", "tls-name")):
                if (new.get("allow-swos-policy") and "allow-swos-policy" not in attrs
                        or any(new.get(perm) and perm not in attrs for perm, _, _ in EXTENDED.values() if perm)):
                    raise ValueError("Renew extended hardware permissions after a board identity change")
            if any(old.get(k) != new.get(k) for k in ("address","port","serial-number","switch-chip","switch-port")):
                if any(new.get(k) and k not in attrs for k in (*PORT_GRANTS,"allow-cpu-flow-control","allow-l3hw","allow-switch-settings")):
                    raise ValueError("Renew or revoke switch permissions when changing the board, chip or port")
            if old.get("monitor-port") != new.get("monitor-port") and new.get("allow-mirror") and "allow-mirror" not in attrs:
                raise ValueError("Renew or revoke mirroring permission when changing the monitor port")
        if verb != "add":
            _file(attrs).unlink(missing_ok=True)
    return DB.change(path,verb,attrs,apply=protect)
