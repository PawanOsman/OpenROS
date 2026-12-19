# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox schema projection for OpenROS sections.

Only explicit table identifiers and advertised verbs are dispatchable.
Unimplemented providers return an explanatory read-only object. Configuration
drafts have their own storage and never run a command supplied by a client.
"""
import json
import socket
from functools import lru_cache

import openros_sections as sections
from openros_winbox_codec import M2, T_STRING as S, T_DWORD as U, T_BOOL as B, T_RAW as R, STD_ID

PREFIX = "section/"
DISABLED, COMMENT, DYNAMIC, NAME = 0xfe000a, 0xfe0009, 0xfe0007, 0xfe0010
ADD, SET, REMOVE, ITEM_SET = 0xfe0005, 0xfe0003, 0xfe0006, 0xfe000e
# Existing object bindings are retained for their strongly typed fields, status
# bar dependencies and saved WinBox workspaces.
TYPED = {
    "interface", "ip/address", "ip/route", "ip/dns", "ip/pool", "ip/service", "ip/neighbor",
    "ip/firewall/filter", "ip/firewall/nat", "ip/firewall/address-list",
    "interface/bridge", "interface/bridge/port", "interface/vlan", "interface/wireguard",
    "interface/wireguard/peers", "system/identity", "system/clock", "system/resource", "system/package/update",
    "log", "system/script", "system/scheduler", "user",
}
FIXED = {
    "system/package": (24, 23), "ip/dhcp-server": (23, 0), "ip/dhcp-server/lease": (23, 1),
    "ip/dhcp-client": (43, 1), "ip/dhcp-client/option": (43, 5),
    "ipv6/dhcp-server": (23, 8), "ipv6/dhcp-server/binding": (23, 7),
    "ipv6/dhcp-server/option": (23, 11), "ipv6/dhcp-server/option/sets": (23, 12),
    "ip/dhcp-server/network": (23, 2), "ip/dhcp-server/option": (23, 6),
    "ip/dhcp-server/option/sets": (23, 9), "ip/dhcp-server/matcher": (23, 13),
    "ip/dhcp-server/alert": (43, 3), "ip/dhcp-server/config": (23, 5),
    "system/script/job": (48, 102), "system/script/environment": (48, 8),
}
OPS = {
    "tool/traffic-generator": {0x8139: "start", 0x813a: "stop", 0x811b: "clear"},
    "tool/sniffer": {0x8139: "start", 0x813a: "stop", 0x811b: "clear"},
    "interface/wireless/wireless-sniffer-settings": {0x8139: "start", 0x813a: "stop", 0x811b: "clear"},
    "iot/lora/radios": {0x812b: "reset"},
    "system/keymat-provider": {0x812f: "flush"},
    "tool/sms": {0x8136: "send"},
    "interface/lte/esim": {0x8133: "activate", 0x8137: "deactivate", 0x8107: "provision"},
    "interface/sstp-server": {0x8138: "disconnect"},
    "interface/ovpn-server": {0x8138: "disconnect"},
    "interface/ovpn-server/server": {0x8120: "generate"},
    "ip/socks/connections": {0x8138: "disconnect"},
    "routing/bgp/session": {0x813a: "stop", 0x811b: "clear"},
    "interface/pptp-server": {0x8138: "disconnect"},
    "interface/l2tp-server": {0x8138: "disconnect"},
    "interface/pppoe-server": {0x8138: "disconnect"},
    "file/sync": {0x8104: "refresh",0x8135:"verify"},
    "iot/bluetooth/advertising-reports": {0x811b: "clear"},
    "iot/bluetooth/devices": {0x8106: "reset-counters"},
    "iot/lora/devices": {0x812b: "reset"},
    "iot/lora/servers": {0x812b: "reset"},
    "iot/lora/traffic": {0x811b: "clear"},
    "iot/wiliot/servers": {0x812b: "reset"},
    "iot/wiliot": {0x811b: "clear"},
    "iot/wiliot/bluetooth-traffic": {0x811b: "clear"},
    "iot/wiliot/mqtt-traffic": {0x811b: "clear"},
    "user-manager/router": {0x8106: "reset-counters"},
    "user-manager/database": {0x8119: "cleanup", 0x8130: "save", 0x8131: "load"},
    "routing/id": {0x8104: "refresh"},
    "ip/port-mapping": {0x8106: "reset-counters"},
    "certificate/scep-request": {0x812d: "grant"},
    "certificate/crl": {0x8124: "download", 0x812f: "flush",0x8135:"verify",0x813e:"revoke",0x813f:"generate"},
    "app": {0x8118: "setup", 0x8119: "cleanup", 0x811a: "update", 2: "start", 3: "stop", 8: "restart"},
    "tool/e-mail": {0x811e: "send-email"},
    "ip/cloud": {0x8127: "force-update"},
    "ip/media": {0x8104: "refresh"},
    "ip/cloud/back-to-home-file": {0x813b: "accept-upload", 0x813c: "discard-upload"},
    "partition": {0x8128: "save-config-to", 0x8129: "restore-config-from", 0x8132: "copy-to",
                  0x8133: "activate", 0x8134: "restore-previous", 0x8135: "verify"},
    "ip/tftp": {0x8106: "reset-counters"},
    "disk/btrfs/transfer": {0x8135: "verify"},
    "system/reset-configuration/settings": {0x810f: "cancel", 0x8135: "verify",0x8140:"preview"},
    "disk/format-drive": {0x8135:"verify"},
    "disk/check-file-system": {0x8135:"verify"},
    "disk/repair-file-system": {0x8135:"verify"},
    "disk/copy": {0x8135:"verify"},
    "ip/proxy": {0x812a: "clear-cache", 0x812f: "reset-html"},
    "ip/proxy/access": {0x8106: "reset-counters", 0x812c: "reset-all-counters"},
    "ip/proxy/cache": {0x8106: "reset-counters", 0x812c: "reset-all-counters"},
    "ip/proxy/direct": {0x8106: "reset-counters", 0x812c: "reset-all-counters"},
    "system/figman/generate-id": {0x8120: "generate-id", 0x8135: "verify"},
    "system/figman/connect": {0x8104: "refresh"},
    "system/figman/peer": {0x8135: "verify", 0x8106: "reset-counters"},
    "system/figman/store": {0x8132: "copy-to"},
    "system/figman/local": {0x8104: "refresh", 0x810a: "discard"},
    "system/figman/remote": {0x8104: "refresh", 0x8109: "commit", 0x810a: "discard"},
    "system/cmr-client": {0x8121: "pair", 0x8122: "forget"},
    "file/cloud-backup": {0x8123: "upload", 0x8124: "download", 0x8104: "refresh", 0x8135: "verify"},
    "user-manager/session": {0x8125: "close-session"},
    "radius/incoming": {0x8126: "reset-status"},
    "tool/apptraffic/applications": {0x811b: "clear", 0x8106:"reset-counters"},
    "tool/apptraffic/categories": {0x811b: "clear", 0x8106:"reset-counters"},
    "user-manager/user-profile": {0x8113: "activate"},
    "ip/kid-control": {0x8114: "pause", 0x8111: "resume"},
    "ip/kid-control/device": {0x8106: "reset-counters"},
    "ip/dns/adlist": {0x8114: "pause", 0x8115: "reload"},
    "ip/dns/cache": {0x8116: "flush-cache"},
    "tool/wol": {0x8117: "wake-on-lan"},
    "system/ups": {0x8141:"beep"},
    "user/ssh-keys/private": {0x813d: "export-public-key"},
    "lcd": {0x811c: "backlight", 0x812e: "recalibrate"},
    "lcd/lcd-interface-list": {0x811d: "display"},
    "lcd/lcd-screen-list": {0x811d: "display"},
    "lcd/lcd-page-list": {0x811d: "display"},
    "interface/ethernet": {2: "blink", 14: "reset-mac-address", 1001: "reset-counters"},
    "interface/wifi/radio": {1: "provision"},
    "interface/wifi/neighbor-group": {0x8104: "refresh"},
    "interface/wifi/capsman/remote-cap": {0x8107: "provision"},
    "caps-man/radio": {0x8107: "provision"},
    "caps-man/remote-cap": {0x8107: "provision"},
    "mpls/mangle": {0x8106: "reset-counters"},
    "mpls/traffic-eng/tunnel": {0x8108: "reoptimize"},
    "interface/wifi/capsman/routeros": {0x8104: "refresh"},
    "interface/wifi/capsman/routeros/radio": {0x8107: "provision"},
    "interface/wifi/capsman/routeros/cap": {0x8104: "refresh", 0x8107: "provision", 0x810b: "stage",
                                            0x810c: "enroll", 0x810d: "withdraw", 0x810e: "lock-manager",
                                            0x810f: "unlock-manager", 0x8110: "onboard", 0x8111: "resume", 0x8112: "cancel"},
    "interface/wifi/capsman/routeros/ap": {0x8104: "refresh", 0x8107: "provision", 0x810b: "stage",
                                           0x810c: "enroll", 0x810d: "withdraw", 0x810a: "discard"},
    "system/routerboard/peer": {0x8104: "refresh"},
    "system/routerboard/settings": {0x8109: "commit", 0x810a: "discard"},
    "disk": {0xfe0016: "reset-counters"},
    "disk/smart-info": {0x8104: "refresh"},
    "system/package": {1: "unschedule", 2: "uninstall", 3: "disable", 4: "enable", 6: "install",0x8135:"verify"},
    "ip/dhcp-server/lease": {2: "check-status", 3: "make-static"},
    "ip/dhcp-client": {4: "renew", 5: "release"},
    "ipv6/dhcp-client": {1: "renew", 2: "release"},
    "container": {2: "start", 3: "stop", 8: "restart"},
    "iot/mqtt/brokers": {2: "connect", 3: "disconnect"},
    "ipv6/dhcp-server/binding": {1: "make-static"},
    "ip/dhcp-server/alert": {1: "reset-alert"},
}
# Prefer RouterOS scalar field numbers where the local encoding agrees.
PACKAGE = {"name": 1, "version": 2, "installed": 11, "size": 10, "scheduled": 7, "build-time": 3}
STANDARD = {"disabled": DISABLED, "comment": COMMENT, "dynamic": DYNAMIC}
SPECIAL = {"terminal", "tool/telnet"}

# References in the model are table IDs, not string attributes. Resolve them
# against the same table projected for the client for both reads and edits.
REFS = {
    ("ip/dhcp-client", "interface"): (2, "interface"),
    ("ip/dhcp-server", "interface"): (7, "interface"),
    ("ip/dhcp-server", "dhcp-option-set"): (0x19, "ip/dhcp-server/option/sets"),
    ("ip/dhcp-server/network", "dhcp-option-set"): (0xc, "ip/dhcp-server/option/sets"),
    ("ip/dhcp-server/lease", "dhcp-option-set"): (0x10, "ip/dhcp-server/option/sets"),
    ("ip/dhcp-server/lease", "active-server"): (0x66, "ip/dhcp-server"),
    ("ip/dhcp-server/matcher", "option-set"): (5, "ip/dhcp-server/option/sets"),
    ("ip/dhcp-server/alert", "interface"): (1, "interface"),
    ("ip/arp", "interface"): (3, "interface"),
    ("interface/list/member", "interface"): (1, "interface"),
    ("interface/list/member", "list"): (2, "interface/list"),
    ("interface/wifi/radio", "interface"): (0xb40f, "interface"),
    ("interface/wifi/registration-table", "interface"): (0xc004, "interface"),
    ("interface/wifi/provisioning", "master-configuration"): (0xba11, "interface/wifi/configuration"),
    ("interface/wifi/configuration", "channel"): (0x100c, "interface/wifi/channel"),
    ("interface/wifi/configuration", "security"): (0x100b, "interface/wifi/security"),
    ("ip/ipsec/identity", "peer"): (2, "ip/ipsec/peer"),
    ("ip/ipsec/peer", "profile"): (0x30, "ip/ipsec/profile"),
    ("ppp/secret", "profile"): (5, "ppp/profile"),
    ("routing/ospf/area", "instance"): (0x2c7101, "routing/ospf/instance"),
    ("routing/ospf/area/range", "area"): (0x2c7201, "routing/ospf/area"),
    ("routing/ospf/interface", "interface"): (0x2c7016, "interface"),
    ("routing/rip/interface-template", "instance"): (0x2c7601, "routing/rip/instance"),
    ("routing/rip/static-neighbor", "instance"): (0x2c7901, "routing/rip/instance"),
}
IP_FIELDS = {
    ("ip/arp", "address"): 1, ("ip/dhcp-server/lease", "address"): 0x65,
    ("routing/ospf/instance", "router-id"): 0x2c6d01,
    ("routing/bgp/instance", "router-id"): 0x2c3004,
}
JOB_FIELDS = {
    ("system/script/job", "started"): (U, 0x6f, "dateandtime"),
    ("system/script/job", "owner"): (S, 0x67, "string"),
    ("system/script/environment", "user"): (S, 1, "string"),
    ("system/script/environment", "name"): (S, NAME, "string"),
    ("system/script/environment", "value"): (S, 5, "string"),
}


def interface_actions():
    actions = sections.registry().get("interface/ethernet", {}).get("actions", ())
    result = {cmd: op for cmd, op in OPS["interface/ethernet"].items() if op in actions}
    if "reset-counters" in actions:
        result[10] = "reset-counters"
    return result


def _references(target, cache):
    """Index one response only. Duplicate names or object IDs are ambiguous."""
    if target not in cache:
        if target == "interface":
            pairs = socket.if_nameindex()
        else:
            from openros_management import rows_for
            from openros_winbox_objects import number
            pairs = [(number(r[".id"]), str(r["name"])) for r in rows_for(target)
                     if r.get(".id") and r.get("name")]
        by_name, by_id = {}, {}
        for ident, name in pairs:
            by_name[name] = ident if name not in by_name else None
            by_id[ident] = name if ident not in by_id else None
        cache[target] = by_name, by_id
    return cache[target]


@lru_cache(maxsize=1)
def paths():
    # Prefer public object tables only for live providers. Keep transfer,
    # terminal, typed and legacy client handlers separate from generated ones.
    from openros_winbox_dhcp import PATHS as dhcp
    from openros_winbox_links import PATHS as links
    from openros_winbox_jobs import PATHS as jobs
    from openros_winbox_network import PATHS as network
    used = {*dhcp, *links, *jobs, *network, *FIXED.values(), (2, 2), (48, 5),
            (20, 0), (20, 1), (44, 21), (20, 3), (20, 5), (20, 35),
            (24, 0), (24, 1), (24, 2), (13, 1), (24, 24), (14, 2), (68, 1), (10, 1), (3, 4),
            *((24, slot) for slot in range(33, 44))}
    result = {}
    for idx, (key, page) in enumerate(sections.registry().items(), 1):
        if key in TYPED or key in SPECIAL:
            continue
        address = tuple(page.get("_wire", ([], {}))[0])
        if key in FIXED:
            address = FIXED[key]
        elif (not address or address in used or address[0] in (0, 220) or
              page["status"] not in ("managed", "read-only")):
            address = (220, idx)
        used.add(address)
        result[key] = address
    return result


def tables():
    return {wire: PREFIX + base for base, wire in paths().items()}


def singles():
    return {PREFIX + path for path in paths() if sections.registry()[path]["single"]}


@lru_cache(maxsize=None)
def layout(path):
    p = sections.registry()[path]
    result = []
    properties = p.get("_wire", ([], {}))[1]
    taken = {STD_ID, NAME, 0xfe000c, 0xfe0026, *STANDARD.values()}
    if path == "system/package":
        taken.update(PACKAGE.values())
    for n, f in enumerate(p["fields"]):
        if f.get("actionOnly") and f["actionOnly"] not in ("copy-to", "send", "provision","send-email","generate","revoke","download","generate-id","accept-upload"):
            continue
        key = f["key"]
        number = STANDARD.get(key)
        if path == "system/package" and key in PACKAGE:
            number = PACKAGE[key]
        t = B if key in ("disabled", "dynamic") or f["type"] == "bool" else U if f["type"] == "number" else S
        if path == "system/package" and key in ("installed", "available", "required"):
            t = B
        if path == "system/package" and key == "size":
            t = U
        if number is None and p["status"] in ("managed", "read-only"):
            ref = REFS.get((path, key))
            if (path, key) in JOB_FIELDS:
                t, number, kind = JOB_FIELDS[path, key]
                f = dict(f, wireType=kind)
            elif ref and ref[0] not in taken and (ref[1] == "interface" or ref[1] in paths()):
                number, t, f = ref[0], U, dict(f, wireType="enm", target=ref[1])
            elif (path, key) in IP_FIELDS and IP_FIELDS[path, key] not in taken:
                number, t, f = IP_FIELDS[path, key], U, dict(f, wireType="ipaddr")
            elif key == "name" and properties.get(key, [""])[0] == "sfe0010":
                number = NAME
        if number is None and key in properties and p["status"] != "configuration-only":
            code, kind = properties[key]
            native = int(code[1:], 16)
            if native not in taken and native < 0xfe0000:
                if kind == "macaddr" and code.startswith("r"):
                    number, t, f = native, R, dict(f, wireType="macaddr")
                elif kind == "ipaddr" and code.startswith("u") and (
                        path.startswith("ip/dhcp-") and key in (
                            "active-address", "gateway", "dhcp-server", "primary-dns", "secondary-dns")
                        or key in ("area-id", "dr", "bdr")):
                    number, t, f = native, U, dict(f, wireType="ipaddr")
                elif code.startswith({B:"b", U:"u", S:"s"}[t]) and kind in (
                        "secret", "string", "multilinestring", "number", "bool"):
                    number = native
        if number is None:
            number = 0x400000 + n
        taken.add(number)
        result.append((t, number, f))
    return result


def commands(path):
    p = sections.registry()[path]
    result = {cmd: verb for cmd, verb in OPS.get(path, {}).items() if verb in p["actions"]}
    if "refresh" in p["actions"] and "refresh" not in result.values():
        result.setdefault(0x8104, "refresh")
    if path.startswith(("system/resource/", "system/routerboard/", "interface/", "disk/", "system/leds", "port")):
        for cmd, verb in ((0x8105, "reset"), (0x8106, "reset-counters")):
            if verb in p["actions"] and verb not in result.values():
                result[cmd] = verb
    if "move" in p["actions"]:
        result[0xfe0009] = "move"
    for verb, cmd in (("add", ADD), ("set", ITEM_SET if p["single"] else SET), ("remove", REMOVE)):
        if path == "certificate/otp" and verb == "add":
            # WinBox table-add replies carry only the ID, never the one-use URL.
            continue
        if verb in p["actions"]:
            result[cmd] = verb
    if "enable" in p["actions"]:
        result[SET] = "set"
        if not any(f["key"] == "disabled" for f in p["fields"]):
            result.update({0x8101: "enable", 0x8102: "disable"})
    return result


def _child(p):
    path, actions = p["path"], p["actions"]
    title = p["tab"]
    if p["status"] == "configuration-only":
        title += " (configuration only)"
    cells = []
    child = {"type": "item" if p["single"] else "map", "path": list(paths()[path]),
             "name": title, "title": title, "refetchonchange": 1, "c": cells}
    if p["status"] == "unavailable":
        child["ro"] = 1
    if "add" not in actions or path == "certificate/otp":
        child["nonaddable"] = 1
    if "move" in actions:
        child["ordered"] = 1
    if not commands(path):
        child["ro"] = 1
    if path in ("ip/dhcp-client", "ip/dhcp-server/lease", "ip/dhcp-server/alert", "ipv6/dhcp-server/binding", "system/script/job",
                "tool/torch", "tool/profile", "system/resource/cpu", "mpls/traffic-eng/flow",
                "mpls/traffic-eng/tunnel", "interface/vpls/ldp", "interface/vpls/bgp-vpls/route",
                "interface/vpls/bgp-vpls/peer", "interface/vpls/bgp-vpls/lag", "interface/vpls/bgp-vpls",
                "interface/wifi/capsman/routeros/cap", "tool/traffic-monitor",
                "interface/monitor-slaves", "interface/dot1x/state", "interface/dot1x/server/active",
                "interface/ovpn-server", "interface/lte-cell-monitor", "ipv6/dhcp-relay/binding",
                "interface/pptp-server", "interface/sstp-server", "interface/pppoe-server", "interface/l2tp-server",
                "routing/bgp/session", "ip/socks/connections", "tool/sniffer", "tool/traffic-generator",
                "tool/traffic-generator/stats", "tool/traffic-generator/stats/ports",
                "tool/traffic-generator/stats/latency-distribution",
                "tool/netwatch", "ip/kid-control/device", "interface/mesh/fdb", "ip/dns/cache",
                "ip/port-mapping", "ip/route/routes", "ipv6/nd/settings",
                "tool/bandwidth-server/session", "tool/apptraffic/applications", "tool/apptraffic/categories",
                "iot/lora/traffic", "iot/wiliot/mqtt-traffic", "iot/wiliot/bluetooth-traffic",
                "ip/proxy/connections", "ip/proxy/cache-contents", "user-manager/session", "certificate/scep-request"):
        child["autorefresh"] = 5000
    pane = ""
    pane_for = {key:name for name, keys in p["panes"].items() for key in keys}
    emitted = set()
    for t, num, f in layout(path):
        key, label = f["key"], f["label"]
        if key == "disabled" and "enable" in actions and not p["single"]:
            cells.append({"type": "enable"})
            continue
        if key == "comment" and not f["ro"] and not p["single"]:
            cells.append({"type": "comment"})
            continue
        if key == "dynamic" and not p["single"]:
            cells.append({"type": "dynamic"})
            continue
        if key in pane_for and pane_for[key] != pane and pane_for[key] not in emitted:
            pane = pane_for[key]
            emitted.add(pane)
            cells.append({"type": "tab", "name": pane})
        cell = {"name": label, "id": {B:"b", U:"u", S:"s", R:"r"}[t]+f"{num:x}",
                "type": f.get("wireType", "bool" if t == B else "number" if t == U else f["type"])}
        if f.get("actionOnly") == "copy-to":
            cell.update(name="Copy To Destination", opt=1)
        if f.get("actionOnly")=="accept-upload":
            cell.update(name="Expected SHA256 (Accept or Discard)",opt=1)
        if f.get("secret"):
            cell.update(type="secret", opt=1)
        if f.get("target"):
            target = f["target"]
            cell["values"] = {"type": "dynamic", "path": [20, 0] if target == "interface" else list(paths()[target])}
            if not f.get("required"):
                cell["opt"] = 1
        if f["ro"] or not actions:
            cell["ro"] = 1
        if t == S and "nameval" not in child and not p["single"] and key != "application":
            child["nameval"] = label
        if f["type"] != "multilinestring" and not f.get("secret"):
            cell["width"] = 78 if t == B else 174 if "address" in key or key in ("name", "interface") else 125
        if key in ("application", "reason", "description"):
            cell["width"] = 300
        cells.append(cell)
    for code, verb in commands(path).items():
        if code < 0xFE0000 or code == 0xfe0016:
            cells.append({"name": sections.caption(verb), "type": "doit", "cmd": code,
                          "nonglobal": int(not p["single"] and (path, verb) not in sections.GLOBAL_ACTIONS)})
    return child


def windows(existing):
    from openros_winbox_objects import TABLES
    typed = {TABLES.get(tuple(c.get("path", []))): c for entry in existing for c in entry["c"]}
    by_name = {entry["name"]:entry for entry in existing}
    groups = {}
    for p in sections.sections("winbox"):
        if p.get("hiddenInMenu"):
            continue
        path = p["path"]
        if not p["actions"] and p["status"] == "unavailable" and p["hint"].startswith("Package inactive"):
            continue
        if path == "terminal":
            groups["", "New Terminal"] = by_name["New Terminal"]
            continue
        if path == "tool/telnet":
            # RouterOS opens its terminal through a helper window. Retain the
            # local target only and keep remote client types unavailable.
            groups["Tools", "Console"] = by_name["Console"]
            continue
        key = p["group"], p["menu"]
        if path in TYPED:
            original = typed.get(path)
            if original is None:
                continue
            child = dict(original, title=p["tab"])
            if path == "interface":
                child["c"] = [*child["c"], *(
                    {"name": sections.caption(verb), "type": "doit", "cmd": cmd, "nonglobal": 1}
                    for cmd, verb in interface_actions().items() if cmd != 1001)]
        else:
            child = _child(p)
        target = groups.setdefault(key, {"name": p["menu"], "title": p["menu"], "c": [], "prio": p["priority"]})
        if p["group"]:
            target.update(group=p["group"], groupIcon=p["icon"])
        else:
            target["icon"] = p["icon"]
        # The same printed tab can represent multiple hardware variants.
        if not any(c.get("title") == child.get("title") for c in target["c"]):
            target["c"].append(child)
    return list(groups.values())


def _wire_value(t, value):
    if t == B:
        return value is True or str(value).lower() in ("1", "yes", "true")
    if t == U:
        return min(0xffffffff, max(0, int(value)))
    if isinstance(value, (list, dict)):
        value = json.dumps(value, default=str, separators=(",", ":"))
    return str(value).encode("utf-8")[:32768].decode("utf-8", "ignore")


def _record(path, p, row, refs):
    from openros_winbox_objects import Record, number, ipv4
    ident = 1 if p["single"] else number(row[".id"])
    msg = M2().add(U, STD_ID, ident)
    if row.get("name"):
        msg.add(S, NAME, str(row["name"])[:255])
    for t, n, field in layout(path):
        key = field["key"]
        val = row.get(key)
        if val is None or val == "" and t != S:
            continue
        if field.get("secret") or n == NAME and msg.has(NAME):
            continue
        if field.get("target"):
            by_name, by_id = _references(field["target"], refs)
            ref = by_name.get(str(val))
            if ref is not None and by_id.get(ref) == str(val):
                msg.add(U, n, ref)
        elif t == R:
            try:
                addr = bytes.fromhex(str(val).replace(":", ""))
            except ValueError:
                continue
            if len(addr) == 6:
                msg.add(R, n, addr)
        elif field.get("wireType") == "ipaddr":
            try:
                msg.add(U, n, ipv4(str(val).split("/")[0]))
            except ValueError:
                continue
        else:
            msg.add(t, n, _wire_value(t, val))
    return Record(msg, {".id":row.get(".id"), "name":row.get("name")})


def records(path):
    from openros_management import rows_for
    p = sections.registry()[path]
    if p["status"] == "unavailable":
        return [_record(path, p, {"status": "Unavailable", "reason": p["hint"]}, {})]
    rows = rows_for(path)
    if p["single"]:
        rows = [rows[0] if rows else {}]
    refs = {}
    return [_record(path, p, row, refs) for row in rows]


def file_details(row):
    from openros_files import change
    body = change("file", "get", {".id": row.data[".id"]})
    key = next(n for _, n, f in layout("file") if f["key"] == "contents")
    row.fields.add(S, key, body["contents"])


def write(path, cmd, request):
    from openros_management import change, scalar
    from openros_winbox_objects import number, selected, ObjectError, UNSUPPORTED, DENIED
    page = sections.require(path)
    verb = commands(path).get(cmd)
    if not verb:
        raise ObjectError("Unsupported section action", UNSUPPORTED)
    attrs = {}
    selector = request.one(U, STD_ID)
    inputs = {
        ("certificate/crl","generate"):{"certificate","days-valid"},
        ("certificate/crl","verify"):{"serial-number"},
        ("certificate/crl","revoke"):{"serial-number","reason"},
        ("system/reset-configuration/settings","preview"):{"keep-network","keep-certificates"},
        ("tool/e-mail","send-email"):{"subject","body"},
        ("system/figman/generate-id","generate-id"):{"days-valid"},
        **{("ip/cloud/back-to-home-file",op):{"expected-sha256"} for op in ("accept-upload","discard-upload")},
        **{("file/cloud-backup",op):{"secret-download-key"} for op in ("upload","verify","download")}
    }.get((path,verb))
    with_fields = (inputs is not None or cmd in (SET, ITEM_SET, ADD) or path == "user-manager/database" and verb in ("save", "load")
                   or path == "tool/sms" and verb == "send"
                   or path == "interface/lte/esim" and verb == "provision"
                   or path in ("partition", "system/figman/store") and verb == "copy-to")
    if not with_fields:
        from openros_winbox_objects import validate_fields, NEXT
        validate_fields(request, {NEXT} if verb == "move" else set())
    global_action = (path,verb) in sections.GLOBAL_ACTIONS
    if global_action and not with_fields:
        change(path, verb, {})
        return None
    if not page["single"] and verb != "add" and not global_action:
        rows = records(path)
        attrs[".id"] = selected(rows, selector).data[".id"]
        if verb == "move":
            from openros_winbox_objects import NEXT
            dest = request.one(U, NEXT)
            if dest is None:
                raise ValueError("Missing move destination")
            attrs["destination"] = "end" if dest == 0xffffffff else selected(rows, dest).data[".id"]
    elif verb == "add" and selector not in (None, 0, 0xffffffff):
        raise ValueError("Cannot assign an object ID")
    if with_fields:
        allowed = {STD_ID, 0xfe000c, 0xfe0026, NAME}
        refs = {}
        for t, n, field in layout(path):
            key = field["key"]
            allowed.add(n)
            if not request.has(n):
                continue
            if inputs is not None and key not in inputs:
                continue
            if verb == "copy-to" and key != "destination":
                continue
            if verb in ("send","provision") and field.get("actionOnly") != verb:
                continue
            if inputs is None and field.get("actionOnly") and field["actionOnly"] != verb:
                if request.one(t, n) not in (None, "", False):
                    raise ValueError("Use " + field["actionOnly"] + " to submit this field")
                continue
            value = request.one(t, n)
            if key == "dynamic" and value:
                raise ObjectError("Convert a dynamic entry before editing", DENIED)
            if field["ro"] and not (key == "disabled" and "enable" in page["actions"]):
                continue
            if field.get("target"):
                if value == 0xffffffff and not field.get("required"):
                    value = ""
                else:
                    by_name, by_id = _references(field["target"], refs)
                    name = by_id.get(value)
                    if name is None or by_name.get(name) != value:
                        raise ValueError("Missing or ambiguous reference for " + key)
                    value = name
            elif t == R:
                if not isinstance(value, bytes) or len(value) != 6:
                    raise ValueError("Expected a six-byte MAC address")
                value = value.hex(":").upper()
            elif field.get("wireType") == "ipaddr":
                from openros_winbox_objects import dotted
                value = dotted(value)
            elif isinstance(value, bytes):
                value = value.decode("utf-8")
            if value == "" and (inputs is not None or field.get("secret") or verb == "add" and not field.get("required")):
                continue
            attrs[key] = scalar(value)
        if any(n < 0xff0000 and n not in allowed for _, n, _ in request.items):
            raise ValueError("Unexpected field in section")
        if verb == "set" and "enable" in page["actions"] and set(attrs) == {".id", "disabled"}:
            verb = "disable" if attrs.pop("disabled") == "true" else "enable"
    if verb == "copy-to" and not attrs.get("destination"):
        raise ValueError("Enter a new name in Copy To Destination before using Copy To")
    result = change(path, verb, attrs)
    if page["single"] or global_action:
        return None
    if isinstance(result, dict) and result.get(".id"):
        return number(result[".id"])
    if verb == "add":
        raise ValueError("Service did not return a record ID")
    return selector
