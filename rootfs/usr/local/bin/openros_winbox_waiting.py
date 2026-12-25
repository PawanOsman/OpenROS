# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Items that only the command engine has, for the windows of WinBox and the web page.

An item that lacks a value waits in the engine until it is complete, and the engine lists a few presets that nothing on
the router uses. The windows read what the router uses, so these rows are added to them. A change of such an item goes to
the engine, which hands the item over once nothing is missing.
"""
from __future__ import annotations

import json

import openros_engine as engine

# The menus of the tables that read more than one of them, by path and by the number of an interface kind.
TABLES = {(16, 2): "interface/bridge/port", (16, 12): "interface/bridge/port/mst-override", (20, 110): "interface/wireguard/peers",
          (88, 165): "caps-man/manager/interface", (16, 9): "interface/bridge/mdb", (79, 8): "disk/btrfs/subvolume", (3, 2): "system/logging"}
KINDS = {3: "interface/vrrp", 17: "interface/eoip", 21: "interface/ipip", 30: "interface/vlan", 36: "interface/wireless/wds",
         38: "interface/wireless/nstreme-dual", 40: "interface/bonding", 43: "interface/6to4", 55: "interface/gre", 56: "interface/ipipv6",
         57: "interface/eoipv6", 59: "interface/gre6", 61: "caps-man/interface", 65: "interface/macsec", 66: "interface/vxlan", 75: "interface/macvlan"}
# Menus that the reference names another way.
NAMES = {"interface/vpls/ldp": "interface/vpls", "interface/vpls/bgp-vpls": "routing/bgp/vpls", "mpls/traffic-eng/tunnel-path": "mpls/traffic-eng/path",
         "mpls/remote-mapping": "mpls/ldp/remote-mapping", "interface/l2tp-server/l2tp-secret": "ppp/l2tp-secret", "dude/devices/device": "dude/device",
         "dude/devices/device-type": "dude/device-type", "dude/notifications": "dude/notification", "dude/probes": "dude/probe",
         "dude/services": "dude/service"}
# The menus that take an item without one of its values. In all others a window's refusal is the last word.
KEEPS = frozenset("""
    caps-man/interface caps-man/manager/interface container/envs container/mounts disk/btrfs/subvolume disk/btrfs/transfer dude/device
    dude/device-type dude/notification dude/probe dude/service interface/6to4 interface/bridge/mdb interface/bridge/port
    interface/bridge/port/mst-override interface/dot1x/client interface/dot1x/server interface/l2tp-ether interface/macsec
    interface/ovpn-server/server interface/ppp-client interface/ppp-server interface/pppoe-client interface/vpls interface/vxlan/vteps
    interface/wifi/channel interface/wifi/configuration interface/wifi/datapath interface/wifi/network interface/wifi/network/radio
    interface/wifi/security interface/wireless/channels interface/wireless/interworking-profiles interface/wireless/nstreme-dual
    interface/wireless/security-profiles interface/wireless/wds iot/bluetooth/whitelist iot/mqtt/brokers iot/mqtt/subscriptions ip/arp
    ip/dhcp-server/lease ip/dhcp-server/option/sets ip/dns/forwarders ip/dns/static ip/firewall/layer7-protocol ip/ipsec/mode-config
    ip/ipsec/peer ip/ipsec/policy ip/media ip/packing ip/smb/shares ip/socksify ip/tftp ipv6/dhcp-server/binding ipv6/dhcp-server/option/sets
    ipv6/nd ipv6/nd/proxy ipv6/neighbor ipv6/pool mpls/ldp/remote-mapping mpls/mangle mpls/traffic-eng/interface mpls/traffic-eng/path
    mpls/traffic-eng/tunnel openflow/port port/remote-access ppp/l2tp-secret ppp/secret routing/bgp/vpls snmp/community special-login
    system/keymat-provider system/ups user-manager/payment user-manager/profile-limitation user-manager/user-profile
""".split())
PRESETS = {"caps-man/manager/interface": "preset", "ip/ipsec/mode-config": "request-only"}
# The numbers of these rows start here, apart from those the router gives. Each menu has numbers of its own, since one table can list several.
FIRST, EACH = 0x70000000, 1 << 18
_seen = None, {}


def menu(page):
    """The menu whose items a tab lists, or None."""
    if page["type"] != "map":
        return None
    path, kind = tuple(page.get("path") or ()), page.get("_type", (0, 0))
    name = TABLES.get(path) or path == (20, 0) and kind[0] == 0x10001 and KINDS.get(kind[1]) or NAMES.get(page["_menu"], page["_menu"])
    return name if name in engine.menus() and not engine.menus()[name]["single"] else None


def waiting():
    """The items that wait, by menu. Most routers have none, and then the engine is not needed."""
    global _seen
    try:
        at = engine.STORE.stat()
        stamp = at.st_mtime_ns, at.st_size, at.st_ino
        if _seen[0] != stamp:
            data = json.loads(engine.STORE.read_text(encoding="utf-8"))
            _seen = stamp, {name: set(entry["drafts"]) for name, entry in data.items() if name in engine.menus() and entry.get("drafts")}
    except (OSError, ValueError):
        return {}
    return _seen[1]


def number(name, ident):
    return FIRST + list(engine.menus()).index(name) * EACH + int(ident[1:], 16) % EACH


def rows(page):
    name = menu(page)
    wanted = waiting().get(name, set()) | ({PRESETS[name]} if name in PRESETS else set()) if name else set()
    if not wanted:
        return []
    machine = engine.live()
    with machine.state() as data:
        return [{**row, ".id": f"*{number(name, row['.id']):X}", "_waits": (name, row[".id"])} for row in machine.rows(name, data) if row["_key"] in wanted]


def words(name, verb, attrs):
    """The arguments of a command. The windows and the engine name most properties alike."""
    spec = engine.menus()[name]
    known = {"comment", "disabled", *spec["add"]} & spec["props"].keys()
    if verb in ("add", "set") and (foreign := [key for key in attrs if key not in known]):
        raise ValueError(f"Change {foreign[0]} of this item on the console, in /{name.replace('/', ' ')}")
    return [f"{key}={ {'true': 'yes', 'false': 'no'}.get(str(value).lower(), value) if spec['props'].get(key, {}).get('k') in ('bool', 'flag') else value}"
            for key, value in attrs.items()]


def change(verb, attrs, row):
    import openros_safemode as safe
    name, ident = row["_waits"]
    if verb == "move":
        raise ValueError("This item is not in use yet, so it has no place")
    with safe.consistent(), engine.WRITE_LOCK:
        return engine.live().command([*name.split("/"), verb, ident, *words(name, verb, attrs)])


def add(page, attrs):
    """Keep a new item that lacks a value, as the reference does. Return its number, 0 when the router uses the item
    after all, or None when the engine refuses it too."""
    import openros_safemode as safe
    name = menu(page)
    if name not in KEEPS:
        return None
    machine, before = engine.live(), waiting().get(name, set())
    try:
        with safe.consistent(), engine.WRITE_LOCK:
            machine.command([*name.split("/"), "add", *words(name, "add", attrs)])
            new = waiting().get(name, set()) - before
            with machine.state() as data:
                return next((number(name, row[".id"]) for row in machine.rows(name, data) if row["_key"] in new), 0)
    except (OSError, ValueError):
        # The window has the reason already.
        return None
