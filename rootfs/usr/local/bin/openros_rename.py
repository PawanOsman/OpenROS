# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Another name for an interface, and for everything that refers to it.

TABLES and FILES say where a saved setting holds the name of an interface. Only those places change, since a list, a
pool, a user or a script can have the same name. A menu with a new field for an interface belongs in these tables, and
tests/test_rename.py fails until it is there. JOBS says what has to happen to the programs that use a file.

rename() is the only way to another name. The menus and windows come to it through follow()."""
from contextlib import contextmanager
import copy
import fcntl
import importlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import time

import openros_network as net
import openros_ports as ports
import openros_storage as storage

ETC = Path("/etc/openros")
RUN = Path("/run")
SYS = Path("/sys/class/net")
# Names that mean something else in a command, in a menu or below /proc/sys/net.
RESERVED = {"lo", "all", "any", "auto", "default", "dynamic", "global", "main", "none", "static"}
ERRORS = (ValueError, KeyError, OSError, subprocess.SubprocessError)

VRRP = "interface/vrrp"
# The entries for the users of the PPP servers. Their interfaces are there while the users are connected.
OVPN = "interface/ovpn-server/server"
ENTRIES = tuple(f"interface/{service}-server" for service in ("l2tp", "pppoe", "pptp", "sstp"))
# The menus of the other interfaces that can have another name. The Ethernet ports have a menu of their own as well.
LINKS = {"interface", "ip/vrf", *("interface/" + kind for kind in (
    "6to4", "bonding", "gre", "gre6", "ipip", "ipipv6", "macvlan", "veth", "vxlan", "wireguard"))}
# The menus where the command engine knows an item by the name of its interface.
KEYED = ("ip/address", "interface/bridge", "interface/vlan", "interface/wifi", "interface/wireless", *sorted(LINKS))
# The files that keep rows by menu: {file: {menu: fields}}. A field holds a name, a comma-separated list of names, or a
# name after "!", "%" or "@". "@" stands for the keys of a table and "*" for each of its values. A field after "^" holds
# a routing table, which a VRF gives its name. One after "~" names a row of its own menu first.
TABLES = {
    "access": {"radius/incoming": "vrf"},
    "apptraffic": {"tool/apptraffic/configuration": "wan-interface"},
    "bgp-vpls": {"interface/vpls/bgp-vpls": "bridge slaves attachment", "interface/vpls/bgp-vpls/peer": "interface"},
    "capsman": {"interface/wifi/capsman": "interfaces", "interface/wifi/cap": "interfaces bridge"},
    "containers": {"container": "interface"},
    "dhcp6": {"ipv6/dhcp-server": "interface"},
    "dhcp-edge": {"ipv6/dhcp-client": "interface downstream-interface", "ip/dhcp-relay": "interface upstream-interface dhcp-server-vrf",
                  "ipv6/dhcp-relay": "interface upstream-interface"},
    "display": {"lcd/lcd-interface-list": "name", "lcd/lcd-page-list": "interfaces"},
    "eoip": {"interface/eoip": "name", "interface/eoipv6": "name"},
    "exchange": {"ip/tftp/settings": "interface"},
    "fabric": {"interface/bridge/msti": "bridge", "interface/bridge/port/mst-override": "bridge interface",
               "interface/mesh": "name", "interface/mesh/port": "interface mesh"},
    "flow": {"ip/traffic-flow": "interfaces"},
    "gateway": {"ip/upnp/interfaces": "interface", "ip/nat-pmp/interfaces": "interface"},
    "hardware": {"system/leds": "interface"},
    "home": {"ip/cloud": "interface"},
    "hotspot": {"ip/hotspot": "interface"},
    "ipv6": {**dict.fromkeys(("ipv6/firewall/filter", "ipv6/firewall/nat", "ipv6/firewall/mangle", "ipv6/firewall/raw",
                              "ip/firewall/mangle", "ip/firewall/raw"),
                             "in-interface out-interface ^new-routing-mark ^routing-mark"),
             "interface/bridge/filter": "in-interface out-interface in-bridge out-bridge",
             "interface/bridge/nat": "in-interface out-interface in-bridge out-bridge",
             "ipv6/address": "interface", "ipv6/nd": "interface", "ipv6/nd/prefix": "interface 6to4-interface", "ipv6/nd/proxy": "interface",
             "ipv6/nd/settings": "ra-dns-interfaces"},
    "l2tp": {"interface/l2tp-ether": "name interface bridge"},
    "lab": {"tool/traffic-generator/port": "interface", "tool/traffic-generator/packet-template": "interface"},
    "lines": {"interface/macsec": "interface", "interface/pppoe-client": "name interfaces",
              "interface/ppp-client": "name", "interface/ppp-server": "name"},
    "logging": {"system/logging/action": "vrf"},
    "lte": {"interface/lte/settings": "interface"},
    "mail": {"tool/e-mail": "vrf"},
    "media": {"ip/media": "interface"},
    "mpls": {"mpls/interface": "interface", "mpls/local-mapping": "interface vrf", "mpls/remote-mapping": "interface vrf",
             "interface/vpls": "name bridge interface"},
    "mpls-mangle": {"mpls/mangle": "interface"},
    "observer": {"tool/graphing/interface": "interface"},
    "ovpn": {OVPN: "name vrf", "interface/ovpn-server": "server", "interface/ovpn-client": "name"},
    "policy": {"ip/firewall/service-port": "interface", "ip/port-mapping": "interface"},
    "ppp-tunnels": {"interface/pptp-client": "name", **dict.fromkeys(ENTRIES, "name")},
    "pppoe": {"interface/pppoe-server/server": "interface"},
    "ptp": {"system/ptp/port": "interface"},
    "redundancy": {"interface/vrrp": "name interface group-authority", "routing/igmp-proxy/interface": "interface",
                   "interface/bridge/host": "bridge interface", "interface/bridge/mdb": "bridge interface"},
    "reverse": {"ip/reverse-proxy": "interface vrf"},
    "routing-l2tp": {"interface/l2tp-client": "name"},
    "routing-sstp": {"interface/sstp-client": "name"},
    "routing-switch": {"interface/ethernet/switch/port/trunk": "name member-ports",
                       "interface/bridge/mvrp": "interface parent bridge"},
    "rsvp": {"mpls/traffic-eng/interface": "interface", "mpls/traffic-eng/tunnel": "incoming-interface"},
    "script-events": {"tool/traffic-monitor": "interface"},
    "sections": {"interface/list/member": "interface", "interface/bridge/settings": "bridge",
                 "interface/bridge/vlan": "bridge tagged untagged mvrp-forbidden", "interface/vxlan/vteps": "interface",
                 "routing/rule": "interface ^table ^routing-mark", "ip/arp": "interface", "ipv6/neighbor": "interface"},
    "serial-access": {"port/remote-access": "interface"},
    "shares": {"ip/smb": "interfaces"},
    "sms": {"tool/sms": "interface"},
    "socks": {"ip/socks": "interface vrf"},
    "switch-chip": {"interface/ethernet/switch/port": "name switch",
                    "interface/ethernet/switch/port-isolation": "name switch forward-to",
                    "interface/ethernet/switch/acl": "switch src-ports dst-ports",
                    "interface/ethernet/switch/rule": "switch ports",
                    "interface/ethernet/switch/qos/ingress-port-policer": "port"},
    "switch-dcb": {"interface/ethernet/switch/qos/dcb": "interface"},
    "switch-mirror": {"interface/ethernet/switch/mirror": "switch mirror-source mirror-target"},
    "switch-rules": {**dict.fromkeys(("interface/ethernet/switch/qos/qos-dscp-map",
                                      "interface/ethernet/switch/fdb/reserved-fdb", "interface/ethernet/switch/acl/policer",
                                      "interface/ethernet/switch/vlan/in-vlan-tran",
                                      "interface/ethernet/switch/vlan/eg-vlan-tran",
                                      "interface/ethernet/switch/vlan/mac-based-vlan",
                                      "interface/ethernet/switch/vlan/protocol-based-vlan"), "switch ports"),
                     "interface/ethernet/switch/vlan/1-1-vlan-switching": "switch dst-port"},
    "traces": {"tool/sniffer": "interface filter-interface capture-interface",
               "interface/wireless/wireless-sniffer-settings": "interface capture-interface"},
    "webcache": {"ip/proxy-https": "interface"},
}
# The other files: {file: {steps to the entries: fields}}, with "*" for every entry on the way.
FILES = {
    "access": {"outbound": "@"},
    "engine": {f"{menu}.{part}": "@" for menu in KEYED for part in ("extra", "ids")},
    "firewall": {"rules.*": "in-interface out-interface"},
    "ipsec": {"tunnels.*": "@"},
    "listeners": {"services.*": "vrf"},
    "network": {"links": "@", "links.*": "name link peer", "links.*.options": "slaves primary bridge",
                "vrf-comments": "@", "dns": "vrf", "links.*.options.bridge-port": "bridge",
                "links.*.options.peers-off.*": "interface", "options": "@", "options.*.bridge-port": "bridge", "settings": "@", "ports": "@ *",
                "peers": "@", "peers.*": "interface", "servers": "@", "servers.*": "interface", "dhcp": "@",
                "queues": "@", "queues.*": "target", "dhcp-alerts": "@", "dhcp-alerts.*": "interface",
                "dhcp-clients": "@", "dhcp-clients.*": "interface", "dhcp-client-removed": "*",
                "addresses.*": "0", "addresses-off.*": "0", "address-peers": "@", "routes.*": "interface gateway ^routing-table"},
    "openflow": {"switches": "@", "switches.*": "*", "controllers": "@", "port-settings": "@"},
    "ports": {"ports": "*"},
    "qos": {"simple.*": "target dst", "tree.*": "~parent", "interfaces": "@"},
    "time": {"": "vrf", "server": "vrf"},
    "wifi": {"interfaces.*": "name master bridge", "datapath.*": "bridge", "configuration.*": "bridge", "access-list.*": "interface",
             "ports.*.*": "interface bridge", "alignment": "interface", "gateways.*": "bridge",
             "gateways.*.members.*": "dev", "gateways.*.wan": "dev", "quick.*.guest": "name bridge"},
}
# What the routing daemons get. Every table there uses a field for the same thing.
ROUTING = ("interface", "interfaces", "matched", "link", "vrf", "select-from-vrf", "bridge")
# What a message calls a file that has no menus in it.
MENUS = {"access": "ppp", "engine": "interface", "firewall": "ip/firewall", "ipsec": "ip/ipsec", "listeners": "ip/service",
         "network": "interface",
         "openflow": "openflow", "qos": "queue", "time": "system/ntp", "wifi": "interface/wifi"}
# Notes that services keep until the next start.
NOTES = {"openros-interface-counters.json": {"": "@"}, "openros-ipv6/proxy.json": {"": "@"},
         "openros-mvrp-*.json": {"binding": "*"},
         "openros-numbers/*.json": dict.fromkeys(KEYED, "*")}

# Interfaces that a service makes under the name of its row: {menu: file}.
SERVICES = {"interface/pppoe-client": "lines", "interface/ppp-client": "lines", "interface/ppp-server": "lines",
            "interface/eoip": "eoip", "interface/eoipv6": "eoip", "interface/l2tp-ether": "l2tp", "interface/vpls": "mpls",
            "interface/mesh": "fabric", "interface/pptp-client": "ppp-tunnels", "interface/sstp-client": "routing-sstp",
            "interface/l2tp-client": "routing-l2tp", "interface/ovpn-client": "ovpn",
            "interface/vrrp": "redundancy", **dict.fromkeys(ENTRIES, "ppp-tunnels"), OVPN: "ovpn"}
# These find their interface by its number and stay on. The others go off for the change and come back.
STEADY = {"interface/eoip", "interface/eoipv6", "interface/mesh", *ENTRIES}


# ---- settings ----
def places(name):
    """{steps to the entries: fields} of a saved file."""
    found = {f"tables.{menu}.*": fields for menu, fields in TABLES.get(name, {}).items()}
    if name == "frr":
        from openros_routing_policy import SPECS, multicast
        from openros_sections import fields as parts
        for menu, spec in SPECS.items():
            held = " ".join(part["key"] for part in parts(spec) if part["key"] in ROUTING
                            or part["key"] == "address" and menu in (multicast.BSR, multicast.RP))
            if held:
                found[menu + ".*"] = held
    return {**found, **FILES.get(name, {})}


def _entries(node, steps):
    if not steps:
        yield node
        return
    step, *rest = steps
    if step == "*":
        for item in node.values() if isinstance(node, dict) else node if isinstance(node, list) else ():
            yield from _entries(item, rest)
    elif isinstance(node, dict) and step in node:
        yield from _entries(node[step], rest)


def _word(old):
    return re.compile(r"(?<![^,!%@ ])" + re.escape(old) + r"(?![^,/ %@])")


def rewrite(data, where, old, new, vrf=False):
    """The settings of a file with the other name, and the menus that change."""
    data, word, menus = copy.deepcopy(data), _word(old), []

    def put(value):
        if isinstance(value, str):
            return word.sub(lambda _: new, value)
        return [put(item) for item in value] if isinstance(value, list) else value

    for steps, fields in where.items():
        entries = list(_entries(data, steps.split(".") if steps else []))
        before = json.dumps(entries)
        taken = {row.get("name") for row in entries if isinstance(row, dict)} if "~" in fields else set()
        for entry in entries:
            for field in fields.split():
                if field == "@" and isinstance(entry, dict):
                    # What is left of an earlier interface with the other name gives way.
                    moved = {put(key) for key in entry if put(key) != key}
                    fresh = {put(key): item for key, item in entry.items() if put(key) != key or key not in moved}
                    entry.clear()
                    entry.update(fresh)
                elif field == "*":
                    for key in entry if isinstance(entry, dict) else range(len(entry)):
                        entry[key] = put(entry[key])
                elif isinstance(entry, list) and field.isdecimal():
                    entry[int(field)] = put(entry[int(field)])
                elif isinstance(entry, dict):
                    key = field.lstrip("^~")
                    if key in entry and (vrf or field[0] != "^") and not (field[0] == "~" and old in taken):
                        entry[key] = put(entry[key])
        if json.dumps(entries) != before:
            menus.append(steps.removeprefix("tables.").split(".")[0])
    return data, list(dict.fromkeys(menus))


def _renamed(name, data, old, new, vrf=False):
    """rewrite() for a saved file. The number of a receive queue or of a switch port is made from the name."""
    fresh, menus = rewrite(data, places(name), old, new, vrf)
    if name == "hardware":
        hardware = _module("hardware")
        keys, table = hardware.queues(old, new), fresh["tables"].get(hardware.RPS, {})
        if keys.keys() & table.keys():
            menus.append(hardware.RPS)
            fresh["tables"][hardware.RPS] = {keys.get(key, key): row for key, row in table.items()}
    if name == "redundancy":
        for row, was in zip(fresh["tables"].get(VRRP, []), data["tables"].get(VRRP, [])):
            if not owns(VRRP, was):
                row["name"] = was["name"]
        if fresh == data:
            menus = []
    if name == "ovpn" and any(row["name"] == old and not owns(OVPN, row) for row in data["tables"].get(OVPN, ())):
        # Another interface has the name of this server. The server and the entries of its users keep it.
        for menu, key in (OVPN, "name"), ("interface/ovpn-server", "server"):
            for row, was in zip(fresh["tables"].get(menu, []), data["tables"].get(menu, [])):
                row[key] = was[key]
    if name == "switch-chip":
        chip = _module("switch_chip")
        for row in (row for menu in chip.PORTS for row in fresh["tables"].get(menu, ())):
            row[".id"] = chip.port_id(row["switch"], row["name"])
    return fresh, menus


def _path(name):
    if name == "frr":
        from openros_routing import CONFIG
        return CONFIG
    return ETC / (name + ".json")


def _saved():
    """The settings files that are there. The names of the ports have a step of their own."""
    return [name for name in {**TABLES, **FILES} if name != "ports" and _path(name).is_file()]


# ---- locks ----
LOCKS = {"firewall": "/etc/openros/firewall.lock", "frr": "/run/openros-routing.lock", "qos": "/run/openros-network.lock",
         "redundancy": "/run/openros-network.lock", "ipsec": "/run/openros-ipsec/lock", "openflow": "/run/openros-extras.lock", "wifi": "/run/openros-wifi/lock",
         "time": "/run/openros-time/lock", "containers": "/run/openros-containers/lock", "ipv6": "/run/openros-ipv6/configuration.lock",
         "dhcp6": "/run/openros-dhcp6/settings.lock", "dhcp-edge": "/run/openros-dhcp-edge/settings.lock"}


@contextmanager
def _locked(*names, patience=15):
    """Hold the locks of these files, all of them or none. Nobody waits for one of them while this waits for another."""
    files = list(dict.fromkeys(Path(LOCKS.get(name, f"/run/openros-{name}.lock")) for name in names))
    until = time.monotonic() + patience
    while True:
        held = []
        try:
            for path in files:
                path.parent.mkdir(mode=0o700, exist_ok=True)
                held.append(os.open(path, os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600))
                fcntl.flock(held[-1], fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            for fd in held:
                os.close(fd)
            if time.monotonic() >= until:
                raise ValueError("Another change is still running. Try again") from None
            time.sleep(.05)
            continue
        break
    try:
        yield
    finally:
        for fd in held:
            os.close(fd)


# ---- one rename ----
def _replace(path, data):
    """Give a file other contents. Its owner and mode stay."""
    there = path.stat()
    storage._write(path, data, there.st_mode & 0o777)
    os.chown(path, there.st_uid, there.st_gid)


def free(name):
    """Take back a former name that the kernel still knows for a program that uses it."""
    try:
        device = socket.if_indextoname(socket.if_nametoindex(name))
    except OSError:
        return
    if device != name:
        net.command("ip", "link", "property", "del", "dev", device, "altname", name)


def _device(old, new):
    if (SYS / old).exists():
        free(new)
        net.command("ip", "link", "set", "dev", old, "name", new)


def _keys(old, new):
    """[(file, file with the other name)]: the keys of a WireGuard interface and of its peers, and the mark of an EoIP tunnel."""
    from openros_interfaces import _secrets
    config, pairs = net.load(), [(net.KEYS / f"{old}.{ending}", net.KEYS / f"{new}.{ending}") for ending in ("key", "conf")]
    pairs.append((RUN / "openros-eoip" / old, RUN / "openros-eoip" / new))
    pairs += [(RUN / ("openros-hw-default-" + mine), RUN / ("openros-hw-default-" + other))
              for mine, other in _module("hardware").queues(old, new).items()]
    publics = [row["public-key"] for row in config["peers"].values() if row["interface"] in (old, new)]
    for name in (old, new):
        publics += config["links"].get(name, {}).get("options", {}).get("peers-off", {})
    for public in publics:
        mine, other = _secrets(old, public), _secrets(new, public)
        pairs += [(mine[kind], other[kind]) for kind in mine]
    return pairs


def _notes(old, new):
    for pattern, where in NOTES.items():
        for path in RUN.glob(pattern):
            try:
                data, menus = rewrite(json.loads(path.read_text()), where, old, new)
            except (OSError, ValueError):
                continue  # The service makes it again.
            if menus:
                net.atomic(path, json.dumps(data))


def _fill(data, fresh):
    """Other contents for a dictionary. Its parts stay the same objects, since the engine goes on with the one it holds."""
    before = dict(data)
    data.clear()
    for key, value in fresh.items():
        if isinstance(value, dict) and isinstance(before.get(key), dict):
            _fill(before[key], value)
            value = before[key]
        data[key] = value


class Change:
    """The settings that name an interface, as they are and with its other name."""

    def __init__(self, old, new, vrf=False, engine=None):
        self.old, self.new, self.vrf, self.engine, self.undo = old, new, vrf, engine, []

    def read(self):
        self.now, self.then, self.raw, self.menus = {}, {}, {}, {}
        for name in _saved():
            raw = storage._read(_path(name))
            self._look(name, raw, json.loads(raw))
        import openros_routing as routing
        if routing.CONFIG.exists():
            raw, self.head, self.tail, rows = routing._startup()
            self._look("frr", raw.encode(), rows)
            if _word(self.old).search(re.sub(r"\s", " ", re.sub(r"(?m)^\s*!.*$", "", self.head + self.tail))):
                raise ValueError("The FRR configuration names this interface outside the part that OpenROS writes")

    def _look(self, name, raw, data):
        fresh, menus = _renamed(name, data, self.old, self.new, self.vrf)
        if menus:
            if name == "network":
                for row, renamed in zip(data.get("routes", []), fresh.get("routes", [])):
                    if row != renamed:
                        # A route that has no number yet gets one from its values, and the values change here.
                        renamed[".id"] = net._route_id(row)
            self.raw[name], self.now[name], self.then[name] = raw, data, fresh
            self.menus[name] = menus[0] if "/" in menus[0] else MENUS.get(name, name)

    def _text(self, name, data):
        if name == "frr":
            from openros_routing import _render, policy
            head = self.head + ("\n" if self.head and not self.head.endswith("\n") else "")
            return (head + _render(data, policy.Plan(data)) + self.tail).encode()
        return (json.dumps(data, indent=2 if b"\n  " in self.raw[name] else None) + "\n").encode()

    def _step(self, do, undo):
        self.undo.append(undo)
        do()

    def _save(self, name):
        path, text = _path(name), self._text(name, self.then[name])

        def back():
            there = storage._read(path)
            if there == self.raw[name]:
                return  # This is the step that failed.
            if there == text or name == "frr":
                _replace(path, self.raw[name])
            else:
                # A program has saved something else there since. That stays.
                data = _renamed(name, json.loads(there), self.new, self.old, self.vrf)[0]
                _replace(path, self._text(name, data))
        self._step(lambda: _replace(path, text), back)

    def _open(self, old, new):
        """The engine that asks for this has its file open, and writes it once more at the end."""
        for data, where in (self.engine.open, places("engine")), (self.engine.printed, NOTES["openros-numbers/*.json"]):
            _fill(data, rewrite(data, where, old, new)[0])

    def _locks(self):
        """Every file that changes here, and those that others read together with them."""
        return _locked(*sorted({"engine", "sections", "frr", "network", *self.then} - ({"engine"} if self.engine else set())))

    def commit(self):
        """Rename the device and save the settings with it, or raise with some of it done and an entry in undo for that."""
        found = set(self.then)
        with self._locks():
            self.read()
            if self.then.keys() - found:
                raise ValueError("Something else began to use this interface just now. Try again")
            store = ports.load()
            fresh = ports.moved(store, self.old, self.new)
            # With this note the next start ends a rename that a power cut stopped.
            self._step(lambda: ports.save({**fresh, "renaming": [self.old, self.new]}), lambda: ports.save(store))
            pairs = _keys(self.old, self.new)
            self._step(lambda: _device(self.old, self.new), lambda: _device(self.new, self.old))
            for path, other in pairs:
                if path.exists():
                    self._step(lambda: path.replace(other), lambda path=path, other=other: path.exists() or other.replace(path))
            for name in self.then:
                self._save(name)
            if self.engine:
                self._step(lambda: self._open(self.old, self.new), lambda: self._open(self.new, self.old))
            self._step(lambda: _notes(self.old, self.new), lambda: _notes(self.new, self.old))
            ports.save(fresh)

    def back(self):
        """Put the device and the settings back. Returns what went wrong on the way."""
        failed = []
        if self.undo:
            with self._locks():
                for undo in reversed(self.undo):
                    try:
                        undo()
                    except ERRORS as exc:
                        failed.append(str(exc))
        return failed


def finish(old, new):
    """Write what a power cut left out. openros_ports runs this at the start, before anything reads the settings."""
    links = net.load()["links"]
    change = Change(old, new, "vrf" in (links.get(name, {}).get("kind") for name in (old, new)))
    for path, other in _keys(old, new):
        if path.exists():
            path.replace(other)
    change.read()
    for name in change.then:
        change._save(name)


# ---- the programs ----
def _module(name):
    return importlib.import_module("openros_" + name)


class Job:
    """What a program needs. start gets the settings that are in force now and the other ones, stop runs before the change."""
    stop = None

    def __init__(self, start, stop=None):
        self.start, self.stop = start, stop


class Swap(Job):
    """A service that takes the new settings in place of the old ones."""

    def __init__(self, name, module, locks="", apply="_apply"):
        def start(now, then):
            with _locked(*locks.split(), name):
                getattr(_module(module), apply)(now["tables"], then["tables"])
        super().__init__(start)


class Park(Job):
    """A service that keeps its interface while it runs. The rows that name it are off while the name changes."""

    def __init__(self, name, module, locks="network", masters=(), apply=None):
        def parked(now, then):
            tables = copy.deepcopy(now["tables"])
            for menu, rows in tables.items():
                for row, other in zip(rows, then["tables"][menu]):
                    if menu in masters:
                        row.update({key: False for key in ("enabled", "enable") if key in row} or {"disabled": True})
                    elif row != other and "disabled" in row:
                        row["disabled"] = True
            return tables

        def put(after, before):
            with _locked(*locks.split(), name):
                (apply or _module(module)._apply)(after, before)
        super().__init__(lambda now, then: put(now["tables"], parked(now, then)),
                         lambda now, then: put(parked(now, then), now["tables"]))


class Held(Job):
    """A program that looks its interface up again when it connects. The kernel keeps the former name for it, so that the
    connection goes on."""

    def __init__(self, menus):
        def start(now, then):
            for menu, field in menus.items():
                for row, other in zip(now["tables"][menu], then["tables"][menu]):
                    for name, former in zip(row[field].split(","), other[field].split(",")):
                        if name != former and not row["disabled"] and (SYS / name).exists():
                            net.command("ip", "link", "property", "add", "dev", name, "altname", former)
        super().__init__(start)


class Wifi(Job):
    """Access points and stations, and 802.1X on wired ports."""

    def __init__(self):
        super().__init__(self._start, self._stop)
        self.on = []

    def _wired(self, data, now, then, active):
        import openros_wifi_ports as wired
        for path, rows in now.get("ports", {}).items():
            for row, other in zip(rows, then["ports"][path]):
                if row != other and not row["disabled"]:
                    with _locked("network"):
                        wired._operate(data, path, row, active, True)

    def _stop(self, now, then):
        import openros_wifi as wifi
        with wifi._locked() as data:
            self.on = []
            pairs = list(enumerate(zip(now["interfaces"], then["interfaces"])))
            other = {entry["name"] for _, (entry, fresh) in pairs
                     if entry != fresh or wifi._profiles(now, entry) != wifi._profiles(then, fresh)}
            # The networks on one radio run in one program.
            other |= {entry["name"] for _, (entry, _) in pairs if entry.get("master") in other}
            for number, (entry, _) in reversed(pairs):
                if entry["name"] in other and wifi.busy(entry):
                    self.on.append(number)
                    wifi.halt(now, entry)
            self._wired(data, now, then, False)

    def _start(self, now, then):
        import openros_wifi as wifi
        with wifi._locked() as data:
            wifi.mark_virtual(now)
            self._wired(data, now, then, True)
            for number in sorted(self.on, key=lambda number: ("master" in now["interfaces"][number], number)):
                wifi._start(data, now["interfaces"][number])


def _network(now, then, old="", new=""):
    import openros_dhcp_client as client
    import openros_interfaces as interfaces
    with _locked("network"):
        config = net.load()
        if client._pidfile(old).exists():
            client.renamed(config, old, new)
        interfaces.clamp(config)
        interfaces.forget()
        net.restart_dns(config)


def _sections(now, then):
    import openros_runtime as runtime
    rules = "routing/rule"
    with _locked("sections"):
        for row, other in zip(now["tables"].get(rules, []), then["tables"].get(rules, [])):
            if row != other:
                runtime.apply(rules, other, row, now["tables"])
    _firewall()


def _firewall(now=None, then=None):
    _module("firewall").replay()
    _module("ipv6").boot()


def _access(now, then):
    access = _module("access")
    with access._locked():
        access._commit({access._outbound_file(dev): None for dev in then["outbound"].keys() - now["outbound"].keys()})
    access.boot()


def _edge(now, then):
    edge = _module("dhcp_edge")
    with edge._lock():
        edge._activate(then["tables"], now["tables"])


def _time(now, then):
    clock = _module("time")
    with clock._locked() as data:
        if clock._running():
            clock._stop()
            clock._start(data)


def _hotspot(now, then):
    hotspot = _module("hotspot")
    with _locked("hotspot"):
        if hotspot._enabled(now["tables"]):
            hotspot._commit(now["tables"], hotspot._sessions(), save=False)


def _home(now, then):
    home = _module("home")
    with _locked("home"):
        if now["tables"][home.CLOUD][0]["back-to-home-vpn"]:
            home._sync(now["tables"], True)


def _leds(now, then):
    hardware = _module("hardware")
    with _locked("hardware"):
        for _, path, key in hardware._inventory(hardware.LEDS):
            row = now["tables"].get(hardware.LEDS, {}).get(key, {})
            if row != then["tables"].get(hardware.LEDS, {}).get(key, {}) and (path / "device_name").exists():
                hardware._write(path / "device_name", row["interface"])


def _chip(after, before):
    chip = _module("switch_chip")
    chip._bindings(after)
    chip.asic.apply(before[chip.ACL], after[chip.ACL], lambda: chip._compile(after))


def _vrrp(now, then):
    """keepalived does not find a renamed interface with new settings alone. It has to start again, after the change:
    before it, openros_routing_follow would start it with the old name."""
    redundancy = _module("redundancy")
    with _locked("network"):
        if any(row["interface"] != other["interface"] and not row["disabled"]
               for row, other in zip(now["tables"].get(VRRP, []), then["tables"].get(VRRP, []))):
            redundancy._stop(VRRP)
    redundancy.boot()


def _boot(module):
    return Job(lambda now, then: _module(module).boot())


# What has to happen for a file whose settings change, in this order. A file that is not here belongs to a program that reads
# it again by itself, or to the kernel, which knows an interface by its number.
JOBS = {
    "network": Job(_network),
    "sections": Job(_sections),
    "firewall": Job(_firewall),
    "ipv6": Job(_firewall),
    "qos": Job(lambda now, then: _module("qos").refresh()),
    "redundancy": Job(_vrrp),
    "dhcp6": _boot("dhcp6"),
    "dhcp-edge": Job(_edge),
    "mpls": _boot("mpls"),
    "mpls-mangle": _boot("mpls_mangle"),
    "access": Job(_access),
    "time": Job(_time),
    "listeners": Job(lambda now, then: _module("listeners").apply()),
    "wifi": Wifi(),
    "hotspot": Job(_hotspot),
    "home": Job(_home),
    "hardware": Job(_leds),
    "apptraffic": Swap("apptraffic", "apptraffic"),
    "policy": Swap("policy", "policy", "network"),
    "media": Swap("media", "media", "network"),
    "reverse": Swap("reverse", "reverse", "network certs"),
    "shares": Swap("shares", "shares", "network"),
    "webcache": Swap("webcache", "webcache"),
    "lines": Held({"interface/pppoe-client": "interfaces", "interface/macsec": "interface"}),
    "pppoe": Held({"interface/pppoe-server/server": "interface"}),
    "ppp-tunnels": Job(lambda now, then: _module("ppp_names").release(then["tables"], now["tables"])),
    "flow": Park("flow", "flow", masters=("ip/traffic-flow",), apply=lambda *tables: _module("flow")._transition(*tables)),
    "gateway": Park("gateway", "gateway", masters=("ip/upnp", "ip/nat-pmp")),
    "ovpn": Park("ovpn", "ovpn", "network certs access"),
    "ptp": Park("ptp", "ptp", "", ("system/ptp",)),
    "bgp-vpls": Park("bgp-vpls", "mpls_vpls_bgp"),
    "routing-switch": Park("routing-switch", "routing_switch"),
    "switch-chip": Park("switch-chip", "switch_chip", apply=_chip),
    "switch-dcb": Park("switch-dcb", "switch_dcb"),
    "switch-mirror": Park("switch-mirror", "switch_mirror"),
    "switch-rules": Park("switch-rules", "switch_rules"),
}


def _daemons():
    """The routing daemons keep the interfaces by name. They start again and read their file."""
    import openros_routing as routing
    # zebra ends by itself when a VRF gets another name. Its supervisor is still there then.
    if routing._running("watchfrr") or routing._running("zebra"):
        text = routing._read(routing.CONFIG).decode()
        routing._follow("restart", text, text)


def retabled(name):
    """What goes by the number of a routing table follows a VRF that got another one: rules, marks and the daemons."""
    import openros_routing as routing
    import openros_routing_rules as rules
    from openros_sections import _load
    try:
        with _locked("sections"):
            rules.install(rules.compiled(_load()["tables"]))
        _firewall()
        if routing.CONFIG.exists() and re.search(rf"(?m)\bvrf {re.escape(name)}\s*$", routing._read(routing.CONFIG).decode()):
            _daemons()
    except ERRORS as exc:
        raise ValueError(f"{name} has the other table now, but not everything follows it yet: {exc}")


# ---- the way in ----
def owns(menu, row):
    """False for a virtual router with address=, for an entry for a user with a name that Linux does not take, and for an
    OpenVPN server with such a name or that of another interface. There the name is only the name of the item."""
    if menu in ENTRIES:
        return _module("ppp_names").named(row)
    if menu == OVPN:
        return _module("ovpn").own(row)
    return menu != VRRP or not row.get("address")


def unnamed(menu, row):
    """An item is about to get a name that no interface can have. Refuse that while something names its interface."""
    if menu in (*ENTRIES, OVPN):
        change = Change(row["name"], "-")
        change.read()
        if used := [change.menus[name] for name in change.then if name not in (SERVICES[menu], "engine")]:
            raise ValueError(f"{used[0]} names the interface {row['name']}. Another name for it has at most 15 letters, digits, dots, "
                             "dashes and underscores, and no other interface has it")


def service(name, menus=SERVICES):
    """The row of a service whose interface has this name: (menu, row)."""
    for menu, file in SERVICES.items():
        if menu in menus and _path(file).is_file():
            for row in json.loads(storage._read(_path(file)))["tables"].get(menu, []):
                if row.get("name") == name and owns(menu, row):
                    return menu, row
    return None


def check(new):
    """Refuse a name that this router cannot give, before anything changes."""
    if not isinstance(new, str) or not new:
        raise ValueError("can not set empty name")
    if len(new) > 15:
        raise ValueError("The name of an interface has at most 15 characters on OpenROS")
    if not ports.NAME.fullmatch(new):
        raise ValueError("Use letters, digits, dots, dashes and underscores for the name of an interface")
    if new.lower() in RESERVED or re.fullmatch(r"[\d.]+", new):
        raise ValueError(f"{new} has another meaning in the settings. Choose another name")
    if (SYS / new).exists() or new in net.load()["links"] or service(new):
        raise ValueError(f"already have interface with name {new}")
    net.unlisted(new)


def _able(change):
    """What cannot follow the interface yet, and what would no longer be clear with the new name."""
    if "openflow" in change.now:
        raise ValueError("openflow/port has this interface. Take it out of the switch first")
    if "lte" in change.now and change.now["lte"]["tables"]["interface/lte/settings"][0]["mode"] != "off":
        raise ValueError("interface/lte/settings uses this interface. Set mode=off there first")
    for menu, table in ("ip/dhcp-server", "servers"), ("ip/dhcp-client", "dhcp-clients"):
        # Both can be selected by the name of their interface.
        rows = change.then.get("network", {}).get(table, {})
        if change.new in rows and any(dev != change.new and row.get("name") == change.new for dev, row in rows.items()):
            raise ValueError(f"{menu} has an item called {change.new} on another interface. Give that one another name first")
    if any(row["enabled"] and change.old in row["interfaces"].split(",")
           for row in change.now.get("capsman", {}).get("tables", {}).get("interface/wifi/cap", ())):
        raise ValueError("interface/wifi/cap uses this interface. Set enabled=no there first")
    rows = change.now.get("qos", {}).get("tree", [])
    if any(row.get("parent") == change.old for row in rows) and any(row["name"] == change.new for row in rows):
        raise ValueError(f"queue/tree has a queue called {change.new} and another one on this interface")
    from openros_services import PROVIDERS, validate
    for name, data in change.then.items():
        try:
            if f"openros/{name}.json" in PROVIDERS:
                validate(f"openros/{name}.json", data)
            elif name == "network":
                net.validate_routes(data)
            elif name == "frr":
                from openros_routing import _preflight, policy
                _preflight(policy.Plan(data))
            elif name in ("access", "dhcp6", "ipv6", "listeners", "sections", "time", "wifi"):
                _module(name).validate_settings(copy.deepcopy(data))
        except ERRORS as exc:
            raise ValueError(f"{change.menus[name]} cannot take the new name: {exc}") from exc


def _hardware():
    """The Ethernet ports, the radios and the further networks on a radio."""
    return {*(name for _, name in (*ports.ports(), *ports.radios())), *ports.reserved("wifi.json", "interfaces")}


def rename(old, new, others=None, restore=None):
    """Give an interface another name and let everything that names it follow. When a step fails, all of it goes back.

    others() makes the other changes of the same command. It runs first, and restore() takes them back when the name
    cannot change."""
    from openros_engine import HELD, WRITE_LOCK
    import openros_safemode as safemode
    with safemode.consistent(), WRITE_LOCK:
        if new != old and safemode.status()["active"]:
            raise ValueError("Safe Mode cannot take back another name of an interface. Leave Safe Mode first")
        links, owner = net.load()["links"], service(old)
        mine = old in {*links, *(link.get("peer") for link in links.values())} or old in _hardware()
        if new != old:
            if not mine and not owner:
                raise ValueError(f"The name of {old} cannot change on OpenROS yet")
            if mine and owner:
                raise ValueError(f"{owner[0]} has an interface with the name {old} too. Give that one another name first")
            check(new)
            change = Change(old, new, links.get(old, {}).get("kind") == "vrf", getattr(HELD, "engine", None))
            change.read()
            _able(change)
        if others:
            others()
            owner = owner and service(old)  # It may be on or off now.
        if new == old:
            return
        try:
            change.read()
            _carry_out(change, owner)
            if links.get(old, {}).get("kind") == "vrf":
                _module("routing_rules").refresh()
        except ValueError:
            if others and restore:
                try:
                    restore()
                except ERRORS:
                    pass  # The message about the name says more.
            raise


def follow(row, attrs, change):
    """Another name out of a command of a menu or a window. change() gets the other settings of the command. Returns the name."""
    rest = {key: value for key, value in attrs.items() if key not in ("name", ".id")}
    was = {key: row[key] for key in rest if row.get(key) not in (None, "")}
    rename(row["name"], attrs["name"], rest and (lambda: change(rest)), was and (lambda: change(was)))
    return attrs["name"]


def _switch(owner, on):
    """Turn the interface of a service off and on."""
    from openros_sections import _change
    menu, row = owner
    _change(menu, "set", {".id": row[".id"], "disabled": "no" if on else "yes"})


def _again(name):
    """An interface that its service has made again starts without the addresses, routes and queues that it had."""
    from openros_vrrp import virtual
    with _locked("network"):
        config = net.load()
        if not (SYS / name).exists():
            return
        for dev, address in config["addresses"]:
            if dev == name:
                net.address(dev, address)
        for row in config["routes"]:
            # A virtual router has its addresses, and with them its routes, only while it is the master.
            if row.get("interface") == name and not row.get("disabled") and not virtual(name):
                net.route(row, config=config)
        net.settle_routes(config)
    _module("qos").refresh()


def _carry_out(change, owner):
    names = {"network": (), "qos": (), **change.then}
    jobs = [name for name in JOBS if name in names]
    off = owner and owner[0] not in STEADY and not owner[1].get("disabled")
    stopped, step = [], "interface"

    def start(name, now, then, *pair):
        JOBS[name].start(now.get(name), then.get(name), *(pair if name == "network" else ()))

    def attempt(work, *args):
        try:
            work(*args)
        except (*ERRORS, SystemExit) as problem:
            failed.append(str(problem))
    try:
        for name in jobs:
            if JOBS[name].stop:
                step = change.menus[name]
                stopped.append(name)
                JOBS[name].stop(change.now[name], change.then[name])
        if off:
            step = owner[0]
            _switch(owner, False)
        step = "interface"
        change.commit()
        for name in jobs:
            step = change.menus.get(name, "interface")
            start(name, change.then, change.now, change.old, change.new)
        if off:
            step = owner[0]
            _switch(owner, True)
            _again(change.new)
        step = "routing"
        _daemons()
    except (*ERRORS, SystemExit) as exc:
        done, failed = bool(change.undo), change.back()
        for name in jobs if done else stopped:
            attempt(start, name, change.now, change.then, change.new, change.old)
        if off:
            attempt(_switch, owner, True)
            attempt(_again, change.old)
        if done:
            attempt(_daemons)
        raise ValueError(f"The interface keeps its name. {step}: {exc}" + (
            f". This did not go back: {'; '.join(failed)}" if failed else "")) from exc
