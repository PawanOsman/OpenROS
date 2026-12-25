#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Record how the reference router lists and exports an item of each menu.

A factory router has no items in most menus, so its recorded state does not show their columns, flags or order. This
tool adds an item to every menu that takes one, sets the properties one by one, and reads the listings and the
export. The item is removed again, and the lab router forgets everything when it stops. Only property names, flag
letters and values this tool gave or the router chose are kept. See docs/REFERENCE-LAB.md.
"""
import argparse
import json
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reference_inventory as inventory
import reference_lab as lab

OUT = inventory.OUT
SELECTORS = {"_", "numbers", "copy-from", "place-before"}
# Menus where a new item changes who may log in, how the lab is reached, or starts a download.
SKIP = ("user", "file", "container", "disk", "dude", "system/package", "system/upgrade", "certificate/settings", "app")
# Menus no recording adds to any more, on the reference or on a copy of it. What was recorded of them before is kept.
CLOSED = ("system/logging",)
# Items other menus refer to.
SETUP = (
    ("interface/bridge", {"name": "labbr", "igmp-snooping": "yes"}), ("interface/mesh", {"name": "labmesh"}),
    ("interface/veth", {"name": "labveth3", "address": "198.51.102.2/24", "gateway": "198.51.102.1"}), ("interface/list", {"name": "lablist"}),
    ("interface/veth", {"name": "labveth", "address": "198.51.100.2/24", "gateway": "198.51.100.1"}),
    ("interface/veth", {"name": "labveth2", "address": "198.51.101.2/24", "gateway": "198.51.101.1"}),
    ("interface/wireguard", {"name": "labwg"}), ("interface/vxlan", {"name": "labvx", "vni": "9"}),
    ("ip/pool", {"name": "labpool", "ranges": "192.0.2.50-192.0.2.60"}),
    ("ipv6/pool", {"name": "labpool6", "prefix": "2001:db8:5::/48", "prefix-length": "64"}),
    ("ip/ipsec/peer", {"name": "labpeer", "address": "192.0.2.77/32"}),
    ("routing/table", {"name": "labtable", "fib": ""}), ("ip/vrf", {"name": "labvrf", "interfaces": "labveth2"}),
    ("routing/ospf/instance", {"name": "labospf"}), ("routing/ospf/area", {"name": "labarea", "instance": "labospf"}),
    ("routing/rip/instance", {"name": "labrip"}), ("routing/isis/instance", {"name": "labisis", "afi": "ip", "areas": "49.0001", "system-id": "0000.0000.0001"}),
    ("routing/pimsm/instance", {"name": "labpim"}), ("routing/bgp/instance", {"name": "labbgp", "as": "65001"}),
    ("user-manager/user", {"name": "labuser"}), ("user-manager/profile", {"name": "labprofile", "validity": "1d"}),
    ("user-manager/limitation", {"name": "lablimit"}),
    ("queue/tree", {"name": "labqueue", "parent": "global"}), ("caps-man/configuration", {"name": "labcfg"}),
    ("interface/wifi/configuration", {"name": "labwificfg"}), ("interface/wifi/datapath", {"name": "labdatapath"}),
    ("iot/mqtt/brokers", {"name": "labbroker", "address": "192.0.2.80"}),
    ("tool/traffic-generator/port", {"name": "labport", "interface": "labveth"}),
    ("tool/traffic-generator/packet-template", {"name": "labtemplate", "header-stack": "mac,ip"}),
    ("ip/dhcp-server/option", {"name": "laboption", "code": "77", "value": "'x'"}),
    ("ipv6/dhcp-server/option", {"name": "laboption6", "code": "77", "value": "'x'"}), ("openflow", {"name": "labflow"}),
    ("mpls/traffic-eng/path", {"name": "labpath"}), ("certificate", {"name": "labcert", "common-name": "labcert"}),
    ("ip/hotspot", {"name": "labhotspot", "interface": "labveth"}),
)
# What an item of these menus needs beyond the arguments the router asks for by name.
GIVEN = {
    "certificate": {"name": "lab1", "common-name": "lab1"}, "interface/bonding": {"slaves": "labveth3"},
    "interface/bridge/mdb": {"bridge": "labbr", "group": "239.1.1.1"}, "interface/macvlan": {"interface": "ether1"},
    "interface/mesh/port": {"mesh": "labmesh", "interface": "labveth3"}, "interface/pppoe-client": {"interface": "labveth"},
    "interface/vpls": {"peer": "192.0.2.9", "cisco-static-id": "7"}, "interface/vxlan/vteps": {"interface": "labvx", "remote-ip": "192.0.2.9"},
    "interface/wireguard/peers": {"interface": "labwg", "public-key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="},
    "interface/wireless/channels": {"list": "lab1", "frequency": "2412", "width": "20", "band": "2ghz-b/g/n"},
    "interface/l2tp-ether": {"connect-to": "192.0.2.9", "circuit-id": "lab1"}, "ip/dhcp-server/option/sets": {"name": "lab1", "options": "laboption"},
    "ipv6/dhcp-server/option/sets": {"name": "lab1", "options": "laboption6"}, "ip/dns/forwarders": {"name": "lab1", "dns-servers": "192.0.2.9"},
    "ip/ipsec/key/psk": {"name": "lab1", "key": "00112233"},
    "ip/ipsec/policy": {"peer": "labpeer", "tunnel": "yes", "src-address": "192.0.2.0/24", "dst-address": "198.51.100.0/24"},
    "ipv6/dhcp-server/binding": {"duid": "0x00010001aa", "iaid": "1", "address": "2001:db8:7::/64"},
    "ipv6/neighbor": {"address": "2001:db8::9", "interface": "labveth", "mac-address": "02:00:00:00:00:09"},
    "ipv6/pool": {"name": "lab1", "prefix": "2001:db8:6::/48", "prefix-length": "64"},
    "routing/filter/community-list": {"list": "lab1", "communities": "65000:1"},
    "routing/filter/community-ext-list": {"list": "lab1", "communities": "rt:65000:1"},
    "routing/filter/community-large-list": {"list": "lab1", "communities": "65000:1:1"},
    "routing/isis/instance": {"name": "lab1", "afi": "ip", "areas": "49.0002", "system-id": "0000.0000.0002"},
    "routing/ospf/area": {"name": "lab1", "instance": "labospf", "area-id": "0.0.0.9"},
    "routing/ospf/static-neighbor": {"area": "labarea", "address": "192.0.2.9%labveth"},
    "system/logging/action": {"name": "lab1", "target": "remote", "remote": "192.0.2.9"},
    "user-manager/profile-limitation": {"profile": "labprofile", "limitation": "lablimit"},
    "user-manager/user-profile": {"user": "labuser", "profile": "labprofile"},
    # The router is reached over ether1, which must stay outside.
    "ip/vrf": {"name": "lab1", "interfaces": "labveth3"},
    "openflow/port": {"switch": "labflow", "interface": "labveth"},
}
# Values by argument name, tried before those of the argument's kind.
NAMED = {
    "name": ["lab1"], "interface": ["labveth", "labbr", "ether1"], "bridge": ["labbr"], "user": ["labuser", "lab1"],
    "address": ["192.0.2.9", "192.0.2.9/24", "2001:db8::9/64"], "remote-address": ["192.0.2.9", "2001:db8::9"],
    "local-address": ["192.0.2.8", "2001:db8::8"], "target": ["192.0.2.0/24"], "host": ["192.0.2.9"],
    "instance": ["labospf", "labrip", "labisis", "labpim", "labbgp"], "area": ["labarea"], "peer": ["labpeer"],
    "chain": ["forward", "output", "lab"], "list": ["lablist", "lab1"], "vlan-id": ["7"], "vni": ["7"], "vrid": ["7"],
    "tunnel-id": ["7"], "connect-to": ["192.0.2.9"], "ranges": ["192.0.3.1-192.0.3.9"], "vlan-ids": ["7"],
    "profile": ["labprofile", "default"], "limitation": ["lablimit"], "pool": ["labpool"], "parent": ["global", "none"],
    "address-pool": ["labpool", "none"], "routing-table": ["main"], "gateway": ["192.0.2.1"], "broker": ["labbroker"],
    "slaves": ["labveth"], "interfaces": ["labveth"], "prefix": ["2001:db8:6::/48", "192.0.2.0/24"], "vrf": ["main"],
    "prefix-length": ["64"], "public-key": ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="], "mac-address": ["02:00:00:00:00:09"],
    "dst-address": ["192.0.2.0/24", "2001:db8::/64"], "src-address": ["192.0.2.0/24", "2001:db8::/64"],
    "port": ["4242", "labport"], "code": ["78"], "value": ["'x'", "0x01"], "master-interface": ["labbr"],
    "neighbors": ["192.0.2.9"], "allowed-address": ["192.0.2.9/32"], "rule": ["accept"], "comment": ["lab"],
    "disabled": ["yes"], "arp-timeout": ["30s"], "mtu": ["1400"], "on-event": [":put 1"], "source": [":put 1"],
    "url": ["http://192.0.2.9/x"], "dst-host": ["lab.example"], "regexp": ["^lab"], "topics": ["info"], "as": ["65001"],
    "configuration": ["labcfg", "labwificfg"], "datapath": ["labdatapath"], "system-id": ["0000.0000.0002"],
    "certificate": ["none"], "common-name": ["lab1"], "networks": ["192.0.2.0/24"], "network": ["192.0.2.0/24"],
    "server": ["labhotspot", "all", "192.0.2.9"], "packet-template": ["labtemplate"], "path": ["labpath"],
    "tx-template": ["labtemplate"], "servers": ["192.0.2.9"], "areas": ["49.0002"], "interface-list": ["lablist"],
}
KINDS = {
    "ip": ["192.0.2.9"], "ip6": ["2001:db8::9"], "ip-prefix": ["192.0.2.0/24"], "ip6-prefix": ["2001:db8::/64"],
    "mac": ["02:00:00:00:00:09"], "time": ["30s", "1h"], "bool": ["yes"], "decimal": ["1"], "date": ["2026-01-02"],
    "clock": ["01:02:03"], "string": ["lab1"], "file": ["lab1"], "script": [":put 1"],
}
LAST = ["1", "lab1", "192.0.2.9", "192.0.2.0/24", "02:00:00:00:00:09", "2001:db8::9", "2001:db8::/64", "30s", "labveth"]
MISSING = re.compile(r"missing (?:value\(s\) of argument\(s\) |=)([a-z0-9.-]+)")
INVALID = re.compile(r"(?:invalid value (?:for|of) argument |value of |=)([a-z0-9.-]+)")
WORD = re.compile(r"(?<![^\s])(!?\.?[a-z0-9][a-z0-9./-]*)(?:=(\"(?:[^\"\\]|\\.)*\"|[^\s]*)|(?=\s|$))")
FAILED = "__reference_line_failed__"


def candidates(name, record):
    """Values to try for an argument, the likely ones first."""
    given = list(NAMED.get(name.rpartition(".")[2], ()))
    if record["k"] == "integer":
        low = re.match(r"(-?\d+)\.\.(-?\d+)", (record.get("r") or [""])[0])
        given += [str(max(int(low[1]), min(int(low[2]), 7)))] if low else ["7"]
    given += [word for word in record.get("w", ()) if word not in ("!", "none", "") and not word.startswith("!")][:4]
    return list(dict.fromkeys(given + KINDS.get(record["k"], []) + LAST))


def listing(api, line):
    """What one listing command prints, with its table header. None when it failed."""
    text = api.call("/execute", script=":do {" + line + "} on-error={:put " + FAILED + "}", **{"as-string": ""})
    text = text[0].get("ret", "").replace("\r", "") if text else ""
    return None if FAILED in text or inventory.SYNTAX.search(text) else "\n".join(map(str.rstrip, text.split("\n"))).strip("\n")


def flags(text):
    """The flag columns of a listing: [["D:dynamic"], ["X:disabled", "I:invalid"]]."""
    found = re.match(r"Flags: ((?:.|\n(?= {7}))*)", text)
    if not found:
        return []
    return [[f"{mark}:{prop.lower()}" for mark, prop in re.findall(r"(\S) - ([A-Z0-9.-]+)", group)]
            for group in re.sub(r"\s+", " ", found[1]).split(";")]


def columns(text):
    """The columns of a brief listing, and the edge of those whose value is shorter than the header: l or r."""
    found = re.search(r"^Columns: ((?:.|(?:(?<=,)|(?<=, ))\n(?= {7}))*)", text, re.M)
    if not found:
        return None, {}
    names = [name.strip().lower() for name in re.sub(r"\s+", " ", found[1]).split(",")]
    lines = text[found.end():].strip("\n").split("\n")
    edges = {}
    if lines and lines[0].startswith("#"):
        body = [line for line in lines[1:] if not line.startswith(";;;")]
        spans = {}
        at = 0
        for name in names:
            start = lines[0].find(name.upper(), at)
            if start < 0:
                break
            spans[name], at = (start, start + len(name)), start + len(name)
        for name, (start, end) in spans.items():
            # A value that is shorter than its header shows which edge it keeps.
            cells = [line[start:end].ljust(end - start) for line in body if len(line) > start]
            cells = [cell for cell in cells if cell.strip() and len(cell.strip()) < end - start]
            if cells and all(cell[0] == " " and cell[-1] != " " for cell in cells):
                edges[name] = "r"
            elif cells and all(cell[0] != " " and cell[-1] == " " for cell in cells):
                edges[name] = "l"
    return names, edges


def pairs(text):
    """(name, value) of every property a listing or an export writes, None for one that is given as unset or as a flag. A name that
    starts with a dot belongs to the group of the one before it, as in channel.band=2ghz-n .width=20mhz."""
    group = ""
    for match in WORD.finditer(re.sub(r";;;.*", "", text)):
        name = match[1].removeprefix("!")
        name = group + name if name.startswith(".") else name
        group = name.rpartition(".")[0]
        if match[2] is not None or match[1].startswith("!"):
            yield name, match[2]


def words(text):
    """Property names in the order a detail listing shows them."""
    return list(dict.fromkeys(name for name, value in pairs(text) if value is not None))


def quoted(text):
    """The properties a detail listing shows in quotes."""
    return sorted({name for name, value in pairs(text) if value and len(value) > 2 and value.startswith('"')})


def gutter(text):
    """How far the first line of an item is indented past its number: (flag columns in use, characters)."""
    for line in re.sub(r"^(?:Flags|Columns): (?:.|\n(?= {7}))*\n?", "", text, flags=re.M).split("\n"):
        found = re.match(r"\d+((?:\s+\S)*?\s+)(?=[a-z0-9][a-z0-9./-]*=|;;;|\S{2,})", line)
        if found:
            return [len(flags(text)), len(found[1])]
    return None


def exported(text, menu):
    """The words of the last command an export has for a menu: {name: value}, None for a property given as unset.
    The export of a menu goes on with the menus below it, each under a line with its path."""
    commands, here = [], False
    for line in re.sub(r"\\\n\s*", "", text or "").split("\n"):
        if line.startswith("/"):
            here = line == menu
        elif here and re.match(r"(add|set)\b", line):
            commands.append(line)
    if not commands:
        return {}
    line = commands[-1]
    return {name: value if value is None else value.strip('"') for name, value in pairs(line)}


class Menu:
    """One menu of the reference that takes new items."""

    def __init__(self, api, name, node, types):
        self.api, self.name, self.types = api, name, types
        self.takes = inventory.arguments(node, "add")
        self.sets = inventory.arguments(node, "set")
        self.verbs, self.quotes, self.gutters = set(inventory.commands(node)), set(), []
        self.line = "/" + name.replace("/", " ")

    def add(self, given=None):
        """Add an item with as little as the router accepts. Return its number and what it took."""
        given, tried, needed = dict(given or {}), {}, []
        for _ in range(60):
            try:
                answer = self.api.call(f"/{self.name}/add", **given)
                return answer[0]["ret"] if answer and "ret" in answer[0] else None, given, needed
            except lab.ApiError as exc:
                text = str(exc)
            found = MISSING.search(text)
            if found and found[1] in self.takes and found[1] not in given:
                key = found[1]
                needed.append(key)
            else:
                named = [key for key in re.findall(r"[a-z0-9][a-z0-9.-]*", text) if key in self.takes]
                key = next((key for key in named if key in given), named[0] if named else None)
                if key is None:
                    # The refusal names nothing. Give the last guess another value.
                    key = next(reversed(given), None)
                if key is None:
                    return None, text, needed
            left = tried.setdefault(key, candidates(key, self.types[self.takes[key]]))
            if not left:
                return None, text, needed
            given[key] = left.pop(0)
        return None, "too many attempts", needed

    def row(self, number):
        return next((row for row in self.api.call(f"/{self.name}/print") if row.get(".id") == number), {})

    def fill(self, number, row, given):
        """Give each property that the item does not list yet a value, so that the listing shows its place."""
        taken = {}
        for key in self.sets:
            if key in SELECTORS or key in row or key in given or key in ("disabled", "comment"):
                continue
            for value in candidates(key, self.types[self.sets[key]])[:7]:
                try:
                    self.api.call(f"/{self.name}/set", **{".id": number, key: value})
                    taken[key] = value
                    break
                except lab.ApiError:
                    continue
        return taken

    def look(self, orders, marks):
        """Read the item's listings. Collect the order of the properties and the flags in use."""
        brief, detail = listing(self.api, self.line + " print"), listing(self.api, self.line + " print detail")
        for text in (brief, detail):
            groups = flags(text or "")
            if groups and groups not in marks:
                marks.append(groups)
        if detail:
            orders.append(words(detail))
            self.quotes |= set(quoted(detail))
            place = gutter(detail)
            if place and place not in self.gutters:
                self.gutters.append(place)
        return brief, detail

    def record(self):
        if not self.takes and "add" not in self.verbs:
            return None
        number, given, needed = self.add(GIVEN.get(self.name))
        if number is None and self.name in GIVEN:
            # The values that were prepared do not fit. The router may name others itself.
            number, given, needed = self.add()
        if number is None:
            return {"refused": given if isinstance(given, str) else "no item number"}
        result, orders, marks = {"given": given, "required": needed}, [], []
        try:
            row = self.row(number)
            result["row"] = {key: value for key, value in row.items() if key != ".id"}
            brief, detail = self.look(orders, marks)
            result["style"] = "brief" if re.search(r"^Columns: ", brief or "", re.M) else "detail"
            table = listing(self.api, self.line + " print brief") or ""
            shown, edges = columns(table)
            if shown:
                result.update({"columns": shown, "edges": edges, "gap": gutter(table)})
            if "export" in self.verbs:
                compact = exported(listing(self.api, self.line + " export"), self.line)
                result["export"] = compact
                result["verbose"] = exported(listing(self.api, self.line + " export verbose"), self.line)
            if "comment" in self.verbs or "comment" in self.sets:
                try:
                    self.api.call(f"/{self.name}/set", **{".id": number, "comment": "lab"})
                    result["comment"] = True
                except lab.ApiError:
                    pass
            result["set"] = self.fill(number, row, given)
            self.look(orders, marks)
            full = self.row(number)
            result["full"] = {key: value for key, value in full.items() if key != ".id" and result["row"].get(key) != value}
            # A later value can take an earlier one out of the listing, such as the gateway of a route that drops packets.
            result["gone"] = sorted(result["row"].keys() - full.keys()) if full else []
            more, _ = columns(listing(self.api, self.line + " print brief") or "")
            if more and len(more) > len(result.get("columns", ())):
                result["columns"] = more
            if "disabled" in self.sets:
                self.toggle(number, row, orders, marks)
        finally:
            try:
                self.api.call(f"/{self.name}/remove", **{".id": number})
            except lab.ApiError:
                result["kept"] = True
        result.update({"orders": orders, "flags": marks, "quoted": sorted(self.quotes), "gutters": self.gutters})
        return result

    def toggle(self, number, row, orders, marks):
        for value in ("no", "yes") if row.get("disabled") == "true" else ("yes", "no"):
            try:
                self.api.call(f"/{self.name}/set", **{".id": number, "disabled": value})
            except lab.ApiError:
                return
            self.look(orders, marks)


# Words of print that choose rows, take a value or show what no listing of OpenROS has, and those every menu takes.
NO_VIEW = {"_", "append", "as-value", "brief", "count-only", "detail", "file", "follow", "follow-only", "from", "group-by",
           "interval", "order-by", "proplist", "show-ids", "terse", "value-list", "where", "without-paging", "as-string",
           "as-string-value", "show-sensitive", "comments", "on-event", "timestamp", "oid", "chain", "all", "static", "dynamic",
           "active", "inactive", "path", "recursive", "relative", "show-hidden", "json", "filter", "port", "seq", "stream-id"}


def view(api, line, word):
    """How a menu lists with a further word of print, such as stats: its columns, or the order of its properties."""
    text = listing(api, f"{line} print {word}") or ""
    shown, _ = columns(text)
    if shown:
        return {"columns": shown, "gap": gutter(text)}
    if words(text):
        return {"order": words(text), "gutter": gutter(text),
                "shown": {name: value for name, value in pairs(text) if re.fullmatch(r"[0-9][0-9A-Za-z./%-]*", value or "")}}
    found = [match[1] for match in re.finditer(r"(?m)^ *([a-z0-9.-]+):", text)]
    return {"order": found, "single": True} if found else {}


def combined(looks):
    """What several looks at one view showed, with every property in its place."""
    result = {}
    for look in looks:
        for key, value in look.items():
            result[key] = (merge([result.get(key, []), value]) if key in ("columns", "order")
                           else {**result.get(key, {}), **value} if key == "shown" else value)
    return result


def views(source, tree, types, only=None):
    """The views of every menu that has some, over the item this tool adds or, without one, over what is there."""
    found = {}
    for path, node in inventory.menus(tree):
        name = "/".join(path)
        special = sorted(word for word in node.get("print", ()) if word not in NO_VIEW and not word.startswith("with-"))
        if not special or only and not any((name + "/").startswith(path.strip("/") + "/") for path in only):
            continue
        menu, number = Menu(source.api, name, node, types), None
        try:
            if "add" in node and not closed(name):
                number, given, _ = menu.add(GIVEN.get(name))
            looks = [{word: view(source.api, menu.line, word) for word in special}]
            if number is not None:
                # A property without a value is not listed, so look again when the item has more of them.
                menu.fill(number, menu.row(number), given)
                looks.append({word: view(source.api, menu.line, word) for word in special})
                source.api.call(f"/{name}/remove", **{".id": number})
            found[name] = {word: combined([look[word] for look in looks]) for word in special}
        except lab.ApiError as exc:
            print(f"{name}: {str(exc).splitlines()[0]}", file=sys.stderr)
        except (OSError, lab.LabError):
            print(f"{name}: no answer", file=sys.stderr, flush=True)
            source.again()
    return found


def export_order(source, tree, known):
    """The menus in the order the exports of a router with an item in every one of them name them. known: the recorded shapes."""
    tops = [name for name, node in sorted(tree.items()) if isinstance(node, dict) and node.get("_") in ("d", "p")]
    for path, node in inventory.menus(tree):
        name = "/".join(path)
        shape = known.get(name, {})
        if "row" not in shape or "export" not in node or inventory.skipped(name) or closed(name):
            continue
        try:
            source.api.call(f"/{name}/add", **{**shape["given"], **({"disabled": "yes"} if "disabled" in inventory.arguments(node, "add") else {})})
        except lab.ApiError as exc:
            print(f"{name}: {str(exc).splitlines()[0]}", file=sys.stderr)
        except (OSError, lab.LabError):
            print(f"{name}: no answer", file=sys.stderr, flush=True)
            source.again()
    seen = []
    for line in ["/export", "/export verbose", *(f"/{top} export{how}" for top in tops for how in ("", " verbose"))]:
        try:
            text = listing(source.api, line) or ""
        except (OSError, lab.LabError, lab.ApiError):
            print(f"{line}: no answer", file=sys.stderr, flush=True)
            source.again()
            continue
        heads = [head[1:].replace(" ", "/") for head in text.split("\n") if head.startswith("/")]
        if heads:
            seen.append(list(dict.fromkeys(heads)))
            print(f"{line}: {len(text)} characters, {len(heads)} menus", flush=True)
    return seen


def closed(name):
    return any((name + "/").startswith(path + "/") for path in SKIP + CLOSED)


def names_of(api, name):
    """Every property a listing can show, also those no command sets."""
    rows = api.call("/console/inspect", request="completion", input="/" + name.replace("/", " ") + " print proplist=")
    return sorted({row["completion"] for row in rows if row.get("show") == "true" and row.get("completion", "").strip()})


def merge(orders, result=()):
    """One order that agrees with every listing seen. result: an order to start with."""
    result = list(result)
    for order in sorted(orders, key=len, reverse=True):
        for at, key in enumerate(order):
            if key in result:
                continue
            before = next((result.index(other) for other in reversed(order[:at]) if other in result), -1)
            result.insert(before + 1, key)
    return result


def settle(orders):
    """One order that agrees with all of these, the first ones above all. Where they say nothing, it is that of merge."""
    after, usual = {}, merge(orders)

    def leads(start, end):
        seen, open_ = set(), [start]
        while open_:
            key = open_.pop()
            if key == end:
                return True
            if key not in seen:
                seen.add(key)
                open_ += after.get(key, ())
        return False
    for order in orders:
        for first, second in zip(order, order[1:]):
            if not leads(second, first):
                after.setdefault(first, []).append(second)
    result, left = [], list(usual)
    while left:
        waiting = {key for first in left for key in after.get(first, ())}
        result.append(left.pop(next(at for at, key in enumerate(left) if key not in waiting)))
    return result


def outline(api, name):
    """How a menu lists rows that hold the vendor's or a user's text. No value is kept."""
    line, result = "/" + name.replace("/", " "), {}
    rows = api.call(f"/{name}/print")
    result["single"] = bool(rows) and not any(".id" in row for row in rows)
    result["seen"] = sorted({key for row in rows for key in row if key not in (".id", ".nextid")})
    brief, detail = listing(api, line + " print") or "", listing(api, line + " print detail") or ""
    if result["single"]:
        result["order"] = [found[1] for found in re.finditer(r"(?m)^ *([a-z0-9.-]+):", brief)]
        return result
    result["style"] = "brief" if re.search(r"^Columns: ", brief, re.M) else "detail"
    shown, edges = columns(brief)
    if shown:
        result.update({"columns": shown, "edges": edges, "gap": gutter(brief)})
    marks = [groups for groups in (flags(brief), flags(detail)) if groups]
    # A text of another program can look like a property. The API knows which ones there are.
    result.update({"order": [key for key in words(detail) if key in result["seen"]],
                   "quoted": [key for key in quoted(detail) if key in result["seen"]],
                   "flags": [groups for at, groups in enumerate(marks) if groups not in marks[:at]],
                   "gutters": [place for place in [gutter(detail)] if place]})
    return result


class Source:
    """The lab router the recording runs on. One that stops answering is started again."""

    def __init__(self, path):
        self.path, self.boot, self.api = path, None, None

    def start(self):
        self.stop()
        self.boot = lab.running(self.path)
        self.boot.__enter__().api().close()
        self.api = lab.Api(timeout=8)
        for name, given in SETUP:
            try:
                self.api.call(f"/{name}/add", **given)
            except lab.ApiError as exc:
                print(f"setup {name}: {str(exc).splitlines()[0]}", file=sys.stderr)

    def again(self):
        """A new session after a command that did not end. A command can also take the whole service with it."""
        self.api.close()
        try:
            self.api = lab.Api(timeout=8)
            self.api.call("/system/identity/print")
        except (OSError, lab.LabError, lab.ApiError):
            self.start()

    def stop(self):
        if self.api is not None:
            self.api.close()
        if self.boot is not None:
            self.boot.__exit__(None, None, None)
        self.api = self.boot = None


def record(tree, types, source, only=None):
    menus = {}
    for path, node in inventory.menus(tree):
        name = "/".join(path)
        if "print" not in node:
            continue
        if only and not any((name + "/").startswith(path.strip("/") + "/") for path in only):
            continue
        entry = menus[name] = {}
        try:
            entry["names"] = names_of(source.api, name)
            if inventory.skipped(name):
                entry.update(outline(source.api, name))
            elif "add" in node and not closed(name):
                found = Menu(source.api, name, node, types).record()
                if "orders" in found:
                    found["order"] = merge(found.pop("orders"))
                entry.update(found)
        except lab.ApiError as exc:
            entry["refused"] = str(exc).splitlines()[0]
        except (OSError, lab.LabError):
            # A command that never ends. Start a new session and move on.
            entry["refused"] = "no answer"
            print(f"{name}: no answer", file=sys.stderr, flush=True)
            source.again()
    return menus


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lab", type=Path, default=lab.LAB)
    parser.add_argument("--reference", default="7.24.8", help="the recorded reference version")
    parser.add_argument("--shift", type=int, default=0, help="add this to the lab's ports, to run beside a lab router")
    parser.add_argument("--only", action="append", help="record this menu and the ones under it again, and keep the rest. May be repeated")
    parser.add_argument("--views", action="store_true", help="record only the views of print, such as stats, and keep the rest")
    parser.add_argument("--order", action="store_true", help="record only the order of the menus in an export, and keep the rest")
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    console = json.loads((OUT / f"console-{args.reference}.json").read_text(encoding="utf-8"))

    lab.PORTS.update({name: (host + args.shift, guest) for name, (host, guest) in lab.PORTS.items()})
    file = args.out / f"shapes-{args.reference}.json"
    before = json.loads(file.read_text(encoding="utf-8")) if file.exists() else {"menus": {}}
    started, source = time.monotonic(), Source(args.lab)
    try:
        source.start()
        part = args.views or args.order
        menus = {} if part else record(console["tree"], console["types"], source, args.only)
        seen = {} if args.order else views(source, console["tree"], console["types"], args.only)
        exports = export_order(source, console["tree"], before["menus"]) if args.order else before.get("exports", [])
    except (lab.LabError, OSError) as exc:
        print("FAIL", exc, file=sys.stderr)
        return 1
    finally:
        source.stop()
    file.parent.mkdir(parents=True, exist_ok=True)
    keep = before["menus"] if args.only or part else {name: entry for name, entry in before["menus"].items() if name in menus and closed(name)}
    menus = {**keep, **{name: entry for name, entry in menus.items() if name not in keep or not closed(name)}}
    for name, entry in seen.items():
        menus.setdefault(name, {})["views"] = {word: look for word, look in entry.items() if look}
    file.write_text(json.dumps({"format": 1, "source": console["source"], "menus": menus, "exports": exports}, indent=0, sort_keys=True) + "\n")
    added = [name for name, entry in menus.items() if "row" in entry]
    refused = {name: entry["refused"] for name, entry in menus.items() if "refused" in entry}
    print(f"{len(menus)} menus, an item in {len(added)}, {len(refused)} refused, in {time.monotonic() - started:.0f}s -> {file}")
    for name, reason in refused.items():
        print(f"  {name}: {reason.splitlines()[0][:150]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
