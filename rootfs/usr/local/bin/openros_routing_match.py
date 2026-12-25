# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Find the interfaces that a routing template with interface lists or networks stands for.

FRR knows single interfaces only. The answer is saved with the row, so that a saved configuration can be read
without the interfaces being there. It is worked out again at every change and at every start of FRR.
"""
import ipaddress as ip
import json

from openros_ldp import BUILT_IN, DEVICE
import openros_routing_isis as isis
import openros_routing_multicast as multicast
import openros_routing_language as language
import openros_routing_policy as policy

# What is worked out here and saved with a row.
KEPT = {"matched", "listed", "link", "measured", "carried", *(key for held in policy.HELD.values() for key in held)}
MOST = 4096
ORIGINS = {"4": "static", "16": "dhcp", "248": "vpn"}
# Interfaces that a daemon of FRR makes for itself.
OWN = ("pimreg", "pim6reg")


def lists():
    """The names that stand for an interface list."""
    from openros_sections import _load
    return BUILT_IN | {row["name"] for row in _load()["tables"].get("interface/list", []) if row.get("name")}


def _links(run):
    """Every interface with its VRF."""
    links = json.loads(run(["ip", "-j", "-d", "address", "show"]))
    vrfs = {link["ifname"] for link in links if link.get("linkinfo", {}).get("info_kind") == "vrf"}
    for link in links:
        yield link, (link["ifname"] if link["ifname"] in vrfs else link["master"] if link.get("master") in vrfs else "default")


def snapshot(run):
    """Every interface with its VRF and its addresses."""
    return {link["ifname"]: (vrf, [ip.ip_address(info["local"]) for info in link.get("addr_info", []) if "local" in info])
            for link, vrf in _links(run)}


def connected(run):
    """The networks behind every interface. The far end of a point-to-point link is one, too."""
    return [(link["ifname"], vrf, ip.ip_network(f"{info.get('address', info['local'])}/{info['prefixlen']}", strict=False))
            for link, vrf in _links(run) for info in link.get("addr_info", []) if "local" in info]


def named(row):
    """The interfaces and interface lists that a row names. LDP has one in a row."""
    value = row.get("interfaces", row.get("interface"))
    return value.split(",") if value is not None else []


class Matcher:
    def __init__(self, groups, members, links):
        self.groups, self.members, self.links = groups, members, links

    def plain(self, row):
        names = named(row)
        return "networks" not in row and not self.groups & set(names) and names not in ([], [""])

    def find(self, row, vrf, taken, apart=("lo",)):
        """The interfaces of one row that no earlier row has. apart: those that a list does not bring."""
        found = []
        for name in named(row) or ["all"]:
            if name in self.groups:
                found += [dev for dev in sorted(self.members.get(name, ()))
                          if dev not in (vrf, *apart) and self.links.get(dev, (vrf,))[0] == vrf]
            elif DEVICE.fullmatch(name):
                found.append(name)
            elif not policy.GONE.fullmatch(name):
                raise ValueError("There is no interface or interface list with the name " + name)
        if "networks" in row:
            nets = [ip.ip_network(net) for net in row["networks"].split(",")]
            found = [dev for dev in found if any(address in net for address in self.links.get(dev, ("", ()))[1]
                                                 for net in nets if net.version == address.version)]
        return [dev for dev in dict.fromkeys(found) if dev not in taken]


    def loop(self):
        """The loopback interface, as long as it has no address that somebody could want to reach."""
        return () if any(not (address.is_loopback or address.is_link_local) for address in self.links.get("lo", ("", ()))[1]) else ("lo",)


def _domains(data):
    """The version and VRF of every row that holds interfaces, by table and ID."""
    result = {}
    instances = {row["name"]: row for row in data[policy.ROUTER]}
    areas = {row["name"]: instances.get(row["instance"], {}) for row in data[policy.AREA]}
    for row in data[policy.OSPF]:
        instance = areas.get(row["area"], {})
        result[policy.OSPF, row[".id"]] = instance.get("version", 2), instance.get("vrf", "default")
    instances = {row["name"]: row for row in data[policy.RIP_INSTANCE]}
    for row in data[policy.RIP]:
        instance = instances.get(row.get("instance"), {})
        result[policy.RIP, row[".id"]] = instance.get("afi", "ipv4"), instance.get("vrf", "default")
    instances = {row["name"]: row for row in data[multicast.INSTANCE]}
    for row in data[multicast.TEMPLATE]:
        instance = instances.get(row["instance"], {})
        result[multicast.TEMPLATE, row[".id"]] = instance.get("afi", "ipv4"), instance.get("vrf", "default")
    instances = {row["name"]: row for row in data[isis.INSTANCE]}
    for row in data[isis.TEMPLATE]:
        # isisd has an interface in one instance only.
        result[isis.TEMPLATE, row[".id"]] = "isis", instances.get(row["instance"], {}).get("vrf", "default")
    for path in (policy.BFD, multicast.GMP):
        for row in data[path]:
            result[path, row[".id"]] = row[".id"], row.get("vrf", "default")
    for row in data[policy.LDP_INTERFACE]:
        result[policy.LDP_INTERFACE, row[".id"]] = "ldp", "default"
    return result


def engineered(data):
    """The OSPF templates whose links the instance announces for traffic engineering, by ID."""
    chosen = {row["name"]: row["mpls-te-area"] for row in data[policy.ROUTER] if "mpls-te-area" in row and not row["disabled"]}
    areas = {row["name"] for row in data[policy.AREA] if chosen.get(row["instance"]) == row["area-id"]}
    return {row[".id"] for row in data[policy.OSPF] if row["area"] in areas and not row["disabled"] and not row.get("passive")
            and not any(key.startswith("te-") for key in row)}


def measure(data):
    """Add what /mpls/traffic-eng/interface says about the links that OSPF announces for traffic engineering."""
    chosen, links = engineered(data), {}
    if chosen:
        import openros_rsvp as rsvp
        links = {row["interface"]: [rsvp.rate(row["bandwidth"]), int(row["te-metric"]), int(row["resource-class"])]
                 for row in rsvp.DB.load()[rsvp.PORT] if not row["disabled"]}
    for row in data[policy.OSPF]:
        row.pop("measured", None)
        found = {name: links[name] for name in policy.Plan.devices(row) if name in links} if row[".id"] in chosen else {}
        if found:
            row["measured"] = json.dumps(found, sort_keys=True)


def fill(data, matcher):
    """Work out the interfaces of all rows. Rows that name single interfaces keep their short form."""
    domains, measured = _domains(data), engineered(data)
    # The ports of a pseudowire are no way to a label switching neighbor.
    wires = {name for row in data[policy.VPLS] for name in (row["name"], policy.vpls._peer(row))} if data[policy.LDP_INTERFACE] else ()
    for path in policy.MATCHED:
        kinds = {}
        for row in data[path]:
            row.pop("matched", None)
            if row["disabled"]:
                continue
            if path == policy.RIP and "networks" in row or path == policy.BFD and "interfaces" not in row:
                # Without interfaces, any other template has all of them.
                continue
            kinds.setdefault(domains[path, row[".id"]], []).append(row)
        for (kind, vrf), rows in kinds.items():
            single = path == policy.OSPF and kind == 2 and all(
                "networks" in row and "," not in row["networks"] and "interfaces" not in row
                and not policy.OSPF_TUNING & row.keys() and row[".id"] not in measured for row in rows)
            if single:
                continue
            taken = set()
            for row in rows:
                # OSPF and IS-IS announce the addresses of the loopback interface. The others have nothing to do there.
                found = matcher.find(row, vrf, taken, matcher.loop() if path in (policy.OSPF, isis.TEMPLATE) else
                                     ("lo", *(wires if path == policy.LDP_INTERFACE else ())))
                taken.update(found)
                if not matcher.plain(row) or found != named(row):
                    row["matched"] = ",".join(found)


def networks(name):
    """The networks in the firewall address lists of both families that have this name."""
    from openros_firewall import _load
    from openros_ipv6 import saved
    found = []
    for row in [*_load()["address-list"], *saved().get("ipv6/firewall/address-list", [])]:
        if row.get("list") != name or row.get("disabled"):
            continue
        first, _, last = str(row["address"]).partition("-")
        try:
            found += (ip.summarize_address_range(ip.ip_address(first), ip.ip_address(last)) if last
                      else [ip.ip_network(first, strict=False)])
        except ValueError:
            continue  # a host name
    found = [str(net) for net in sorted(set(found), key=lambda net: (net.version, net))]
    if len(found) > MOST:
        raise ValueError(f"The address list {name} has more than {MOST} networks")
    return found


def _chosen(row, key, templates, depth=0):
    """A setting of a BGP connection, or else of the last template that has it."""
    found = None
    for name in (row.get("templates") or row.get("template") or "").split(","):
        if name in templates and depth < 32:
            other = _chosen(templates[name], key, templates, depth + 1)
            found = found if other in (None, "") else other
    return found if row.get(key) in (None, "") else row[key]


def announce(data):
    """Work out the networks behind the address lists that a BGP connection, or another row, names."""
    templates = {row["name"]: row for row in data[policy.TEMPLATE]}
    for path, held in policy.HELD.items():
        for row in data[path]:
            for target, key in held.items():
                row.pop(target, None)
                name = _chosen(row, key, templates) if path == policy.BGP else row.get(key)
                if name:
                    row[target] = ",".join(networks(name))
    for row in data[policy.FILTER]:
        row.pop("listed", None)
        names = language.lists(row["rule"])
        if names:
            row["listed"] = json.dumps({name: networks(name) for name in names})


def carry(data, run):
    """Work out the networks of the routes that a protocol takes over from the kernel: static ones, and those of DHCP and
    VPN clients. The default route stays out, which the original announces with a setting of its own only."""
    templates = {row["name"]: row for row in data[policy.TEMPLATE]}
    vrfs = {row["name"]: row.get("vrf", "default") for row in data[policy.INSTANCE]}
    takers = []
    for path in policy.TAKERS:
        for row in data[path]:
            row.pop("carried", None)
            keys = ("l1-redistribute", "l2-redistribute") if path == isis.INSTANCE else ("redistribute",)
            values = [_chosen(row, key, templates) if path == policy.BGP else row.get(key) for key in keys]
            named = {source for value in values for source in (value or "").split(",")} & set(policy.CARRIED)
            versions = ({"ipv6": {6}, "ipv4": {4}}[row["afi"]] if path == policy.RIP_INSTANCE else
                        {6 if row["version"] == 3 else 4} if path == policy.ROUTER else {4} if path == policy.VPN else {4, 6})
            if named and not row["disabled"]:
                takers.append((row, vrfs.get(row.get("instance"), "default") if path == policy.BGP else row.get("vrf", "default"), named, versions))
    if not takers:
        return
    links = json.loads(run(["ip", "-j", "-d", "link", "show", "type", "vrf"])) if any(vrf != "default" for _, vrf, *_ in takers) else []
    tables = {"default": "254", **{link["ifname"]: str(link["linkinfo"]["info_data"]["table"]) for link in links}}
    found = {}
    for version in sorted({version for *_, versions in takers for version in versions}):
        for route in json.loads(run(["ip", "-j", "-N", f"-{version}", "route", "show", "table", "all"])):
            source = ORIGINS.get(str(route.get("protocol")))
            if source and route.get("dst", "default") != "default":
                table = str(route.get("table", "254"))
                found.setdefault(("254" if table == "main" else table, version, source), set()).add(ip.ip_network(route["dst"]))
    for row, vrf, named, versions in takers:
        kept = {}
        for source in named:
            nets = [str(net) for version in sorted(versions) for net in sorted(found.get((tables.get(vrf), version, source), ()))]
            if len(nets) > MOST:
                raise ValueError(f"FRR takes up to {MOST} {source} routes here")
            if nets:
                kept[source] = nets
        if kept:
            row["carried"] = json.dumps(kept, sort_keys=True)


def reach(data, run):
    """Find the interface to every BGP peer on a connected network, when BFD settings depend on interfaces."""
    for row in data[policy.BGP]:
        row.pop("link", None)
    if not any("interfaces" in row and not row["disabled"] and not policy.explicit_peer(row) for row in data[policy.BFD]):
        return
    templates = {row["name"]: row for row in data[policy.TEMPLATE]}
    vrfs = {row["name"]: row.get("vrf", "default") for row in data[policy.INSTANCE]}
    rows = [row for row in data[policy.BGP] if not row["disabled"] and "interface" not in row
            and _chosen(row, "use-bfd", templates)]
    links = connected(run) if rows else []
    for row in rows:
        peer, vrf = ip.ip_address(row["remote-address"]), vrfs.get(row.get("instance"), "default")
        near = [(net.prefixlen, dev) for dev, master, net in links if master == vrf and net.version == peer.version and peer in net]
        if near:
            row["link"] = max(near)[1]


def settle(data, run):
    """fill() with what the router has now. Nothing is looked up as long as no row needs it."""
    announce(data)
    carry(data, run)
    if not any(data[path] for path in policy.MATCHED):
        return reach(data, run)
    from openros_firewall_rules import members
    groups = lists()
    used = {name for path in policy.MATCHED for row in data[path] if not row["disabled"]
            for name in (named(row) or ([] if path == policy.BFD else ["all"]))}
    located = used & groups or any("networks" in row for row in data[policy.OSPF])
    found = members(sorted(used & groups))
    if found:
        # Devices that come with the drivers of the kernel are no interfaces of the router until somebody makes one.
        from openros_interfaces import FALLBACK
        from openros_network import load
        idle = FALLBACK - load()["links"].keys()
        found = {name: {dev for dev in set(devices) - idle if not dev.startswith(OWN)} for name, devices in found.items()}
    fill(data, Matcher(groups, found, snapshot(run) if located else {}))
    measure(data)
    reach(data, run)
