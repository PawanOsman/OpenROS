# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Scoped Quick Set ownership of native links, addresses, DHCP, queues and firewall rules.

The caller holds the WiFi and network locks. A private undo journal covers the
interval between saving the first native store and committing the ownership map.
No saved record contains shell fragments, nft syntax, or arbitrary restore paths.
"""
from contextlib import contextmanager, ExitStack
from copy import deepcopy
import fcntl
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import socket
import stat

import openros_dhcp as dhcp
import openros_dhcp_client as clients
import openros_firewall as firewall
import openros_gateway as igd
import openros_network as net
import openros_storage as storage
import openros_wifi_ports as ports

ROOT = "quick-set"
LTE = "quick-set/lte"
CAP = "quick-set/cap"
CPE = "quick-set/cpe"
AD = "quick-set/w60g"
MOBILE = {LTE, LTE + "-ap", LTE + "-ap-dual", LTE + "-mesh"}
UPNP = {*MOBILE, ROOT + "/home-ap", ROOT + "/home-ap-dual", ROOT + "/home-mesh"}
BRIDGED = {CAP, ROOT + "/ptp-bridge-ap", ROOT + "/ptp-bridge-cpe"}
PROFILES = {ROOT, CPE, AD, *BRIDGED, *MOBILE, ROOT + "/home-ap", ROOT + "/home-ap-dual",
            ROOT + "/home-mesh", ROOT + "/wisp-ap"}
NET = Path("/sys/class/net")
IDENTITY = net.STATE.with_name("config.json")
WIFI = net.STATE.with_name("wifi.json")
JOURNAL = net.STATE.with_name(".quick-rollback")
STORES = {"network": net.STATE, "wifi": WIFI, "firewall": firewall.STATE, "config": IDENTITY,
          "capsman": net.STATE.with_name("capsman.json"), "gateway": igd.DB.path}
PRIVATE = tuple(map(ip.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
LAN = "lan-ports ?bridge-all-lan-ports !lan-mac-address !gateway-status"
ROUTE = (" netmask ?dhcp-server dhcp-server-range dns-servers ?nat ?firewall-router "
         "!wan-ip-address !wan-status !default-gateway !dhcp-server-name")
UPLINK = " port wan-mode wan-address wan-gateway #wan-distance"
TRIGGERS = {"lan-ports", "bridge-all-lan-ports", "ip-address", "lan-address", "netmask", "dhcp-server",
            "dhcp-server-range", "dns-servers", "nat", "firewall-router", "port", "wan-mode",
            "wan-address", "wan-gateway", "wan-distance", "upload", "download", "limit-download-speed", "upnp"}


def fields(path):
    result = LAN
    if path == CAP:
        return result
    result += " router-identity"
    if path not in MOBILE:
        result += " ip-address"
    if path not in BRIDGED:
        result += ROUTE
        if path in UPNP:
            result += " ?upnp !upnp-running !upnp-status"
        if path in MOBILE:
            result += " lan-address"
        else:
            result += UPLINK
        if path == CPE:
            result += " upload download !wlan-mac-address"
        elif path not in (AD, LTE):
            result += " limit-download-speed"
    else:
        result += " netmask"
    return result


def _nic(name):
    if not isinstance(name, str):
        raise ValueError("Choose an interface")
    return ports._device(name)


def _text(dev, key):
    return ports._text(NET / _nic(dev) / key)


def _link(dev):
    rows = json.loads(net.command("ip", "-j", "address", "show", "dev", _nic(dev)))
    if len(rows) != 1 or rows[0].get("ifname") != dev:
        raise ValueError("Unknown or ambiguous interface")
    return rows[0]


def _v4(value, *, private=False):
    if not isinstance(value, str) or "/" not in value:
        raise ValueError("Specify an IPv4 address with a prefix length or netmask")
    addr = ip.IPv4Interface(value)
    n = addr.network
    if (not 1 <= n.prefixlen <= 30 or addr.ip in (n.network_address, n.broadcast_address)
            or addr.ip.is_multicast or addr.ip.is_loopback or addr.ip.is_link_local or addr.ip.is_reserved
            or int(addr.ip) >> 24 == 0 or private and not any(n.subnet_of(block) for block in PRIVATE)):
        raise ValueError("Use a usable private LAN or unicast WAN IPv4 address, with a prefix up to /30")
    return addr


def _pool(addr, scope):
    network = addr.network
    if not scope:
        low, high = network.network_address + 1, network.broadcast_address - 1
        if int(high) - int(addr.ip) >= int(addr.ip) - int(low):
            low = addr.ip + 1
        else:
            high = addr.ip - 1
        high = min(high, ip.IPv4Address(int(low) + 253))
    else:
        low, high = map(ip.IPv4Address, net.valid_range(scope).split(","))
    if (low not in network or high not in network or low == network.network_address
            or high == network.broadcast_address or low <= addr.ip <= high or int(high)-int(low) >= 4096):
        raise ValueError("Choose up to 4096 LAN hosts excluding the router, network and broadcast addresses")
    return f"{low},{high}"


def _rate(value):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,8}[kKmMgG]?", value):
        raise ValueError("Use a positive rate in bits/s with optional k, M or G")
    net.rate(value)
    return value


def _token(value):
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{16}", value):
        raise ValueError("Invalid Quick Set owner token")
    return value


def _check_plan(path, plan):
    expected = {"token", "bridge", "created", "members", "all", "address", "pool", "dns", "wan",
                "nat", "firewall", "first-rule", "rate"}
    if not isinstance(plan, dict) or set(plan) - {"upnp"} != expected or path not in PROFILES:
        raise ValueError("Invalid Quick Set network record")
    _token(plan["token"])
    bridge = _nic(plan["bridge"])
    if (any(type(plan[key]) is not bool for key in ("created", "all", "nat", "firewall"))
            or type(plan["first-rule"]) is not int or not 1 <= plan["first-rule"] < 0x100000000
            or not isinstance(plan["members"], list) or len(plan["members"]) > 32
            or any(not isinstance(plan[key], str) for key in ("address", "pool", "dns", "rate"))):
        raise ValueError("Invalid Quick Set network properties")
    names = {bridge}
    for entry in plan["members"]:
        if (not isinstance(entry, dict) or set(entry) != {"dev", "mac", "up"} or type(entry["up"]) is not bool
                or _nic(entry["dev"]) in names or ports.profiles._station(entry["mac"]) != entry["mac"]):
            raise ValueError("Invalid Quick Set bridge port ownership")
        names.add(entry["dev"])
    lan = _v4(plan["address"], private=True) if plan["address"] else None
    if plan["pool"] and (not lan or _pool(lan, plan["pool"]) != plan["pool"]):
        raise ValueError("Invalid Quick Set DHCP range")
    if plan["dns"] and (not plan["pool"] or net.ips(plan["dns"]) != plan["dns"]):
        raise ValueError("Supply DNS addresses with an enabled DHCP server")
    if plan["rate"]:
        pair = plan["rate"].split("/")
        if not plan["created"] or len(pair) != (2 if path == CPE else 1) or path in (LTE, AD):
            raise ValueError("Rate limits need a new dedicated bridge")
        for limit in pair:
            _rate(limit)
    wan = plan["wan"]
    if (not isinstance(wan, dict) or set(wan) != {"dev", "mac", "mode", "address", "gateway", "distance", "up"}
            or type(wan["up"]) is not bool or type(wan["distance"]) is not int or not 1 <= wan["distance"] <= 255
            or any(not isinstance(wan[key], str) for key in ("dev", "mac", "mode", "address", "gateway"))
            or wan["mode"] not in ("none", "existing", "dhcp", "static", "mobile")):
        raise ValueError("Invalid Quick Set WAN ownership")
    if wan["dev"]:
        if _nic(wan["dev"]) in names or wan["mode"] == "none" or not lan or path in BRIDGED:
            raise ValueError("Choose a WAN distinct from the LAN, and specify a LAN address")
        if (wan["mode"] == "mobile") != (path in MOBILE):
            raise ValueError("Cellular profiles must use the selected modem")
        if wan["mode"] != "mobile":
            if ports.profiles._station(wan["mac"]) != wan["mac"]:
                raise ValueError("Invalid Quick Set WAN hardware address")
        elif wan["mac"]:
            raise ValueError("Mobile device ownership belongs to the LTE provider")
    elif (wan["mode"] != "none" or wan["mac"] or plan["nat"] or plan["firewall"]):
        raise ValueError("NAT and WAN policy require an uplink")
    if wan["mode"] == "static":
        uplink = _v4(wan["address"])
        next_hop = ip.IPv4Address(wan["gateway"])
        if (uplink.network.overlaps(lan.network) or next_hop not in uplink.network
                or next_hop in (uplink.ip, uplink.network.network_address, uplink.network.broadcast_address)):
            raise ValueError("Choose a separate WAN subnet and a usable gateway on it")
    elif wan["address"] or wan["gateway"]:
        raise ValueError("WAN address and gateway apply to static WANs only")
    if path in BRIDGED and (plan["pool"] or plan["rate"]):
        raise ValueError("Layer 2 presets do not serve DHCP or shape traffic")
    if path == CAP and (plan["created"] or plan["address"] or not plan["members"]):
        raise ValueError("A CAP joins existing LAN infrastructure only")
    if "upnp" in plan:
        if (plan["upnp"] is not True or path not in UPNP or not plan["nat"] or not plan["created"]
                or not lan or not 24 <= lan.network.prefixlen <= 30):
            raise ValueError("UPnP requires NAT, an uplink and a new dedicated private LAN from /24 to /30")
        if plan["firewall"]:
            raise ValueError("The Quick Set WAN filter blocks inbound mappings. Configure a custom firewall first")


def validate(data):
    plans = data.get("gateways", {})
    if not isinstance(plans, dict) or plans.keys() - PROFILES:
        raise ValueError("Invalid Quick Set gateway table")
    tokens, bridges, members, uplinks = set(), set(), set(), set()
    for path, plan in plans.items():
        _check_plan(path, plan)
        if path not in (ROOT, LTE, CAP):
            owner = data.get("quick", {}).get(path, {})
            if owner.get("token") != plan["token"]:
                raise ValueError("Quick Set network has lost its radio assignment")
            prefix = "qs-" + plan["token"]
            station = next((r for r in data.get("ports", {}).get(ports.CONNECT, [])
                            if r.get("security-profile") == prefix), None)
            if station and (station.get("mode", "station") in ("station", "w60g-station") and plan["wan"]["dev"]):
                if station.get("bridge") or plan["wan"]["dev"] != station["interface"]:
                    raise ValueError("Quick Set station no longer matches the uplink")
            elif station:
                if station.get("bridge") != plan["bridge"]:
                    raise ValueError("Quick Set wireless endpoint no longer matches its bridge")
            elif not any(d["name"] == prefix and d.get("bridge") == plan["bridge"] for d in data["datapath"]):
                raise ValueError("Quick Set datapath no longer matches its bridge")
        if plan["token"] in tokens or plan["bridge"] in bridges:
            raise ValueError("Duplicate Quick Set owner or bridge")
        tokens.add(plan["token"])
        bridges.add(plan["bridge"])
        names = {entry["dev"] for entry in plan["members"]}
        if members & names:
            raise ValueError("Duplicate Quick Set bridge port")
        members.update(names)
        if plan["wan"]["dev"]:
            if plan["wan"]["dev"] in uplinks:
                raise ValueError("Use an independent uplink for each managed gateway")
            uplinks.add(plan["wan"]["dev"])
    if (members & bridges or members & uplinks or bridges & uplinks):
        raise ValueError("Quick Set LAN and WAN assignments conflict")
    if sum(bool(p.get("upnp")) for p in plans.values()) > 1:
        raise ValueError("Only one Quick Set gateway can manage UPnP")


def _addresses(c):
    known = {ip.IPv4Interface(addr).network for _,addr in c["addresses"] if ":" not in addr}
    for link in json.loads(net.command("ip", "-j", "-4", "address", "show")):
        for addr in link.get("addr_info", []):
            if addr.get("family") == "inet":
                known.add(ip.IPv4Interface(f"{addr['local']}/{addr['prefixlen']}").network)
    return known


def _vacant(c, dev, *, station=False):
    from openros_fabric import owns as fabric
    from openros_lines import owns as lines
    from openros_pppoe import owns as pppoe
    path = NET / _nic(dev)
    if (not path.exists() or _text(dev, "type") != "1" or (path / "master").exists()
            or (path / "bridge").exists() or any(path.glob("upper_*"))
            or dev in c["settings"] or dev in c["links"] or dev in c["ports"]
            or dev in c["servers"] or dev in c["dhcp"] or dev in c["queues"]
            or dev in c["dhcp-clients"] or any(name == dev for name, _ in c["addresses"])
            or any(route.get("interface") == dev for route in c["routes"])
            or clients._pidfile(dev).exists() or clients._session(dev).exists()
            or pppoe(dev) or lines(dev) or fabric(dev) or ports.reserved(dev)):
        raise ValueError("Use a dedicated port without addresses, upper devices or other service assignments")
    if not station and (not (path / "device").exists() or (path / "phy80211").exists()
                        or (path / "device/driver").resolve().name == "cdc_mbim" or (path / "physfn").exists()
                        or _text(dev, "phys_switch_id")):
        raise ValueError("Use a dedicated software-managed physical Ethernet port")
    link = _link(dev)
    if any(a.get("scope") != "link" for a in link.get("addr_info", [])):
        raise ValueError("The selected port is already addressed")
    return {"dev": dev, "mac": ports.profiles._station(_text(dev, "address")), "up": "UP" in link["flags"]}


def _members(c, data, attrs, excluded):
    all_ports = attrs.get("bridge-all-lan-ports", False)
    requested = attrs.get("lan-ports", "")
    if requested and all_ports:
        raise ValueError("Select an explicit list of LAN ports or all available ports")
    for rows in data.get("ports", {}).values():
        excluded.update(r["interface"] for r in rows)
    excluded.update(r["name"] for r in data.get("interfaces", []))
    if all_ports:
        names = sorted(p.name for p in NET.iterdir() if (p / "device").exists())
    else:
        names = [s.strip() for s in requested.split(",")] if requested else []
    result = []
    for dev in names:
        if dev in excluded or all_ports and clients._automatic(c, dev):
            if all_ports:
                continue
            raise ValueError("A LAN member is assigned to another role")
        try:
            result.append(_vacant(c, dev))
        except (OSError, ValueError):
            if not all_ports:
                raise
    if all_ports and not result:
        raise ValueError("There are no free wired LAN ports")
    if result:
        from openros_switching import check_detach
        check_detach({entry["dev"] for entry in result}, port_only=True)
    return result


def prepare(path, attrs, token):
    """Resolve the LAN name before radio profiles are generated."""
    if path in (CPE, ROOT + "/wisp-ap") and attrs.get("mode", "bridge") not in ("router", "bridge"):
        raise ValueError("Choose bridge or router mode")
    if path == CPE and attrs.get("bridge") and "mode" not in attrs and not TRIGGERS & attrs.keys():
        attrs["mode"] = "bridge"
    if path not in (ROOT, LTE) and attrs.get("mode") != "router" and not (TRIGGERS & attrs.keys()):
        return False
    if "bridge" not in attrs:
        attrs["bridge"] = "qs-" + token[:10]
    _nic(attrs["bridge"])
    return True


def _build(path, attrs, token, data, c, rules, mobile):
    bridge = _nic(attrs["bridge"])
    created = bridge not in c["links"]
    if path == CAP and created:
        raise ValueError("Choose an existing managed bridge matching the controller configuration")
    if created and (NET / bridge).exists():
        raise ValueError("Choose an unused name or an existing OpenROS bridge")
    if not created:
        if (c["links"][bridge].get("kind") != "bridge" or c["links"][bridge].get("disabled")
                or _text(bridge, "bridge/vlan_filtering") != "0" or (NET / bridge / "master").exists()):
            raise ValueError("Choose an enabled managed bridge without VLAN filtering")
    addr = attrs.get("lan-address" if path in MOBILE else "ip-address", "")
    if addr:
        if "/" in addr and "netmask" in attrs:
            raise ValueError("Use either CIDR or a separate netmask")
        lan = _v4(addr if "/" in addr else addr + "/" + attrs.get("netmask", "24"), private=True)
        if any(lan.network.overlaps(other) for other in _addresses(c)):
            raise ValueError("The requested LAN subnet overlaps an existing network")
        if (bridge in c["dhcp"] or bridge in c["servers"] or any(dev == bridge for dev, _ in c["addresses"])
                or not created and any(a.get("scope") != "link" for a in _link(bridge).get("addr_info", []))):
            raise ValueError("Choose an unnumbered LAN bridge without DHCP assignments")
    elif "netmask" in attrs or attrs.get("dhcp-server") or path in (ROOT, LTE) and attrs.get("mode") != "bridge":
        raise ValueError("Specify the LAN address")
    else:
        lan = None
    scope = attrs.get("dhcp-server-range", "")
    if scope and not attrs.get("dhcp-server"):
        raise ValueError("Enable DHCP to use an address range")
    station = path == CPE or path == AD and attrs.get("mode") == "station"
    if path == CPE and attrs.get("mode") == "bridge":
        station = False
    port = "" if path == CAP else mobile or attrs.get("port", "")
    if station and lan:
        if port and port != attrs["interface"]:
            raise ValueError("A station preset uses its wireless interface as WAN")
        port = attrs["interface"]
    if station and not lan:
        raise ValueError("Specify a LAN address for a routed station")
    if path in (ROOT, CPE, ROOT + "/wisp-ap"):
        mode = attrs.get("mode", "router" if port else "bridge")
        if mode not in ("bridge", "router") or (mode == "router") != bool(port):
            raise ValueError("Use router mode with one WAN or bridge mode without a WAN")
        if mode == "bridge" and attrs.get("dhcp-server"):
            raise ValueError("Choose router mode for DHCP")
    if not port and "wan-mode" in attrs:
        raise ValueError("Specify the WAN port")
    wan = {"dev": port, "mode": "mobile" if mobile else attrs.get("wan-mode", "dhcp" if station else
           "existing" if port else "none"), "address": attrs.get("wan-address", ""),
           "gateway": attrs.get("wan-gateway", ""), "distance": attrs.get("wan-distance", 100),
           "mac": "", "up": False}
    if port and not mobile:
        _nic(port)
        if wan["mode"] == "existing":
            if station or not (NET / port).exists() or (NET / port / "master").exists():
                raise ValueError("Choose an existing independent uplink or configure a dedicated WAN")
            wan["mac"] = ports.profiles._station(_text(port, "address"))
        elif wan["mode"] in ("dhcp", "static"):
            wan.update(_vacant(c, port, station=station))
            from openros_switching import check_detach
            check_detach({port}, port_only=True)
            if wan["mode"] == "static":
                from openros_mpls import check_route
                check_route(ip.IPv4Network("0.0.0.0/0"))
                block = _v4(wan["address"]).network
                if any(block.overlaps(other) for other in _addresses(c)):
                    raise ValueError("The static WAN subnet overlaps an existing network")
                if (any(r["dst-address"] == "0.0.0.0/0" for r in c["routes"])
                        or any(not r["disabled"] and r["add-default-route"] for r in clients.configured(c))
                        or json.loads(net.command("ip", "-j", "-4", "route", "show", "default"))):
                    raise ValueError("Static Quick Set will not replace an existing default route")
        else:
            raise ValueError("Choose an existing, static or DHCP WAN")
    if "wan-distance" in attrs and wan["mode"] != "dhcp":
        raise ValueError("WAN distance applies to the DHCP client")
    members = _members(c, data, attrs, {bridge, port})
    if not members and (path == CAP or created and (path in (ROOT, LTE) or station)):
        raise ValueError("Choose LAN ports for the bridge")
    rate = ""
    if "upload" in attrs or "download" in attrs:
        # The LAN bridge transmits downloads and receives uploads.
        rate = _rate(attrs.get("download")) + "/" + _rate(attrs.get("upload"))
    elif attrs.get("limit-download-speed"):
        rate = _rate(attrs["limit-download-speed"])
    plan = {"token": token, "bridge": bridge, "created": created, "members": members,
            "all": attrs.get("bridge-all-lan-ports", False), "address": str(lan) if lan else "",
            "pool": _pool(lan, scope) if attrs.get("dhcp-server") else "", "dns": attrs.get("dns-servers", ""),
            "wan": wan, "nat": attrs.get("nat", False), "firewall": attrs.get("firewall-router", False),
            "first-rule": rules["next_id"], "rate": rate}
    if attrs.get("upnp"):
        plan["upnp"] = attrs["upnp"]
    _check_plan(path, plan)
    return plan


def _changes(plan):
    """Reconstruct only the records this owner is allowed to add or remove."""
    bridge = plan["bridge"]
    label = "qs-" + plan["token"]
    if plan["created"]:
        yield "links", bridge, {"name": bridge, "kind": "bridge", "disabled": False, "quick-owner": plan["token"]}
    for member in plan["members"]:
        yield "ports", member["dev"], bridge
        yield "settings", member["dev"], {"disabled": "no"}
    if plan["address"]:
        yield "addresses", None, [bridge, plan["address"]]
    if plan["pool"]:
        lan = ip.IPv4Interface(plan["address"])
        network = {"address": str(lan.network), "gateway": str(lan.ip)}
        if plan["dns"]:
            network["dns"] = plan["dns"]
        yield "pools", label, plan["pool"]
        yield "networks", str(lan.network), network
        yield "servers", bridge, {"interface": bridge, "address-pool": label, "name": label,
                                  "lease-time": "12h", "disabled": False, "comment": label}
    wan = plan["wan"]
    dev = wan["dev"]
    if wan["mode"] == "dhcp":
        yield "dhcp", dev, True
        yield "dhcp-clients", dev, {**clients.DEFAULTS, "name": label, "interface": dev,
                                    "default-route-distance": wan["distance"], "comment": label}
    elif wan["mode"] == "static":
        yield "settings", dev, {"disabled": "no"}
        yield "addresses", None, [dev, wan["address"]]
        yield "routes", None, {"dst-address": "0.0.0.0/0", "interface": dev, "gateway": wan["gateway"]}
    if plan["rate"]:
        rate = plan["rate"]
        queue = {"name": label, "target": bridge, "max-limit": rate}
        if "/" not in rate:
            queue.update({"max-limit": rate + "/" + rate, "download-only": True})
        yield "queues", bridge, queue


def _rules(plan):
    wan, lan = plan["wan"]["dev"], plan["bridge"]
    label = "qs-" + plan["token"]
    rules = []
    if plan["firewall"]:
        # Append narrowly scoped restrictions after administrator rules. The
        # native chains have accept policies. Do not open management services.
        if plan["wan"]["mode"] in ("existing", "dhcp"):
            rules.append({"chain": "input", "action": "accept", "in-interface": wan,
                          "protocol": "udp", "src-port": "67", "dst-port": "68"})
        rules.extend([
            {"chain": "input", "action": "drop", "in-interface": wan, "connection-state": "new,invalid,untracked"},
            {"chain": "forward", "action": "drop", "in-interface": wan, "out-interface": lan,
             "connection-state": "new,invalid,untracked"},
            {"chain": "forward", "action": "drop", "in-interface": lan, "connection-state": "invalid"},
        ])
        # This is an IPv4 preset. In particular, leave IPv6 ND untouched.
        for rule in rules:
            rule["src-address"] = "0.0.0.0/0"
    if plan["nat"]:
        rules.append({"chain": "srcnat", "action": "masquerade", "in-interface": lan, "out-interface": wan,
                      "src-address": str(ip.IPv4Interface(plan["address"]).network)})
    return [{".id": "*" + format(plan["first-rule"]+i, "X"), "comment": label, **rule}
            for i,rule in enumerate(rules)]


def _owns(plan, c, rules):
    for key, name, row in _changes(plan):
        if (c[key].get(name) != row if name is not None else c[key].count(row) != 1):
            return False
    ids = {r[".id"] for r in _rules(plan)}
    return [r for r in rules["rules"] if r[".id"] in ids] == _rules(plan)


def _project(plan, c, rules, enable):
    if enable and plan["pool"]:
        first, last = map(ip.IPv4Address, plan["pool"].split(","))
        for value in c["pools"].values():
            if any(a <= last and b >= first for a, b in net.pool_ranges(value)):
                raise ValueError("Quick Set DHCP pool overlaps an existing pool")
        lan = ip.IPv4Interface(plan["address"]).network
        if any(lan.overlaps(ip.IPv4Network(network)) for network in c["networks"]):
            raise ValueError("DHCP network already configured for this subnet")
    if not enable and not _owns(plan, c, rules):
        raise ValueError("Quick Set resources were modified separately. Restore the generated records first")
    if not enable:
        # Preflight before a hostapd stop or billable bearer disconnect.
        dev = plan["bridge"]
        if (not (NET / dev / "bridge").is_dir()
                or plan["created"] and _text(dev, "ifalias") != "openros-qs-" + plan["token"]
                or any(not _member(r["dev"], dev) or _text(r["dev"], "address").lower() != r["mac"]
                       for r in plan["members"])):
            raise ValueError("The Quick Set bridge or a LAN port has changed")
        affected = {r["dev"] for r in plan["members"]}
        wan = plan["wan"]
        if wan["mode"] in ("dhcp", "static"):
            if _text(wan["dev"], "address").lower() != wan["mac"]:
                raise ValueError("The assigned WAN port has changed")
            affected.add(wan["dev"])
        if affected:
            from openros_switching import check_detach
            check_detach(affected, port_only=True)
    for key, name, row in _changes(plan):
        if name is None:
            if enable:
                if row in c[key]:
                    raise ValueError("Address or route already exists")
                c[key].append(row)
            else:
                c[key].remove(row)
        elif enable:
            if name in c[key]:
                raise ValueError("Quick Set would replace an existing " + key + " record")
            c[key][name] = row
        else:
            del c[key][name]
    if len(c["servers"]) > 128 or len(c["networks"]) > 512 or len(c["dhcp"]) > 256:
        raise ValueError("DHCP table capacity exceeded")
    for rule in _rules(plan):
        firewall._expression(rule)
        if enable:
            rules["rules"].append(rule)
            rules["next_id"] += 1
        else:
            rules["rules"].remove(rule)
    if not enable:
        label = "qs-" + plan["token"]
        if (any(r.get("server") == label for r in c["leases"].values())
                or any(r.get("address-pool") == label for r in c["servers"].values())):
            raise ValueError("Remove dependent leases or servers before removing this DHCP pool")
        if plan["created"]:
            bridge = plan["bridge"]
            if (bridge in c["ports"].values() or any(d == bridge for d,_ in c["addresses"])
                    or any(d.get("link") == bridge for d in c["links"].values())
                    or any(r.get("interface") == bridge for r in c["routes"])
                    or any(bridge in c[k] for k in ("servers", "settings", "dhcp", "queues"))
                    or any(bridge in (r.get("in-interface"), r.get("out-interface")) for r in rules["rules"])):
                raise ValueError("Remove additional references to the Quick Set bridge first")
            from openros_switching import check_detach
            check_detach({bridge})
    clients.configured(c)
    dhcp.configuration(c)


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _json(path):
    try:
        return json.loads(storage._read(path, 16 << 20))
    except FileNotFoundError:
        return None


def recover():
    """Called before native network replay, prior to any service attaching ports."""
    if not JOURNAL.exists():
        return
    info = JOURNAL.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("Unsafe Quick Set recovery file")
    doc = json.loads(storage._read(JOURNAL, 64 << 20))
    if not isinstance(doc, dict) or doc.keys() - STORES.keys():
        raise ValueError("Unknown Quick Set recovery store")
    pending = {}
    for key, pair in doc.items():
        path = STORES[key]
        if not isinstance(pair, list) or len(pair) != 2 or not isinstance(pair[0], (dict, type(None))):
            raise ValueError("Invalid Quick Set rollback data")
        current = _json(path)
        if current != pair[0]:
            if _digest(current) != pair[1]:
                raise ValueError("Quick Set recovery found a conflicting " + key + " edit")
            pending[path] = pair[0]
    for path, old in pending.items():
        if old is None:
            path.unlink(missing_ok=True)
        else:
            net.atomic(path, json.dumps(old, indent=2) + "\n")
    JOURNAL.unlink()
    storage._flush(JOURNAL.parent)


def guard_replay(c):
    """Skip only assignments that would use a replaced physical endpoint."""
    data = _json(WIFI) or {}
    validate(data)
    for path, plan in data.get("gateways", {}).items():
        for row in plan["members"]:
            dev = row["dev"]
            if _text(dev, "address").lower() != row["mac"]:
                if c["ports"].get(dev) == plan["bridge"]:
                    c["ports"].pop(dev)
                    c["settings"].pop(dev, None)
                    c["dhcp"].setdefault(dev, False)
        wan = plan["wan"]
        dev = wan["dev"]
        if wan["mode"] not in ("dhcp", "static") or _text(dev, "address").lower() == wan["mac"]:
            continue
        # Do not activate the implicit first WAN client on the replacement.
        c["dhcp"][dev] = False
        for key, name, value in _changes(plan):
            if name == dev and key != "dhcp" and c[key].get(name) == value:
                c[key].pop(name)
            elif key == "addresses" and value[0] == dev and value in c[key]:
                c[key].remove(value)
            elif key == "routes" and value in c[key]:
                c[key].remove(value)


def _hostname(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", value):
        raise ValueError("Use a router identity of 1–63 letters, digits, underscores, dots or hyphens")
    return value


def _set_identity(value):
    net.command("hostname", _hostname(value))
    Path("/etc/hostname").write_text(value + "\n")


def _member(dev, bridge):
    path = NET / _nic(dev) / "master"
    return path.is_symlink() and path.resolve() == (NET / _nic(bridge)).resolve()


def _set_port(entry, bridge, attach):
    dev = entry["dev"]
    if _text(dev, "address").lower() != entry["mac"]:
        raise ValueError("Bridge port identity changed")
    if attach:
        if (NET / dev / "master").exists():
            raise ValueError("LAN port already attached")
        net.command("ip", "link", "set", "dev", dev, "master", bridge)
        try:
            net.command("ip", "link", "set", "dev", dev, "up")
        except Exception:
            net.command("ip", "link", "set", "dev", dev, "nomaster")
            raise
    else:
        if not _member(dev, bridge):
            raise ValueError("LAN port membership changed")
        net.command("ip", "link", "set", "dev", dev, "nomaster")
        if not entry["up"]:
            try:
                net.command("ip", "link", "set", "dev", dev, "down")
            except Exception:
                net.command("ip", "link", "set", "dev", dev, "master", bridge)
                raise


def _activate(plan, cfg, fw, before, old_rules, undo):
    dev = plan["bridge"]
    wan = plan["wan"]
    if fw != old_rules:
        firewall._commit(fw, old_rules)
        undo.append((firewall._apply, (old_rules,)))
    if plan["created"]:
        _bridge(plan, True)
        undo.append((_bridge, (plan, False)))
    if plan["address"]:
        _address(dev, plan["address"], True)
        undo.append((_address, (dev, plan["address"], False)))
    if plan["rate"]:
        _shape(cfg, plan)
    if wan["mode"] == "static":
        if not wan["up"]:
            _up(wan, True)
            undo.append((_up, (wan, False)))
        _address(wan["dev"], wan["address"], True)
        undo.append((_address, (wan["dev"], wan["address"], False)))
        _route(wan, True)
        undo.append((_route, (wan, False)))
    elif wan["mode"] == "dhcp" and not wan["up"]:
        undo.append((_up, (wan, False)))
    # The AP provider checks the native bridge record before attachment.
    _save(net.STATE, cfg)
    if plan["pool"]:
        undo.append((net.restart_dns, (before,)))
        net.restart_dns(cfg)
    for row in plan["members"]:
        _set_port(row, dev, True)
        undo.append((_set_port, (row, dev, False)))


def _restore_bridge(cfg, plan):
    _bridge(plan, True)
    if plan["rate"]:
        _shape(cfg, plan)


def _deactivate(plan, cfg, fw, before, old_rules, undo):
    dev = plan["bridge"]
    wan = plan["wan"]
    if plan["created"] and _text(dev, "ifalias") != "openros-qs-" + plan["token"]:
        raise ValueError("Quick Set bridge ownership changed")
    if wan["mode"] in ("dhcp", "static") and _text(wan["dev"], "address").lower() != wan["mac"]:
        raise ValueError("WAN identity changed. Refusing to tear down a different device")
    if wan["mode"] == "dhcp":
        undo.append((_start_client, (before, wan["dev"])))
        clients.activate(cfg, wan["dev"], False)
    elif wan["mode"] == "static":
        _route(wan, False)
        undo.append((_route, (wan, True)))
        _address(wan["dev"], wan["address"], False)
        undo.append((_address, (wan["dev"], wan["address"], True)))
    if wan["mode"] in ("static", "dhcp") and not wan["up"]:
        _up(wan, False)
        undo.append((_up, (wan, True)))
    if plan["pool"]:
        undo.append((net.restart_dns, (before,)))
        net.restart_dns(cfg)
    for row in reversed(plan["members"]):
        _set_port(row, dev, False)
        undo.append((_set_port, (row, dev, True)))
    if plan["address"]:
        _address(dev, plan["address"], False)
        undo.append((_address, (dev, plan["address"], True)))
    if plan["created"]:
        # Deleting the new bridge also removes its generated qdiscs.
        _bridge(plan, False)
        undo.append((_restore_bridge, (before, plan)))
    _save(net.STATE, cfg)
    if fw != old_rules:
        firewall._commit(fw, old_rules)
        undo.append((firewall._apply, (old_rules,)))


def display(data, path, row):
    plan = data.get("gateways", {}).get(path)
    if path != CAP:
        row["router-identity"] = socket.gethostname()
    if path == CPE:
        row["wlan-mac-address"] = row.get("mac-address", "")
    if not plan:
        return row
    dev, wan = plan["bridge"], plan["wan"]
    if path in UPNP:
        row["upnp"] = bool(plan.get("upnp"))
        if row["upnp"]:
            with igd.provider.locked(igd.DB.name):
                tables = igd.DB.load()
                owned = igd._quick_owner(tables) == plan
                ready = owned and igd._ready(plan, igd._plan(tables))
                owner = igd._owner() if ready else None
                if owner:
                    os.close(owner[0])
                row["upnp-running"] = bool(owner)
                row["upnp-status"] = ("running" if owner else "stopped" if ready else
                                      "waiting for assigned interfaces and IPv4 addresses")
    row.update({"bridge": dev, "bridge-all-lan-ports": plan["all"],
                "lan-ports": ",".join(r["dev"] for r in plan["members"]),
                "lan-mac-address": _text(dev, "address")})
    if path in (ROOT, CPE, ROOT + "/wisp-ap"):
        row["mode"] = "router" if wan["dev"] else "bridge"
    if plan["address"]:
        host = ip.IPv4Interface(plan["address"])
        row["lan-address" if path in MOBILE else "ip-address"] = str(host.ip)
        row["netmask"] = str(host.network.netmask)
    if path not in BRIDGED:
        row.update({"dhcp-server": bool(plan["pool"]), "firewall-router": plan["firewall"], "nat": plan["nat"],
                    "dhcp-server-range": plan["pool"].replace(",", "-"), "dns-servers": plan["dns"],
                    "dhcp-server-name": "qs-" + plan["token"] if plan["pool"] else ""})
        if path not in MOBILE:
            row.update({"port": wan["dev"], "wan-mode": wan["mode"], "wan-address": wan["address"],
                        "wan-gateway": wan["gateway"], "wan-distance": wan["distance"]})
        if path == CPE and plan["rate"]:
            row["download"], row["upload"] = plan["rate"].split("/")
        elif plan["rate"]:
            row["limit-download-speed"] = plan["rate"]
    c = net.load()
    if not _owns(plan, c, firewall._load()):
        row["gateway-status"] = "generated settings changed"
    elif not (NET / dev / "bridge").is_dir() or plan["created"] and _text(dev, "ifalias") != "openros-qs-" + plan["token"]:
        row["gateway-status"] = "bridge missing or replaced"
    elif any(not _member(r["dev"], dev) or r["mac"] != _text(r["dev"], "address").lower()
             for r in plan["members"]):
        row["gateway-status"] = "LAN port unavailable"
    elif plan["address"] and not any(
            a.get("family") == "inet" and f"{a['local']}/{a['prefixlen']}" == plan["address"]
            for a in _link(dev).get("addr_info", [])):
        row["gateway-status"] = "LAN address missing"
    elif plan["pool"] and not dhcp.public(c, "server")[dev].get("running"):
        row["gateway-status"] = "DHCP server stopped"
    elif wan["dev"] and ports._text(Path("/proc/sys/net/ipv4/ip_forward")) == "0":
        row["gateway-status"] = "IPv4 forwarding disabled"
    else:
        row["gateway-status"] = "configured"
    if wan["dev"]:
        port = wan["dev"]
        if not (NET / port).exists() or wan["mac"] and wan["mac"] != _text(port, "address").lower():
            row["wan-status"] = "unavailable"
        else:
            try:
                addresses = [a["local"] for a in _link(port).get("addr_info", [])
                             if a.get("family") == "inet" and a.get("scope") == "global"]
                routes = json.loads(net.command("ip", "-j", "-4", "route", "show", "default", "dev", port))
                row.update({"wan-ip-address": ",".join(addresses),
                            "default-gateway": ",".join(r.get("gateway", "") for r in routes),
                            "wan-status": "address and route" if addresses and routes else
                            "address only" if addresses else "waiting for address"})
            except (OSError, ValueError, KeyError):
                row["wan-status"] = "unavailable"
    return row


def _bridge(plan, create):
    dev = plan["bridge"]
    if create:
        net.create_link({"name": dev, "kind": "bridge", "disabled": False, "quick-owner": plan["token"]})
        from openros_switching import start
        start(dev)
    else:
        _can_delete(plan)
        net.command("ip", "link", "del", "dev", dev, "type", "bridge")


def _can_delete(plan):
    dev = plan["bridge"]
    if (not (NET / dev / "bridge").is_dir() or _text(dev, "ifalias") != "openros-qs-" + plan["token"]
            or any((NET / dev / "brif").iterdir()) or any((NET / dev).glob("upper_*"))
            or any(a.get("scope") != "link" for a in _link(dev).get("addr_info", []))):
        raise ValueError("Quick Set bridge changed or still has active users")


def _address(dev, addr, add):
    net.command("ip", "-4", "address", "add" if add else "del", addr, "dev", dev)


def _route(wan, add):
    net.command("ip", "-4", "route", "add" if add else "del", "default", "via", wan["gateway"],
                "dev", wan["dev"])


def _up(wan, enable):
    if _text(wan["dev"], "address").lower() != wan["mac"]:
        raise ValueError("WAN identity changed")
    net.command("ip", "link", "set", "dev", wan["dev"], "up" if enable else "down")


def _shape(c, plan):
    net.shape(c["queues"][plan["bridge"]])


def _start_client(c, dev):
    try:
        clients.activate(c, dev, True)
    except Exception:
        clients.activate(c, dev, False)
        raise


def _journal(images):
    if JOURNAL.exists():
        raise ValueError("Resolve pending Quick Set recovery before another gateway operation")
    doc = {}
    for name, value in images.items():
        before = _json(STORES[name])
        if before != value:
            doc[name] = [before, _digest(value)]
    net.atomic(JOURNAL, json.dumps(doc, separators=(",", ":")) + "\n")


def _save(path, obj):
    net.atomic(path, json.dumps(obj, indent=2) + "\n")


@contextmanager
def transaction(data, proposed, path, enable, attrs, *, network, token="", mobile="", cap=None):
    """Run a caller's radio changes between network activation and teardown."""
    undo = []
    with firewall.STATE.with_suffix(".lock").open("a") as lock, ExitStack() as stack:
        fcntl.flock(lock, fcntl.LOCK_EX)
        old_net, old_fw = net.load(), firewall._load()
        cfg, fw = deepcopy(old_net), deepcopy(old_fw)
        plan = None
        if network:
            if enable:
                if path in proposed.get("gateways", {}):
                    raise ValueError("Disable the existing Quick Set gateway first")
                plan = _build(path, attrs, token, proposed, cfg, fw, mobile)
                proposed.setdefault("gateways", {})[path] = plan
            else:
                plan = proposed["gateways"].pop(path)
                if plan["created"] and (
                        any(r.get("bridge") == plan["bridge"] for r in proposed.get("datapath", []))
                        or any(r.get("bridge") == plan["bridge"] for rows in proposed.get("ports", {}).values()
                               for r in rows)):
                    raise ValueError("Remove other WiFi references to this bridge first")
            if plan.get("upnp") and not enable:
                with igd.detach_quick(plan):
                    _project(plan, cfg, fw, enable)
            else:
                _project(plan, cfg, fw, enable)
        from openros_wifi import validate_settings
        validate_settings(proposed)
        images = {"wifi": proposed}
        if plan and plan.get("upnp"):
            stack.enter_context(igd.provider.locked(igd.DB.name))
            images["gateway"] = igd.quick_image(plan, enable)
        if cap is not None:
            images["capsman"] = cap
        if cfg != old_net:
            images["network"] = cfg
        if fw != old_fw:
            images["firewall"] = fw
        identity = attrs.get("router-identity")
        if "router-identity" in attrs:
            config = _json(IDENTITY) or {}
            images["config"] = {**config, "identity": _hostname(identity)}
        if "servers" in attrs:
            cfg["dns"]["servers"] = net.ips(attrs["servers"]).split(",")
            images["network"] = cfg
        _journal(images)
        try:
            if "gateway" in images and not enable:
                igd._stop()
                undo.append((igd.quick_start, (plan,)))
            if plan and enable:
                _activate(plan, cfg, fw, old_net, old_fw, undo)
            yield undo
            if plan:
                if not enable:
                    _deactivate(plan, cfg, fw, old_net, old_fw, undo)
                elif plan["wan"]["mode"] == "dhcp":
                    dev = plan["wan"]["dev"]
                    _start_client(cfg, dev)
                    undo.append((clients.activate, (old_net, dev, False)))
            if "servers" in attrs and not (plan and plan["pool"]):
                undo.append((net.restart_dns, (old_net,)))
                net.restart_dns(cfg)
                if not plan:
                    _save(net.STATE, cfg)
            if identity:
                previous = _hostname(socket.gethostname())
                undo.append((_set_identity, (previous,)))
                _set_identity(identity)
                _save(IDENTITY, images["config"])
            if cap is not None:
                _save(STORES["capsman"], cap)
            if "gateway" in images:
                if enable:
                    igd.quick_start(plan, initial=True)
                    undo.append((igd._stop, ()))
                _save(STORES["gateway"], images["gateway"])
            _save(WIFI, proposed)
            JOURNAL.unlink()
        except Exception as cause:
            failed = []
            try:
                recover()
            except Exception:
                failed.append("recovery")
            for fn, args in reversed(undo):
                try:
                    fn(*args)
                except Exception:
                    failed.append(fn.__name__)
            if failed:
                raise ValueError("Quick Set rollback incomplete. Inspect " + ", ".join(failed)) from cause
            raise
        storage._flush(JOURNAL.parent)

