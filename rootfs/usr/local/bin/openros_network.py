# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Validated live network operations and boot replay for OpenROS."""
from __future__ import annotations

import base64
import fcntl
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

STATE = Path("/etc/openros/network.json")
KEYS = Path("/etc/wireguard")
KINDS = {"bridge", "bonding", "veth", "dummy", "vlan", "macvlan", "ipvlan", "wireguard", "tunnel", "vrf", "vxlan"}


def command(*args, stdin=None):
    cp = subprocess.run([str(x) for x in args], input=stdin, text=True,
                        capture_output=True, timeout=20)
    if cp.returncode:
        raise ValueError(cp.stderr.strip() or cp.stdout.strip() or f"{args[0]} failed")
    return cp.stdout.strip()


def atomic(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
        d = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(d)
        finally:
            os.close(d)
    finally:
        Path(temp).unlink(missing_ok=True)


def load():
    state = json.loads(STATE.read_text()) if STATE.exists() else {}
    for k in ("links", "settings", "ports", "peers", "pools", "servers", "networks", "dhcp", "leases",
              "queues", "dns", "dns-static", "dhcp-options", "dhcp-option-sets", "dhcp-matchers", "dhcp-alerts",
              "dhcp-clients", "dhcp-client-options"):
        state.setdefault(k, {})
    state.setdefault("dhcp-client-removed", [])
    state.setdefault("addresses", [])
    state.setdefault("routes", [])
    return state


def name(s):
    if not s or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}", s):
        raise ValueError("expected a valid interface name")
    return s


def number(s, low, high):
    if not str(s).isdigit() or not low <= int(s) <= high:
        raise ValueError(f"expected an integer in {low}..{high}")
    return int(s)


def yes(s):
    if s not in ("yes", "no", "true", "false", "1", "0"):
        raise ValueError("expected yes or no")
    return s in ("yes", "true", "1")


def key(s):
    if len(base64.b64decode(s, validate=True)) != 32:
        raise ValueError("expected a 32-byte WireGuard key")
    return s


def peer_spec(kv):
    pub = key(kv.get("public-key") or kv.get("pubkey") or kv.get("key") or "")
    allowed = kv.get("allowed-address") or kv.get("allowed-ips") or kv.get("allowed", "")
    if not allowed:
        raise ValueError("allowed-address is required")
    out = {"interface": name(kv.get("interface")), "public-key": pub,
           "allowed-address": ",".join(str(ip.ip_network(s, strict=False)) for s in allowed.split(","))}
    ep = kv.get("endpoint")
    if kv.get("endpoint-address"):
        host = kv["endpoint-address"]
        if ":" in host:
            host = f"[{host.strip('[]')}]"
        ep = f"{host}:{kv.get('endpoint-port', '51820')}"
    if ep:
        if not re.fullmatch(r"(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9.-]+):[0-9]+", ep):
            raise ValueError("invalid endpoint")
        number(ep.rsplit(":", 1)[1], 1, 65535)
        out["endpoint"] = ep
    interval = kv.get("persistent-keepalive", kv.get("keepalive"))
    if interval:
        out["persistent-keepalive"] = number(interval.removesuffix("s"), 0, 65535)
    return out


def apply_peer(p):
    args = ["wg", "set", name(p["interface"]), "peer", key(p["public-key"]), "allowed-ips", p["allowed-address"]]
    if p.get("endpoint"):
        args += ["endpoint", p["endpoint"]]
    if "persistent-keepalive" in p:
        args += ["persistent-keepalive", p["persistent-keepalive"]]
    command(*args)


def set_peer(c, peer):
    dev, public = peer["interface"], peer["public-key"]
    if c["links"].get(dev, {}).get("kind") != "wireguard":
        raise ValueError("expected a managed WireGuard interface")
    if public == command("wg", "show", dev, "public-key"):
        raise ValueError("use the remote peer's public key")
    ranges = [ip.ip_network(cidr) for cidr in peer["allowed-address"].split(",")]
    for other in c["peers"].values():
        if other["interface"] != dev or other["public-key"] == public:
            continue
        for cidr in other["allowed-address"].split(","):
            network = ip.ip_network(cidr)
            if any(n.version == network.version and n.overlaps(network) for n in ranges):
                raise ValueError("allowed-address overlaps another WireGuard peer")
    from openros_serial_access import check_detach
    check_detach({dev}, public=public, allowed=peer["allowed-address"].split(","))
    apply_peer(peer)
    c["peers"][dev + "/" + public] = peer


def create_link(d):
    n, kind = name(d["name"]), d["kind"]
    if kind not in KINDS:
        raise ValueError("unknown link kind")
    args = ["ip", "link", "add"]
    if kind in ("vlan", "macvlan", "ipvlan"):
        args += ["link", name(d.get("link"))]
    typ = {"bonding": "bond", "tunnel": d.get("proto", "gre")}.get(kind, kind)
    args += ["name", n, "type", typ]
    if kind == "veth":
        args += ["peer", "name", name(d["peer"])]
    elif kind == "vlan":
        args += ["id", number(d.get("vlan-id"), 1, 4094)]
    elif kind == "vxlan":
        args += ["id", number(d.get("vni"), 1, 16777215), "dstport", number(d.get("port", 4789), 1, 65535)]
        if d.get("link"):
            args += ["dev", name(d["link"])]
        if d.get("local"):
            local = ip.IPv4Address(d["local"])
            if local.is_multicast or local.is_unspecified or local.is_loopback:
                raise ValueError("Specify a unicast VXLAN source address")
            args += ["local", str(local)]
    elif kind in ("bonding", "macvlan", "ipvlan"):
        args += ["mode", d.get("mode", {"bonding": "802.3ad", "macvlan": "bridge", "ipvlan": "l2"}[kind])]
    elif kind == "tunnel":
        if typ not in ("gre", "gretap", "ipip", "sit", "ip6gre", "ip6tnl"):
            raise ValueError("unsupported tunnel protocol")
        if typ == "ip6tnl" and "mode" in d:
            if d["mode"] not in ("ipip6", "ip6ip6", "any"):
                raise ValueError("Invalid IPv6 tunnel mode")
            args += ["mode", d["mode"]]
        for k in ("remote", "local"):
            if k in d:
                args += [k, str(ip.ip_address(d[k]))]
    elif kind == "vrf":
        args += ["table", number(d.get("table"), 1, 4294967295)]
    command(*args)
    try:
        if kind == "bridge" and re.fullmatch(r"[0-9a-f]{16}", str(d.get("quick-owner", ""))):
            command("ip", "link", "set", "dev", n, "alias", "openros-qs-" + d["quick-owner"])
        if kind == "wireguard":
            command("wg", "set", n, "private-key", KEYS / (n + ".key"), "listen-port", d["listen-port"])
        if not d.get("disabled", False):
            command("ip", "link", "set", "dev", n, "up")
    except Exception:
        command("ip", "link", "del", "dev", n)
        raise


def add_link(c, kind, kv):
    n = name(kv.get("name"))
    if n in c["links"] or (Path("/sys/class/net") / n).exists():
        raise ValueError(f"{n} already exists")
    link = {"kind": kind, "name": n, "disabled": yes(kv.get("disabled", "no"))}
    for k in ("link", "mode", "vlan-id", "table", "remote", "local", "proto"):
        if kv.get(k):
            link[k] = kv[k]
    if kind == "veth":
        link["peer"] = name(kv.get("peer", n + "-peer"))
    if kind == "vrf":
        if n in ("main", "default", "local", "all"):
            raise ValueError("Reserved routing table name")
        link["table"] = str(number(link.get("table"), 1, 4294967295))
        # A duplicate VRF table would make route ownership ambiguous.
        _table_id({"links": {**c["links"], n: link}}, n)
    if kind == "vxlan":
        link.update(vni=number(kv.get("vni"), 1, 16777215), port=number(kv.get("port", 4789), 1, 65535))
        if kv.get("local-address"):
            link["local"] = str(ip.IPv4Address(kv["local-address"]))
    if kind == "wireguard":
        link["listen-port"] = number(kv.get("listen-port", "13231"), 0, 65535)
        private = key(kv.get("private-key") or kv.get("key") or command("wg", "genkey"))
        command("wg", "pubkey", stdin=private + "\n")
        path = KEYS / (n + ".key")
        if path.exists():
            raise ValueError("key file already exists for this interface")
        atomic(path, private + "\n")
    try:
        create_link(link)
        c["links"][n] = link
        if kind == "wireguard" and kv.get("peer"):
            opts = dict(pair.split("=", 1) for pair in kv["peer"].split(","))
            set_peer(c, peer_spec(dict(opts, interface=n)))
    except Exception:
        if kind == "wireguard":
            if (Path("/sys/class/net") / n).exists():
                command("ip", "link", "del", "dev", n)
            path.unlink(missing_ok=True)
        raise
    return link


def set_link(n, values):
    args = ["ip", "link", "set", "dev", name(n)]
    if "mtu" in values:
        args += ["mtu", number(values["mtu"], 68, 65535)]
    if "mac-address" in values:
        args += ["address", values["mac-address"]]
    if "disabled" in values:
        args += ["down" if yes(values["disabled"]) else "up"]
    if len(args) > 5:
        command(*args)


def address(dev, addr, removing=False):
    if not removing:
        from openros_pppoe import guard_interface
        guard_interface(dev)
    cidr = str(ip.ip_interface(addr))
    command("ip", "addr", "del" if removing else "replace", cidr, "dev", name(dev))
    return [dev, cidr]


ROUTE_FIELDS = {"dst-address", "gateway", "interface", "pref-source", "routing-table",
                "metric", "distance", "blackhole", "disabled", "comment"}
ROUTE_SCHEMA = ("*dst-address gateway interface routing-table pref-source #distance #metric ?blackhole "
                "?disabled comment !immediate-gateway !scope !belongs-to !afi !?dynamic !?active "
                "!?managed !detail !status !vrf-interface !nexthops !weight !local-address")


def _route_id(row):
    if ".id" in row:
        return row[".id"]
    import hashlib
    return "*" + hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()[:12].upper()


def _table_id(config, table):
    if table == "main":
        return 254
    link = config.get("links", {}).get(name(table), {})
    if link.get("kind") != "vrf":
        raise ValueError("Use routing-table=main or a managed VRF name")
    ident = number(link.get("table"), 1, 4294967295)
    if ident in (253, 254, 255) or sum(str(item.get("table")).lstrip("0") == str(ident)
            for item in config["links"].values() if item.get("kind") == "vrf") != 1:
        raise ValueError("The selected VRF needs a unique non-reserved Linux table")
    return ident


def _metric(row):
    return row.get("metric", 1024 if ":" in row["dst-address"] else 0)


def _route_key(row):
    return row["dst-address"], row.get("routing-table", "main"), _metric(row)


def _route_record(config, attrs, version=None):
    if not isinstance(attrs, dict) or attrs.keys() - ROUTE_FIELDS - {".id"}:
        raise ValueError("Unknown static route setting")
    if not isinstance(attrs.get("dst-address"), str):
        raise ValueError("Specify a destination prefix")
    prefix = ip.ip_network(attrs["dst-address"], strict=False)
    if version and version != prefix.version:
        raise ValueError("Destination and route address family differ")
    row = {"dst-address": str(prefix)}
    if ".id" in attrs:
        if not isinstance(attrs[".id"], str) or not re.fullmatch(r"\*[0-9A-F]{12}", attrs[".id"]):
            raise ValueError("Invalid static route ID")
        row[".id"] = attrs[".id"]
    if "routing-table" in attrs:
        table = attrs["routing-table"] or "main"
        if not isinstance(table, str):
            raise ValueError("Expected a managed routing table name")
        _table_id(config, table)
        row["routing-table"] = table
    if "metric" in attrs or "distance" in attrs:
        value = number(attrs.get("metric", attrs.get("distance")), int(prefix.version == 6), 4294967295)
        if "distance" in attrs and number(attrs["distance"], 0, 4294967295) != value:
            raise ValueError("Linux uses a single route priority. Specify matching metric and distance")
        row["metric"] = value
    for key in ("blackhole", "disabled"):
        if key in attrs:
            row[key] = yes(str(attrs[key]).lower())
    for key in ("gateway", "pref-source"):
        if attrs.get(key):
            if not isinstance(attrs[key], str) or "%" in attrs[key]:
                raise ValueError("Use a separate interface for the gateway or preferred source")
            address = ip.ip_address(attrs[key])
            if (address.version != prefix.version or address.is_multicast or address.is_unspecified
                    or str(address) == "255.255.255.255"):
                raise ValueError("Use a unicast address in the route address family")
            row[key] = str(address)
    if attrs.get("interface"):
        if not isinstance(attrs["interface"], str):
            raise ValueError("Specify a Linux device name")
        row["interface"] = name(attrs["interface"])
    if row.get("blackhole"):
        if row.keys() & {"interface", "gateway", "pref-source"}:
            raise ValueError("Blackhole routes cannot have a gateway, interface or preferred source")
    elif not row.get("gateway") and not row.get("interface"):
        raise ValueError("Specify a gateway, an interface or blackhole=yes")
    if prefix.version == 6 and row.get("gateway") and ip.ip_address(row["gateway"]).is_link_local and not row.get("interface"):
        raise ValueError("A link-local IPv6 gateway requires an interface")
    if attrs.get("comment"):
        if not isinstance(attrs["comment"], str) or len(attrs["comment"]) > 255 or not attrs["comment"].isprintable():
            raise ValueError("Use a short, single-line route comment")
        row["comment"] = attrs["comment"]
    return row


def validate_routes(config):
    """Pure archive and edit validation. Preserve legacy and Quick Set route shapes."""
    rows = config.get("routes", [])
    if not isinstance(rows, list) or len(rows) > 4096:
        raise ValueError("Invalid static route table or route limit")
    ids, slots = set(), set()
    for row in rows:
        normalized = _route_record(config, row)
        if ".id" not in row and row.get("gateway"):
            # Older records stored a literal IPv6 spelling while the kernel
            # received the equivalent compressed address.
            normalized["gateway"] = row["gateway"]
        if (normalized != row or any(type(v) is not type(normalized[k]) for k, v in row.items())
                or ".id" not in row and row.keys() - {"dst-address", "gateway", "interface"}):
            raise ValueError("Invalid stored route fields")
        key, ident = _route_key(row), _route_id(row)
        if key in slots or ident in ids:
            raise ValueError("Duplicate route ID or destination, table and metric")
        ids.add(ident)
        slots.add(key)


def _quick_routes():
    from openros_storage import _read
    try:
        wifi = json.loads(_read(STATE.with_name("wifi.json")))
    except FileNotFoundError:
        return set()
    return {(p["wan"]["dev"], p["wan"]["gateway"]) for p in wifi.get("gateways", {}).values()
            if p.get("wan", {}).get("mode") == "static"}


def _quick_default(row, owners):
    return (_route_key(row)[:2] == ("0.0.0.0/0", "main")
            and (row.get("interface"), row.get("gateway")) in owners)


def _kernel_routes(version):
    # Numeric table/protocol values are stable even with local rt_tables aliases.
    result = []
    for raw in json.loads(command("ip", "-j", "-d", "-N", "-" + str(version), "route", "show", "table", "all")):
        table = str(raw.get("table", "main"))
        if table in ("local", "255", "default", "253"):
            continue
        dst = raw.get("dst", "default")
        if dst == "default":
            dst = "0.0.0.0/0" if version == 4 else "::/0"
        item = {**raw, "dst": str(ip.ip_network(dst, strict=False)), "table": "254" if table == "main" else table}
        proto = str(item.get("protocol", "boot"))
        item["protocol"] = {"2": "kernel", "3": "boot", "4": "static", "9": "ra", "16": "dhcp",
                            "186": "bgp", "187": "isis", "188": "ospf", "189": "rip"}.get(proto, proto)
        kind = str(item.get("type", "unicast"))
        item["type"] = {"1": "unicast", "6": "blackhole", "7": "unreachable",
                        "8": "prohibit", "9": "throw"}.get(kind, kind)
        result.append(item)
    return result


def _same_route(row, live):
    # A route with the same prefix can belong to an entirely different service.
    return (live["type"] == ("blackhole" if row.get("blackhole") else "unicast")
            and live["protocol"] == ("static" if ".id" in row else "boot")
            and live.get("gateway", "") == (str(ip.ip_address(row["gateway"])) if row.get("gateway") else "")
            and (not row.get("interface") or live.get("dev") == row["interface"])
            and live.get("prefsrc", "") == row.get("pref-source", "")
            and "onlink" not in live.get("flags", [])
            and not any(k in live for k in ("nexthops", "nhid", "encap", "via", "from", "tos", "expires",
                                             "metrics", "mtu", "advmss", "realm", "realms")))


def _slot(live):
    return live["dst"], live["table"], int(live.get("metric", 0))


def _live_slot(row, config):
    return row["dst-address"], str(_table_id(config, row.get("routing-table", "main"))), _metric(row)


def _occupied(row, config):
    table = row.get("routing-table", "main")
    slot = _live_slot(row, config)
    if table != "main":
        dev = json.loads(command("ip", "-j", "-d", "link", "show", "dev", table))
        info = dev[0].get("linkinfo", {}) if len(dev) == 1 else {}
        if info.get("info_kind") != "vrf" or str(info.get("info_data", {}).get("table")) != slot[1]:
            raise ValueError("Managed VRF is missing or its kernel table has changed")
    return [r for r in _kernel_routes(ip.ip_network(row["dst-address"]).version) if _slot(r) == slot]


def route(r, removing=False, *, config=None, new=False):
    """Replay or undo one exact route. Never replace an existing Linux route."""
    if r.get("disabled") is True:
        return False
    config = load() if config is None else config
    row = _route_record(config, r)
    if row.get("disabled"):
        return False
    prefix = ip.ip_network(row["dst-address"])
    table = _table_id(config, row.get("routing-table", "main"))
    from openros_mpls import check_route
    check_route(prefix, table)
    occupied = _occupied(row, config)
    if occupied:
        if len(occupied) != 1 or not _same_route(row, occupied[0]) or new:
            raise ValueError("A conflicting or externally modified route occupies this table, prefix and metric")
        if not removing:
            return False
    elif removing:
        return False
    args = ["ip", "-" + str(prefix.version), "route", "del" if removing else "add"]
    if row.get("blackhole"):
        args.append("blackhole")
    args += [str(prefix), "table", table, "proto", "static" if ".id" in row else "boot", "metric", _metric(row)]
    if row.get("gateway"):
        args += ["via", row["gateway"]]
    device = row.get("interface") or (occupied[0].get("dev") if removing and not row.get("blackhole") else None)
    if device:
        if not removing and table != 254 and device != row["routing-table"]:
            links = json.loads(command("ip", "-j", "link", "show", "dev", name(device)))
            if len(links) != 1 or links[0].get("master") != row["routing-table"]:
                raise ValueError("The outgoing device is not attached to the selected VRF")
        args += ["dev", name(device)]
    if row.get("pref-source"):
        args += ["src", row["pref-source"]]
    command(*args)
    return True


def route_rows(version):
    config = load()
    owners = _quick_routes()
    tables = {"254": "main"}
    for dev, link in config["links"].items():
        if link.get("kind") == "vrf" and str(link.get("table")) not in ("253", "254", "255"):
            tables[str(link.get("table"))] = dev
    pending = {_live_slot(r, config): r for r in config["routes"] if ip.ip_network(r["dst-address"]).version == version}
    observed = _kernel_routes(version)
    from collections import Counter
    counts = Counter(_slot(item) for item in observed)
    output = []

    def append(row, item):
        managed = row is not None
        saved = row or {}
        table = tables.get(item.get("table"), item.get("table")) if item else saved.get("routing-table", "main")
        dst = item.get("dst", saved.get("dst-address"))
        dev = item.get("dev", saved.get("interface", ""))
        gateway = item.get("gateway", saved.get("gateway", ""))
        metric = item.get("metric", _metric(saved) if managed else 0)
        protocol = item.get("protocol", "static")
        kind = item.get("type", "blackhole" if saved.get("blackhole") else "unicast")
        local = item.get("prefsrc", saved.get("pref-source", ""))
        active = bool(item) and not set(item.get("flags", ())).intersection({"dead", "linkdown"})
        protected = managed and _quick_default(saved, owners)
        status = ("quick-set" if protected else "disabled" if saved.get("disabled") else "installed" if active
                  else "link down" if item else "conflict" if _live_slot(saved, config) in counts else "not installed")
        via = gateway + ("%" + dev if dev and gateway else "") or dev
        detail = " ".join(part for part in (kind if kind != "unicast" else "", "via " + gateway if gateway else "",
                                             "dev " + dev if dev else "", "src " + local if local else "") if part)
        hops = item.get("nexthops", [])
        output.append({**saved, ".id": _route_id(saved if managed else item),
                       "dst-address": dst, "dst": "default" if dst in ("0.0.0.0/0", "::/0") else dst,
                       "gateway": gateway, "interface": dev, "routing-table": table, "metric": metric,
                       "distance": metric, "pref-source": local, "local-address": local, "blackhole": kind == "blackhole",
                       "scope": str(item.get("scope", "")), "dynamic": not managed, "active": active,
                       "managed": managed and not protected, "disabled": saved.get("disabled", False),
                       "status": status, "detail": detail, "immediate-gateway": via, "belongs-to": protocol,
                       "afi": "ip" if version == 4 else "ipv6", "vrf-interface": table if table in config["links"] else "",
                       "nexthops": ",".join(h.get("gateway", "") + ("%" + h["dev"] if h.get("dev") else "") for h in hops) or via,
                       "weight": ",".join(str(h.get("weight", 1)) for h in hops)})

    for item in observed:
        key = _slot(item)
        saved = pending.get(key)
        if saved and not saved.get("disabled") and counts[key] == 1 and _same_route(saved, item):
            append(pending.pop(key), item)
        else:
            append(None, item)
    for row in pending.values():
        append(row, {})
    return output


def rate(s):
    m = re.fullmatch(r"([1-9][0-9]*)([kmg]?)(?:bit)?", s.lower())
    if not m:
        raise ValueError("invalid max-limit")
    return "".join(m.groups()) + "bit"


def shape(q):
    from openros_qos import owns
    dev = name(q["target"])
    if owns(dev):
        raise ValueError("Interface already managed by queue tree")
    up, down = q["max-limit"].split("/")
    rate(up)
    rate(down)
    command("tc", "qdisc", "replace", "dev", dev, "root", "handle", "1:", "htb", "default", "10")
    command("tc", "class", "replace", "dev", dev, "parent", "1:", "classid", "1:10", "htb", "rate", rate(up), "ceil", rate(up))
    command("tc", "qdisc", "replace", "dev", dev, "parent", "1:10", "handle", "10:", "fq_codel")
    if q.get("download-only"):
        return
    command("tc", "qdisc", "replace", "dev", dev, "handle", "ffff:", "ingress")
    command("tc", "filter", "replace", "dev", dev, "parent", "ffff:", "protocol", "all",
            "prio", "1", "matchall", "action", "police", "rate", rate(down), "burst", "64k", "drop")

def valid_range(value):
    start, _, end = value.replace("-", ",").partition(",")
    first, last = ip.IPv4Address(start), ip.IPv4Address(end)
    if last < first:
        raise ValueError("DHCP range end precedes start")
    return f"{first},{last}"


def ips(s):
    return ",".join(str(ip.IPv4Address(x)) for x in s.split(","))


def reservation(c, kv):
    from openros_dhcp import reservation as checked
    return checked(c, kv)


def static_record(attrs):
    from openros_dhcp import interval
    if attrs.keys() - {"name", "type", "address", "ttl", "disabled", "comment", "forward-to", "match-subdomain"}:
        raise ValueError("unsupported static DNS property")
    host = attrs.get("name", "").lower().removesuffix(".")
    if len(host) > 253 or any(not re.fullmatch(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", part)
                              for part in host.split(".")):
        raise ValueError("invalid static DNS name")
    forwarding = attrs.get("type", "").upper() == "FWD"
    if forwarding:
        from openros_provider import label
        target = label(attrs.get("forward-to", ""))
        address, kind = "", "FWD"
        if attrs.get("address"):
            raise ValueError("Clear address before selecting a named DNS forwarder")
    else:
        if attrs.get("forward-to"):
            raise ValueError("Set type FWD for a named DNS forwarder")
        address = ip.ip_address(attrs.get("address", ""))
        kind = "A" if address.version == 4 else "AAAA"
        if "%" in str(address) or attrs.get("type", kind).upper() != kind:
            raise ValueError("expected an unscoped address matching type A or AAAA")
    ttl = attrs.get("ttl", "1d")
    if not 1 <= interval(ttl) <= 2147483647:
        raise ValueError("expected a finite DNS TTL")
    comment = attrs.get("comment", "")
    if len(comment) > 512 or comment and not comment.isprintable():
        raise ValueError("expected a single-line DNS comment up to 512 characters")
    disabled = attrs.get("disabled", False)
    match = attrs.get("match-subdomain", False)
    match = match if type(match) is bool else yes(match)
    if match and not forwarding:
        raise ValueError("Subdomain matching requires type FWD")
    return {"name": host, "address": str(address), "type": kind, "ttl": ttl,
            **({"forward-to": target, "match-subdomain": match} if forwarding else {}),
            "disabled": disabled if type(disabled) is bool else yes(disabled), "comment": comment}


def dns_static(c, args, kv):
    from openros_dhcp import read, select_key, selector
    action = args.pop(0) if args else "print"
    records = c.setdefault("dns-static", {})
    rows = {key: {**row, ".id": key} for key, row in records.items()}
    if action in ("get", "find", "print"):
        return read(rows, "dns-static", action, args, kv)
    if action not in ("set", "add", "remove", "enable", "disable"):
        raise ValueError("unsupported DNS static operation")
    if action == "add":
        if len(records) >= 4096:
            raise ValueError("static DNS record table full")
        key = "*" + format(number(c.get("dns-next-id", 1), 1, 0xfffffffe), "X")
        if key in records:
            raise ValueError("duplicate static DNS ID")
        c["dns-next-id"] = int(key[1:], 16) + 1
        if args and "name" not in kv:
            kv["name"] = args.pop(0)
        if args and "address" not in kv:
            kv["address"] = args.pop(0)
    else:
        ref = selector(args, kv, "name", "dns-static")
        if ref and not ref.startswith("*"):
            ref = ref.lower().removesuffix(".")
        key = select_key(rows, ref, "dns-static")
    if args or action in ("remove", "enable", "disable") and kv:
        raise ValueError("unexpected DNS parameters")
    if action == "remove":
        result = records.pop(key)
    else:
        if action in ("enable", "disable"):
            kv["disabled"] = action == "disable"
        result = static_record({**records.get(key, {}), **kv})
        if any(k != key and r["name"] == result["name"] and r["address"] == result["address"]
               for k, r in records.items()):
            raise ValueError("duplicate static DNS record")
        records[key] = result
    restart_dns(c)
    return {**result, ".id": key}


def dns_config(c):
    from openros_dhcp import configuration, interval
    from openros_resolver import options
    dns = c["dns"]
    resolver = ["domain-needed", "bogus-priv", "bind-dynamic", "interface=lo"]
    _, rules = options(c)
    resolver += ["no-resolv", "cache-size=0"]
    resolver.extend(rules)
    for attrs in c.get("dns-static", {}).values():
        item = static_record(attrs)
        if not item["disabled"] and item["type"] != "FWD":
            resolver.append(f"host-record={item['name']},{item['address']},{interval(item['ttl'])}")
    # DHCP match tags, static bindings and boot options belong exclusively to
    # the DHCP instance. Remote DNS follows enabled server interfaces only.
    dhcp = configuration(c)
    if dns.get("allow-remote-requests"):
        resolver += [x for x in dhcp if x.startswith("interface=")]
    return {"dns": resolver, "dhcp": dhcp}


def restart_dns(c):
    from openros_dhcp import configure_alerts
    from openros_leases import configure as configure_leases
    from openros_dhcp_client import refresh_dns, peer_mode
    configs = dns_config(c)
    if peer_mode(c):
        refresh_dns(c)
    old = {}
    for service, lines in configs.items():
        path = Path(f"/run/openros-{service}.conf")
        old[service] = path.read_text() if path.exists() else ""
        if lines:
            command("dnsmasq", "--test", "--conf-file=-", stdin="\n".join(lines) + "\n")

    def launch(service, data):
        path = Path(f"/run/openros-{service}.conf")
        pidfile = path.with_suffix(".pid")
        if pidfile.exists():
            pid = number(pidfile.read_text().strip(), 2, 1 << 24)
            proc = Path(f"/proc/{pid}/comm")
            if proc.exists() and proc.read_text().strip() == "dnsmasq":
                os.kill(pid, 15)
                for _ in range(100):
                    if not pidfile.exists() or not proc.exists():
                        break
                    time.sleep(.02)
            pidfile.unlink(missing_ok=True)
        atomic(path, data)
        if data:
            command("dnsmasq", f"--conf-file={path}", f"--pid-file={pidfile}")

    from openros_resolver import plan, schedule
    schedule(c)
    import openros_dns_proxy as proxy
    old_plan = proxy.configure(plan(c))
    changed = []
    try:
        for service, lines in configs.items():
            data = "\n".join(lines) + "\n" if lines else ""
            if data != old[service] or (data and not Path(f"/run/openros-{service}.pid").exists()):
                changed.append(service)
                launch(service, data)
        configure_alerts(c)
        configure_leases(c)
    except Exception:
        if old_plan is not None:
            proxy.configure(old_plan)
        for service in changed:
            launch(service, old[service])
        raise


def dhcp_client(dev, enabled, config=None):
    from openros_dhcp_client import activate
    activate(load() if config is None else config, dev, enabled)


def dhcp(c, menu, action, args, kv):
    if menu == "dns" and action == "static":
        return dns_static(c, args, kv)
    if menu == "dhcp-server":
        from openros_dhcp import edit as edit_server
        result, changed = edit_server(c, action, args, kv)
        if changed:
            restart_dns(c)
        return result
    if menu == "dhcp-client":
        from openros_dhcp_client import edit as edit_client
        return edit_client(c, action, args, kv)
    items = c[{"pool": "pools", "dns": "dns"}[menu]]
    arg = args[0] if args else None
    if action == "print":
        if menu == "dns":
            from openros_dhcp_client import dynamic_dns
            return {"servers": items.get("servers", ["1.1.1.1", "9.9.9.9"]),
                    "dynamic-servers": dynamic_dns(c),
                    "allow-remote-requests": items.get("allow-remote-requests", False)}
        if menu == "pool":
            return [{"name": n, "ranges": v.replace(",", "-")} for n, v in items.items()]
        return list(items.values())
    if menu == "dns" and action == "set":
        if "servers" in kv or args:
            items["servers"] = ips(kv.get("servers") or ",".join(args)).split(",")
        if "allow-remote-requests" in kv:
            items["allow-remote-requests"] = yes(kv["allow-remote-requests"])
        result = items
    elif menu == "pool":
        n = kv.get("name") or arg
        if not n or not re.fullmatch(r"[a-zA-Z0-9_.-]+", n):
            raise ValueError("pool name is required")
        if action == "remove":
            if (any(x["address-pool"] == n for x in c["servers"].values())
                    or any(x.get("address-pool") == n for x in c.get("dhcp-matchers", {}).values())):
                raise ValueError("pool is in use")
            result = items.pop(n)
        elif action in ("add", "set"):
            result = items[n] = valid_range(kv.get("ranges", args[1] if len(args) > 1 else ""))
        else:
            raise ValueError("expected add, set, print or remove")
    else:
        raise ValueError("unsupported DHCP or DNS command")
    restart_dns(c)
    return result

def link_action(c, args, kv):
    group = args.pop(0)
    if group == "bridge" and args[:1] == ["port"]:
        args.pop(0)
        action = args.pop(0) if args and args[0] in ("print", "add", "remove") else "add"
        if action == "print":
            return [{"interface": k, "bridge": v} for k, v in c["ports"].items()]
        dev = name(kv.get("port") or kv.get("interface"))
        if dev in c["ports"]:
            from openros_switching import check_detach
            check_detach({dev}, port_only=True)
            from openros_ppp_tunnels import check_detach as tunnel_check
            tunnel_check({dev}, port_only=True)
        if action == "remove":
            command("ip", "link", "set", "dev", dev, "nomaster")
            return c["ports"].pop(dev, None)
        bridge = name(kv.get("bridge") or (args[0] if args else None))
        from openros_pppoe import guard_interface
        guard_interface(dev)
        command("ip", "link", "set", "dev", dev, "master", bridge)
        c["ports"][dev] = bridge
        return {"interface": dev, "bridge": bridge}
    if group == "wireguard" and args[:1] == ["peers"]:
        action = args[1] if len(args) > 1 else "print"
        if action == "print":
            return list(c["peers"].values())
        if action == "remove":
            pub = key(kv.get("public-key", ""))
            n = name(kv.get("interface"))
            from openros_serial_access import check_detach
            check_detach({n},public=pub)
            entry = c["peers"].pop(n + "/" + pub)
            command("wg", "set", n, "peer", pub, "remove")
            return entry
        if action not in ("add", "set"):
            raise ValueError("expected add, set, print or remove")
        p = peer_spec(kv)
        set_peer(c, p)
        return p
    if group == "wireguard" and (not args or args[0] == "print"):
        return [dict(d, **{"public-key": command("wg", "show", n, "public-key")})
                for n, d in c["links"].items() if d["kind"] == "wireguard"]
    if group == "add" or args[:1] == ["add"]:
        if not args:
            raise ValueError("interface kind is required")
        kind = args.pop(0) if group == "add" else group
        if group != "add":
            args.pop(0)
        if args:
            kv.setdefault("name", args.pop(0))
        if args:
            kv.setdefault("link", args.pop(0))
        if kv.get("interface"):
            kv.setdefault("link", kv["interface"])
        return add_link(c, kind, kv)
    if group in KINDS or group == "ethernet":
        group = args.pop(0)
    n = name(args.pop(0) if args else kv.get("name") or kv.get("interface") or kv.get("numbers"))
    if group == "remove":
        related = {n}
        if c["links"].get(n, {}).get("kind") == "veth":
            related.add(c["links"][n]["peer"])
        sources = {str(ip.ip_interface(addr).ip) for dev, addr in c["addresses"] if dev in related}
        if any(r.get("routing-table") in related or r.get("interface") in related or r.get("pref-source") in sources
               for r in c["routes"]):
            raise ValueError("Remove dependent static routes or their Quick Set owner before deleting this device")
        from openros_switching import check_detach
        check_detach(related)
        from openros_ppp_tunnels import check_detach as tunnel_check
        tunnel_check(related)
        from openros_socks import check_detach as socks_check
        socks_check(related)
        from openros_serial_access import check_detach as serial_check
        serial_check(related)
        import openros_flow as flow
        flow.check_detach(related)
        if (any(v.get("link") in related for v in c["links"].values())
                or any(x in c["servers"] or x in c.get("dhcp-alerts", {}) for x in related)):
            raise ValueError("remove dependent interfaces, DHCP servers and alerts first")
        if any(c["dhcp"].get(iface) or Path(f"/run/udhcpc.{iface}.pid").exists() for iface in related):
            raise ValueError("remove or disable dependent DHCP clients first")
        command("ip", "link", "del", "dev", n)
        for iface in related:
            c["settings"].pop(iface, None)
            c["dhcp"].pop(iface, None)
            c.get("dhcp-clients", {}).pop(iface, None)
            if iface in c.get("dhcp-client-removed", []):
                c["dhcp-client-removed"].remove(iface)
            c["queues"].pop(iface, None)
        c["ports"] = {k: v for k, v in c["ports"].items() if k not in related and v not in related}
        c["addresses"] = [v for v in c["addresses"] if v[0] not in related]
        c["peers"] = {k: v for k, v in c["peers"].items() if v["interface"] not in related}
        if c["links"].pop(n, {}).get("kind") == "wireguard":
            (KEYS / (n + ".key")).unlink(missing_ok=True)
        return {"removed": n}
    if group in ("set", "enable", "disable"):
        state = args.pop(0) if args else kv.get("state")
        if group != "set":
            kv["disabled"] = "yes" if group == "disable" else "no"
        elif state:
            if state not in ("up", "down"):
                raise ValueError("expected up or down")
            kv["disabled"] = "yes" if state == "down" else "no"
        for k, v in zip(("mtu", "address", "mac-address"), args):
            kv[k] = v
        values = {k: kv[k] for k in ("mtu", "mac-address", "disabled") if k in kv}
        if not values and "address" not in kv:
            raise ValueError("no supported settings specified")
        from openros_pppoe import guard_interface
        guard_interface(n)
        from openros_eoip import owns as eoip_owns
        if eoip_owns(n):
            raise ValueError("Change this interface from its EoIP menu")
        set_link(n, values)
        c["settings"].setdefault(n, {}).update(values)
        if kv.get("address"):
            pair = address(n, kv["address"])
            if pair not in c["addresses"]:
                c["addresses"].append(pair)
        return c["settings"][n]
    raise ValueError("unsupported interface operation")


def _rollback_routes(undo, config):
    errors = []
    while undo:
        row, removing = undo.pop()
        try:
            route(row, removing, config=config)
        except (OSError, ValueError, subprocess.SubprocessError):
            errors.append(row["dst-address"])
    if errors:
        raise ValueError("Route rollback blocked by a kernel conflict. Review " + ", ".join(errors))


def _edit_route(config, menu, action, args, values, undo):
    import secrets
    values = dict(values)
    validate_routes(config)
    version = {"ip": 4, "ipv6": 6}.get(menu)
    for alias, key in (("dst", "dst-address"), ("via", "gateway"), ("dev", "interface"), (".id", "numbers")):
        if alias in values:
            if key in values:
                raise ValueError("Duplicate route selector")
            values[key] = values.pop(alias)
    if args:
        field = "numbers" if args[0].startswith("*") else "dst-address"
        if len(args) != 1 or field in values:
            raise ValueError("Specify one route ID or destination")
        values[field] = args[0]
    if "%" in values.get("gateway", ""):
        gateway, dev = values["gateway"].rsplit("%", 1)
        if not gateway or not dev or values.get("interface", dev) != dev:
            raise ValueError("Invalid gateway interface")
        values.update(gateway=gateway, interface=dev)
    ident = values.pop("numbers", None)
    if values.keys() - ROUTE_FIELDS or action not in ("add", "set", "enable", "disable", "remove"):
        raise ValueError("Unsupported route action or field")
    rows = list(config["routes"])
    old = None
    if action == "add":
        if ident is not None:
            raise ValueError("A route ID is assigned automatically")
        ident = "*" + secrets.token_hex(6).upper()
    else:
        if ident is not None:
            selected = [r for r in rows if _route_id(r) == ident]
        elif action == "remove" and "dst-address" in values:
            dst = str(ip.ip_network(values.pop("dst-address"), strict=False))
            table = values.pop("routing-table", "main")
            selected = [r for r in rows if r["dst-address"] == dst and r.get("routing-table", "main") == table]
            for field in ("interface", "gateway", "metric", "distance"):
                if field in values:
                    wanted = values.pop(field)
                    selected = [r for r in selected if str(_metric(r) if field in ("metric", "distance") else r.get(field)) == wanted]
        else:
            raise ValueError("Select a managed static route by ID")
        if len(selected) != 1:
            raise ValueError("No unique managed static route. Use its ID, table and metric")
        old = selected[0]
        if version and ip.ip_network(old["dst-address"]).version != version:
            raise ValueError("Selected route has the wrong address family")
        ident = _route_id(old)
        if action != "set" and values:
            raise ValueError("Unexpected route action arguments")
        if action == "set" and not values:
            raise ValueError("Specify one or more route fields")
        if action in ("enable", "disable"):
            values["disabled"] = action == "disable"
    owners = _quick_routes()
    if old and _quick_default(old, owners):
        raise ValueError("Change this static WAN route in Quick Set")
    if action == "remove":
        new = None
        rows.remove(old)
    else:
        fields = dict(old or {})
        if old and "distance" in values and "metric" in values and str(values["distance"]) != str(values["metric"]):
            # A table editor may submit both aliases even if only one changed.
            for field in ("distance", "metric"):
                if str(values[field]) == str(_metric(old)):
                    values.pop(field)
                    break
        if "distance" in values and "metric" not in values:
            fields.pop("metric", None)
        if "blackhole" in values and yes(str(values["blackhole"]).lower()):
            for key in ("interface", "gateway", "pref-source"):
                fields.pop(key, None)
        new = _route_record(config, {**fields, **values, ".id": ident}, version)
        if owners and _route_key(new)[:2] == ("0.0.0.0/0", "main"):
            raise ValueError("Quick Set owns the main IPv4 default route")
        if old:
            rows[rows.index(old)] = new
        else:
            rows.append(new)
    validate_routes({**config, "routes": rows})
    # Install an independent replacement before withdrawing the old route.
    # If the kernel key is identical, delete only the verified original first.
    install_first = old and new and _route_key(old) != _route_key(new)
    removing = (old, True)
    adding = (new, False)
    def operational(row):
        return {k: v for k, v in (row or {}).items() if k != "comment"}
    if operational(old) != operational(new):
        try:
            for row, remove in ((adding, removing) if install_first else (removing, adding)):
                if row and route(row, remove, config=config, new=not remove):
                    undo.append((row, not remove))
        except (OSError, ValueError, subprocess.SubprocessError):
            _rollback_routes(undo, config)
            raise
    config["routes"] = rows
    return new if new else {".id": ident, "dst-address": old["dst-address"], "removed": True}


def edit(c, args, kv, route_undo=None):
    menu = args.pop(0)
    if menu == "interface":
        return link_action(c, args, kv)
    sub = args.pop(0)
    action = args.pop(0) if args else "print"
    if sub in ("dhcp-server", "dhcp-client", "pool", "dns"):
        return dhcp(c, sub, action, args, kv)
    if sub == "simple":
        target = name(kv.get("target") or (args[1] if len(args) > 1 else None))
        q = {"target": target, "name": kv.get("name") or (args[0] if args else target),
             "max-limit": kv.get("max-limit", "10M/10M")}
        shape(q)
        c["queues"][target] = q
        return q
    if sub == "vrf":
        return add_link(c, "vrf", kv)
    if sub in ("route", "static"):
        return _edit_route(c, menu, action, args, kv, [] if route_undo is None else route_undo)
    if action not in ("add", "remove"):
        raise ValueError("expected add or remove")
    removing = action == "remove"
    if sub == "address":
        dev = name(kv.get("interface") or (args.pop(0) if args else None))
        value = kv.get("address") or (args.pop(0) if args else "")
        addr = ip.ip_interface(value)
        if menu == "ipv6" and addr.version != 6:
            raise ValueError("expected IPv6 address")
        if removing and any(r.get("pref-source") == str(addr.ip) for r in c["routes"]):
            raise ValueError("Remove or change routes that use this preferred source first")
        if removing and addr.version==4:
            from openros_serial_access import check_detach as serial_check
            from openros_socks import check_detach as socks_check
            serial_check({dev},address=str(addr.ip))
            socks_check({dev},address=str(addr.ip))
        row = address(dev, str(addr), removing)
        if row in c["addresses"]:
            c["addresses"].remove(row)
        if not removing:
            c["addresses"].append(row)
        return {"interface": dev, "address": row[1]}
    raise ValueError("Unknown network operation")


def dispatch(argv):
    """Handle the stateful subset before the legacy argparse command tree."""
    args, kv = [], {}
    output_json = False
    remaining = iter(argv)
    for token in remaining:
        if token in ("--json", "--as-value"):
            output_json = True
        elif token == "--allow-remote":
            kv["allow-remote-requests"] = "yes"
        elif token.startswith("--"):
            kv[token[2:]] = next(remaining, "")
        elif re.match(r"^[a-zA-Z][a-zA-Z0-9_-]*=", token) or (
                (args[:2] in (["ip", "dhcp-server"], ["ip", "dhcp-client"], ["ip", "route"], ["ipv6", "route"]) or
                 args[:3] == ["ip", "dns", "static"]) and token.startswith(".id=")):
            k, v = token.split("=", 1)
            if k in kv and args[1:2] in (["route"], ["static"]):
                raise ValueError("Duplicate route parameter")
            if k in kv and (args[:2] in (["ip", "dhcp-server"], ["ip", "dhcp-client"])
                            or args[:3] == ["ip", "dns", "static"]):
                raise ValueError("duplicate DHCP or DNS parameter")
            kv[k] = v
        else:
            args.append(token)
    menu, sub, action = (args + [""] * 3)[:3]
    if menu == "interface":
        if not (sub in ("set", "enable", "disable", "remove", "wireguard")
                or sub == "add" and action in KINDS
                or sub == "bridge" and action == "port"
                or sub in KINDS | {"ethernet"} and action in ("add", "set", "remove", "enable", "disable")):
            return False
    elif not (menu == "ip" and sub in ("dns", "dhcp-client", "dhcp-server", "pool")
              or menu in ("ip", "ipv6") and sub in ("address", "route") and action in ("add", "remove")
              or menu in ("ip", "ipv6") and sub == "route" and action in ("set", "enable", "disable")
              or (menu, sub, action) in (("ip", "vrf", "add"), ("queue", "simple", "add"), ("routing", "static", "add"))):
        return False
    with Path("/run/openros-network.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        c = load()
        before = json.dumps(c)
        route_undo = []
        result = edit(c, args, kv, route_undo)
        if json.dumps(c) != before:
            # Keep insertion order for dependent links and DHCP matcher priority.
            try:
                atomic(STATE, json.dumps(c, indent=2) + "\n")
            except OSError:
                if sub in ("route", "static"):
                    previous = json.loads(before)
                    # A directory fsync may fail after atomic rename. Keep disk
                    # and kernel aligned even if restoring the old file fails.
                    if load()["routes"] == c["routes"]:
                        try:
                            atomic(STATE, json.dumps(previous, indent=2) + "\n")
                        except OSError:
                            if load()["routes"] != previous["routes"]:
                                raise ValueError("Route changes remain installed. Could not restore saved routes") from None
                    if load()["routes"] != previous["routes"]:
                        raise ValueError("Saved routes changed concurrently. Review the affected route")
                    _rollback_routes(route_undo, previous)
                if menu == "ip" and sub == "dhcp-client":
                    from openros_dhcp_client import restore
                    restore(c, load())
                if menu == "ip" and sub in ("dhcp-server", "dns", "pool"):
                    # An fsync failure can occur either side of the rename.
                    # Bring the services back to the state actually on disk.
                    restart_dns(load())
                raise
        if output_json or result is not None:
            print(json.dumps(result, indent=None if output_json else 2))
    return True


def boot():
    from openros_quick_network import recover, guard_replay
    recover()
    from openros_crl import publish_trust
    publish_trust()
    from openros_firewall import replay
    from openros_ipv6 import boot_bridge
    import openros_switching as switching
    from openros_sections import _load as section_settings
    replay()
    boot_bridge()
    import openros_eoip
    import openros_switch_chip
    openros_eoip.prepare()
    openros_switch_chip.protect()
    c = load()
    guard_replay(c)
    config = STATE.with_name("config.json")
    system = json.loads(config.read_text()) if config.exists() else {}
    if system:
        identity = system.get("identity", "openros")
        command("hostname", identity)
        Path("/etc/hostname").write_text(identity + "\n")
    errors = []

    def attempt(fn, *args):
        try:
            fn(*args)
        except (ValueError, KeyError, OSError, subprocess.SubprocessError) as exc:
            errors.append(str(exc))
            print(f"OpenROS {fn.__name__}: {exc}", file=sys.stderr)

    # Keys may be replayed in a different JSON order after backup/restore.
    pending = list(c["links"].values())
    while pending:
        d = next((item for item in pending if not any(
            dep["name"] == item.get("link") for dep in pending)), pending[0])
        pending.remove(d)
        attempt(create_link, d)
    for dev, values in c["settings"].items():
        attempt(set_link, dev, values)
    # The L3 forwarding switch does not block Ethernet forwarding. If a
    # bridge policy cannot be applied, leave its ports detached at boot.
    for policy in section_settings()["tables"].get(switching.SETTINGS, []):
        switching.apply(switching.SETTINGS, None, policy)
    from openros_wifi_ports import reserved
    from openros_lines import owns as dedicated
    from openros_switch_rules import boot as switch_rules_boot
    from openros_fabric import owns as fabric_port
    switch_rules_boot()
    for dev, bridge in c["ports"].items():
        if reserved(dev) or dedicated(dev) or fabric_port(dev):
            raise ValueError("Cannot replay an unmanaged bridge attachment on a dedicated port")
        attempt(command, "ip", "link", "set", "dev", name(dev), "master", name(bridge))
    openros_switch_chip.boot()
    for dev, addr in c["addresses"]:
        attempt(address, dev, addr)
    clients = dict(c["dhcp"])
    physical = sorted(x.name for x in Path("/sys/class/net").iterdir() if (x / "device").exists())
    if physical:
        from openros_pppoe import owns
        wan = physical[0]
        if ((Path("/sys/class/net") / wan / "device/driver").resolve().name != "cdc_mbim"
                and not owns(wan) and not reserved(wan) and not dedicated(wan) and not fabric_port(wan)
                and not any(n == wan and ":" not in a for n, a in c["addresses"])
                and wan not in c["servers"] and wan not in c["ports"] and wan not in c["dhcp-client-removed"]):
            clients.setdefault(wan, True)
    for dev, enabled in clients.items():
        if enabled and not yes(c["settings"].get(dev, {}).get("disabled", "no")):
            attempt(dhcp_client, dev, True, c)
    for r in c["routes"]:
        attempt(route, r)
    from openros_leases import restore as restore_leases
    attempt(restore_leases, c)
    attempt(restart_dns, c)
    for p in c["peers"].values():
        attempt(apply_peer, p)
    for q in c["queues"].values():
        attempt(shape, q)
    if Path("/etc/openros/mpls.json").is_file() or Path("/etc/openros/bgp-vpls.json").is_file():
        from openros_mpls import boot as mpls_boot
        attempt(mpls_boot)
    if Path("/etc/openros/mpls-mangle.json").is_file():
        from openros_mpls_mangle import boot as mpls_mangle_boot
        attempt(mpls_mangle_boot)
    from openros_mpls_vpls import boot as vpls_boot
    attempt(vpls_boot)
    if system.get("frr_enabled"):
        attempt(command, "/usr/local/bin/openros", "service", "frr", "start")
    if errors:
        atomic(Path("/run/openros-replay-errors"), "\n".join(errors) + "\n")
        raise SystemExit("OpenROS: configuration replay incomplete, forwarding disabled")


if __name__ == "__main__":
    if sys.argv[1:] == ["boot"]:
        boot()
    elif sys.argv[1:] == ["dns"]:
        restart_dns(load())
    else:
        raise SystemExit("expected boot or dns")
