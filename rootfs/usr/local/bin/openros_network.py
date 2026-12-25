# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Validated live network operations and boot replay for OpenROS."""
from __future__ import annotations

import base64
from contextlib import suppress
import fcntl
import hashlib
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
    try:
        cp = subprocess.run([str(x) for x in args], input=stdin, text=True,
                            capture_output=True, timeout=20)
    except subprocess.TimeoutExpired:
        # The command line may name a secret, so it is not repeated.
        raise ValueError(f"{args[0]} did not answer within 20 seconds") from None
    if cp.returncode:
        raise ValueError(cp.stderr.strip() or cp.stdout.strip() or f"{args[0]} failed")
    return cp.stdout.strip()


# What the ip command says when a thing, or the interface it was on, is not there.
GONE = ("Cannot find device", "Cannot assign requested address", "address not found", "No such file or directory")


def delete(*args):
    """Delete a saved thing from the kernel. It may have gone with its interface already."""
    try:
        command(*args)
    except ValueError as exc:
        if not any(text in str(exc) for text in GONE):
            raise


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
    # Addresses that are kept but are not on their interface.
    state.setdefault("addresses-off", [])
    # The address at the other end of a link, {interface: {10.0.0.1/32: 10.0.0.9}}.
    state.setdefault("address-peers", {})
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
    # A peer without allowed addresses is kept, and no traffic goes to it, as on the reference.
    out = {"interface": name(kv.get("interface")), "public-key": pub,
           "allowed-address": ",".join(str(ip.ip_network(s, strict=False)) for s in allowed.split(",") if s)}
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
    from openros_peer_names import host_name
    if p.get("endpoint") and not host_name(p):
        # wg would wait for a name. The scheduler looks it up.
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
    from openros_serial_access import check_detach
    check_detach({dev}, public=public, allowed=allowed(peer))
    apply_peer(peer)
    old = c["peers"].get(dev + "/" + public)
    c["peers"][dev + "/" + public] = peer
    settle_peers(c, dev, allowed(old) if old else ())


def allowed(peer):
    return [cidr for cidr in peer["allowed-address"].split(",") if cidr]


def settle_peers(c, dev=None, freed=()):
    """A network that several peers of an interface name stays with the first of them. The kernel gives it to the last,
    so that a new peer would take the traffic of another. freed: networks that a peer had until now."""
    found = [peer for peer in c["peers"].values() if dev in (None, peer["interface"])]
    names = [(peer["interface"], cidr) for peer in found for cidr in allowed(peer)]
    taken = set()
    for peer in found:
        own = [(peer["interface"], cidr) for cidr in allowed(peer)]
        if any(names.count(entry) > 1 or entry[1] in freed for entry in own):
            command("wg", "set", name(peer["interface"]), "peer", key(peer["public-key"]), "allowed-ips",
                    ",".join(cidr for at, cidr in own if (at, cidr) not in taken))
        taken.update(own)


def waits(parent):
    """Whether a VLAN on this interface cannot come up yet. The kernel brings it up together with the interface."""
    try:
        return not int((Path("/sys/class/net") / name(parent) / "flags").read_text(), 16) & 1
    except (OSError, ValueError):
        return False


def own_link_local(link, conf=Path("/proc/sys/net/ipv6/conf")):
    """Give a GRE tunnel without a local address something to make its link-local address from. The kernel would take an
    IPv4 address of the router, and there is none yet when the router starts."""
    if link["kind"] != "tunnel" or link.get("proto", "gre") != "gre" or link.get("local") or not (conf / link["name"]).is_dir():
        return
    secret(link["name"], conf)


def secret(dev, conf):
    from openros_disk_types import machine
    digest = hashlib.sha256(f"{machine()} {dev}".encode()).hexdigest()
    (conf / dev / "stable_secret").write_text(":".join(digest[at:at + 4] for at in range(0, 32, 4)))


def came_up(link, conf=Path("/proc/sys/net/ipv6/conf")):
    """The kernel takes the link-local address of a WireGuard interface away whenever it comes up. Routing protocols need one."""
    if link.get("kind") != "wireguard" or not (conf / link["name"]).is_dir():
        return
    from openros_ipv6_address import without_link_local
    if not without_link_local(link["name"]):
        with suppress(OSError):
            secret(link["name"], conf)
            # The secret sets the mode already. Only a change of it makes the kernel add the address.
            for mode in "12":
                (conf / link["name"] / "addr_gen_mode").write_text(mode)


def arrived(link):
    """Whether an interface may come up. A tunnel to a name stays down until it has an address."""
    if link.get("kind") != "tunnel":
        return True
    from openros_interfaces import way
    return way(link["name"], link)[1]


def create_link(d, index=None):
    n, kind = name(d["name"]), d["kind"]
    if kind not in KINDS:
        raise ValueError("unknown link kind")
    from openros_rename import free
    free(n)
    args = ["ip", "link", "add"]
    if kind in ("vlan", "macvlan", "ipvlan"):
        args += ["link", name(d.get("link"))]
    typ = {"bonding": "bond", "tunnel": d.get("proto", "gre")}.get(kind, kind)
    args += ["name", n, *(["index", str(index)] if index else []), "type", typ]
    if kind == "veth":
        args += ["peer", "name", name(d["peer"])]
    elif kind == "vlan":
        args += ["id", number(d.get("vlan-id"), 1, 4094)]
    elif kind == "vxlan":
        args += ["id", number(d.get("vni"), 1, 16777215), "dstport", number(d.get("port", 4789), 1, 65535), "noudpcsum"]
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
        from openros_names import place
        for k in ("remote", "local"):
            if k in d:
                args += [k, place(n, d[k], 6 if typ.startswith("ip6") else 4)]
    elif kind == "vrf":
        args += ["table", number(d.get("table"), 1, 4294967295)]
    command(*args)
    try:
        if kind == "bridge" and re.fullmatch(r"[0-9a-f]{16}", str(d.get("quick-owner", ""))):
            command("ip", "link", "set", "dev", n, "alias", "openros-qs-" + d["quick-owner"])
        if kind == "wireguard":
            command("wg", "set", n, "private-key", KEYS / (n + ".key"), "listen-port", d["listen-port"])
        own_link_local(d)
        if not d.get("disabled", False) and not (kind == "vlan" and waits(d["link"])) and arrived(d):
            command("ip", "link", "set", "dev", n, "up")
            came_up(d)
        if kind == "tunnel":
            from openros_keepalive import start
            start()
    except Exception:
        command("ip", "link", "del", "dev", n)
        raise


def unlisted(n):
    """Interfaces and interface lists share their names."""
    from openros_sections import _load as sections
    with suppress(OSError):
        if any(row.get("name") == n for row in sections()["tables"].get("interface/list", ())):
            raise ValueError(f"failure: already have interface list with name {n}")


def add_link(c, kind, kv):
    from openros_rename import service
    n = name(kv.get("name"))
    unlisted(n)
    # The interface of a service may be away now, such as that of a PPP user.
    if n in c["links"] or (Path("/sys/class/net") / n).exists() or service(n):
        raise ValueError(f"failure: already have interface with name {n}")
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
        comment = note(kv.get("comment", ""))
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
        if kind == "vrf":
            keep(c, "vrf-comments", n, comment)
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


def _vrf_members(c, value, owner):
    """Interfaces named for a VRF. One that belongs to a bridge or another VRF is not taken away from it."""
    wanted = [name(part.strip()) for part in value.split(",")] if value not in ("", "none") else []
    if len(set(wanted)) != len(wanted):
        raise ValueError("Name each interface once")
    for dev in wanted:
        link = Path("/sys/class/net") / dev
        if not link.exists():
            raise ValueError(f"There is no interface {dev}. Interface lists cannot be in a VRF yet")
        master = (link / "master").resolve().name if (link / "master").exists() else c["ports"].get(dev, owner)
        if master != owner:
            raise ValueError(f"{dev} belongs to {master}. Remove it there first")
    return wanted


def _join_vrf(c, owner, wanted):
    """Members are kept like bridge ports, so that they return after a restart."""
    now, done = [dev for dev, master in c["ports"].items() if master == owner], []

    def move(verb, dev):
        link_action(c, ["bridge", "port", verb], {"interface": dev, **({"bridge": owner} if verb == "add" else {})})

    try:
        for verb, devices in (("remove", [d for d in now if d not in wanted]), ("add", [d for d in wanted if d not in now])):
            for dev in devices:
                move(verb, dev)
                done.append((verb, dev))
    except Exception:
        for verb, dev in reversed(done):
            move("remove" if verb == "add" else "add", dev)
        raise


def _free_table(c):
    from openros_routing_rules import TABLE, number as table_number
    from openros_sections import _load
    used = {str(link.get("table")) for link in c["links"].values()}
    used |= {str(table_number(row)) for row in _load()["tables"].get(TABLE, [])}
    return next(str(n) for n in range(1001, 65536) if str(n) not in used)


def add_vrf(c, kv):
    fields = dict(kv)
    members = _vrf_members(c, fields.pop("interfaces", ""), None)
    if fields.keys() - {"name", "table", "disabled", "comment"}:
        raise ValueError("A VRF takes name, interfaces, table, comment and disabled")
    if not fields.get("table"):
        fields["table"] = _free_table(c)
    link = add_link(c, "vrf", fields)
    try:
        _join_vrf(c, link["name"], members)
    except Exception:
        command("ip", "link", "del", "dev", link["name"])
        c["links"].pop(link["name"])
        raise
    return {**link, **({"interfaces": ",".join(members)} if members else {})}


def vrf_names(c):
    """The VRFs in the order of their list. A new one is the first."""
    return [n for n, link in reversed(c["links"].items()) if link["kind"] == "vrf"]


def move_vrf(c, n, fields):
    """Give a VRF another place in the list: in front of the one that before names, or the last. No other link moves,
    because each is made after those it is built on when the router starts."""
    order, before = vrf_names(c), fields.get("before", "")
    if set(fields) != {"before"} or before and before not in order:
        raise ValueError("Give the VRF that comes next as before, or nothing for the last place")
    if before != n:
        order.remove(n)
        order.insert(order.index(before) if before else len(order), n)
        places = iter(reversed(order))
        moved = {key: c["links"][key] for key in (next(places) if link["kind"] == "vrf" else other for other, link in c["links"].items())}
        c["links"].clear()
        c["links"].update(moved)
    return {"name": n}


def set_vrf_table(c, n, table):
    """Give a VRF another table. Linux fixes the table when it makes the device, so the device is made again under its
    name and its number, and gets its interfaces and routes back."""
    link = c["links"][n]
    wanted = {**link, "table": str(number(table, 1, 4294967295))}
    if wanted == link:
        return
    _table_id({"links": {**c["links"], n: wanted}}, n)
    if int(wanted["table"]) in routing_tables().values():
        raise ValueError("A table of /routing/table has this number")
    import openros_mpls as mpls
    if any(row.get("vrf") == n and not row.get("disabled") for path in (mpls.LOCAL, mpls.REMOTE) for row in mpls.DB.load()[path]):
        raise ValueError("Disable the MPLS mappings of this VRF first")
    here = Path("/sys/class/net") / n
    index = int((here / "ifindex").read_text())
    members = sorted(entry.name.removeprefix("lower_") for entry in here.glob("lower_*"))

    def make(old, new):
        if here.exists():
            command("ip", "link", "del", "dev", n)
        # Routes without an interface, and those of the routing daemons, would stay in the table that nobody uses now.
        for family in ("-4", "-6"):
            delete("ip", family, "route", "flush", "table", old["table"])
        create_link(new, index)
        c["links"][n] = new
        for dev in members:
            command("ip", "link", "set", "dev", dev, "master", n)
            settle_addresses(c, dev)
        for row in c["routes"]:
            if row.get("routing-table") == n and not row.get("disabled"):
                route(row, config=c)

    try:
        make(link, wanted)
    except Exception:
        make(wanted, link)
        raise


def set_vrf(c, action, args, kv):
    fields = dict(kv)
    n = name(args.pop(0) if args else fields.pop("numbers", None) or fields.pop("name", None))
    if c["links"].get(n, {}).get("kind") != "vrf":
        raise ValueError(f"There is no VRF {n}")
    if action == "move" and not args:
        return move_vrf(c, n, fields)
    if (args or fields.keys() - {"interfaces", "table", "disabled", "comment"} or action == "set" and not fields
            or action != "set" and fields):
        raise ValueError("Only interfaces, table, comment and disabled can be changed on a VRF")
    if "table" in fields:
        set_vrf_table(c, n, fields["table"])
    if "comment" in fields:
        keep(c, "vrf-comments", n, note(fields["comment"]))
    before = [dev for dev, master in c["ports"].items() if master == n]
    if "interfaces" in fields:
        _join_vrf(c, n, _vrf_members(c, fields["interfaces"], n))
    try:
        if action != "set" or "disabled" in fields:
            link_action(c, [action, n], {"disabled": fields["disabled"]} if "disabled" in fields else {})
    except Exception:
        _join_vrf(c, n, before)
        raise
    if c.get("dns", {}).get("vrf") == n:
        restart_dns(c)
    return {"name": n, "interfaces": ",".join(sorted(dev for dev, master in c["ports"].items() if master == n))}


def set_link(n, values, c=None):
    link = (c or load())["links"].get(n, {}) if "disabled" in values and not yes(values["disabled"]) else {}
    if link and not arrived(link):
        values = {**values, "disabled": "yes"}
    args = ["ip", "link", "set", "dev", name(n)]
    if "mtu" in values:
        args += ["mtu", number(values["mtu"], 68, 65535)]
    if "mac-address" in values:
        args += ["address", values["mac-address"]]
    if "disabled" in values:
        args += ["down" if yes(values["disabled"]) else "up"]
    if len(args) > 5:
        command(*args)
    if "disabled" in values and not yes(values["disabled"]):
        # A port that nobody had configured is kept from router advertisements until somebody uses it.
        from openros_interfaces import hear
        hear(n)
        came_up(link)


def check_features(related):
    """Refuse while another OpenROS feature holds one of these devices by name."""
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


def check_clients(c, related):
    if any(c["dhcp"].get(iface) or Path(f"/run/udhcpc.{iface}.pid").exists() for iface in related):
        raise ValueError("remove or disable dependent DHCP clients first")


def restore_link(c, n):
    """Put back what OpenROS keeps on a device that was just made again."""
    set_link(n, c["settings"].get(n, {}), c)
    if n in c["ports"]:
        command("ip", "link", "set", "dev", n, "master", name(c["ports"][n]))
    for dev, addr in c["addresses"]:
        if dev == n:
            address(dev, addr)
    for row in c["routes"]:
        # The kernel dropped every route through the old device. One that is still there is left alone.
        route(row, config=c)
    if n in c["queues"]:
        shape(c["queues"][n])
    if n in c["servers"]:
        restart_dns(c)


def remake_link(c, n, values):
    """Change the tag or the parent of a VLAN.

    The kernel fixes both when it makes the device, so the device is made again under the same name
    and its settings, bridge port, addresses and routes are put back.
    """
    link = c["links"].get(n)
    if link is None or link["kind"] != "vlan":
        raise ValueError("Only a VLAN that OpenROS created can change its tag or parent")
    wanted = dict(link)
    if "vlan-id" in values:
        wanted["vlan-id"] = str(number(values["vlan-id"], 1, 4094))
    if "link" in values:
        wanted["link"] = name(values["link"])
        if wanted["link"] == n or not (Path("/sys/class/net") / wanted["link"]).exists():
            raise ValueError("expected an existing parent interface")
    if wanted == link:
        return link
    check_features({n})
    if any(other.get("link") == n for other in c["links"].values()):
        raise ValueError("remove the interfaces made on this VLAN first")
    check_clients(c, {n})
    # Whoever watches the interface knows it by its number, so it keeps that.
    try:
        index = int((Path("/sys/class/net") / n / "ifindex").read_text())
    except (OSError, ValueError):
        index = None
    command("ip", "link", "del", "dev", n)
    try:
        create_link(wanted, index)
    except Exception:
        create_link(link, index)
        restore_link(c, n)
        raise
    c["links"][n] = wanted
    restore_link(c, n)
    return wanted


def peer_of(c, dev, addr):
    """The other end that an address of a point-to-point link names, or None."""
    return c.get("address-peers", {}).get(dev, {}).get(addr)


def address(dev, addr, removing=False, saved=False, peer=None):
    if not removing:
        from openros_pppoe import guard_interface
        guard_interface(dev)
    cidr = str(ip.ip_interface(addr))
    from openros_vrrp import virtual
    if virtual(dev):
        # It has its addresses while this router is the master, and keepalived puts them there.
        return [name(dev), cidr]
    if not (Path("/sys/class/net") / name(dev)).exists():
        from openros_interfaces import wires
        from openros_ppp_follow import dialed
        if dev in wires() or dev in dialed():
            return [dev, cidr]  # A wire or a link that the router dials gets its addresses together with its device.
    from openros_ipv6_address import flags
    # Linux makes the route to the other end itself.
    where = [cidr.split("/")[0], "peer", peer + "/32"] if peer else [cidr]
    if removing:
        (delete if saved else command)("ip", "addr", "del", *where, "dev", name(dev))
    else:
        command("ip", "addr", "replace", *where, "dev", name(dev), *flags(dev, cidr))
    return [dev, cidr]


ROUTE_FIELDS = {"dst-address", "gateway", "interface", "pref-source", "routing-table",
                "metric", "distance", "blackhole", "disabled", "comment", "scope", "target-scope", "check-gateway"}
# The scope of a connected network. A gateway is looked up among routes of at most the target scope.
CONNECTED_SCOPE = 10
ROUTE_SCHEMA = ("*dst-address gateway interface routing-table pref-source #distance #metric ?blackhole check-gateway "
                "?disabled comment #scope #target-scope !immediate-gateway !belongs-to !afi !?dynamic !?active "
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


def routing_tables():
    """The Linux numbers of the tables from /routing/table, by name."""
    from openros_routing_rules import TABLE, number as table_number
    from openros_sections import STORE as SECTIONS
    try:
        rows = json.loads(SECTIONS.read_text())["tables"].get(TABLE, [])
        return {row["name"]: table_number(row) for row in rows}
    except (OSError, ValueError, LookupError, TypeError):
        return {}


def route_table(config, table):
    """The Linux table of a route: main, the one of a VRF or one from /routing/table. None when there is no such table."""
    if table == "main" or config.get("links", {}).get(table, {}).get("kind") == "vrf":
        return _table_id(config, table)
    return routing_tables().get(table)


def table_routes(table):
    return [row for row in load().get("routes", []) if row.get("routing-table", "main") == table]


def rename_table(old, new):
    """The routes, and those of DHCP clients, follow a table from /routing/table that gets another name."""
    def moved(row):
        return ",".join(re.sub(rf"^{re.escape(old)}(?=:|$)", new, word) for word in row.get("default-route-tables", "").split(","))
    if not table_routes(old) and all(moved(row) == row.get("default-route-tables", "") for row in load().get("dhcp-clients", {}).values()):
        return
    with Path("/run/openros-network.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        config = load()
        rows = [row for row in config["routes"] if row.get("routing-table") == old]
        for row in rows:
            row["routing-table"] = new
        for row in config.get("dhcp-clients", {}).values():
            if row.get("default-route-tables"):
                row["default-route-tables"] = moved(row)
        atomic(STATE, json.dumps(config, indent=2) + "\n")


def _metric(row):
    return row.get("metric", 1024 if ":" in row["dst-address"] else 0)


def _priority(row):
    """The metric of a route in Linux. A route without a distance has the distance 1, and shares it with one that says so."""
    return 0 if _metric(row) == 1 and ":" not in row["dst-address"] else _metric(row)


def _route_key(row):
    return row["dst-address"], row.get("routing-table", "main"), _priority(row)


def _route_record(config, attrs, version=None, *, kept=False):
    """One route as it is saved. A kept one may name a table that is gone. It then is in no table of the kernel."""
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
        if not isinstance(table, str) or not re.fullmatch(r"[\w.-]{1,32}", table):
            raise ValueError("Expected the name of a routing table")
        if route_table(config, table) is None and not kept:
            raise ValueError("Choose main, a VRF or a table from /routing/table")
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
    for key in ("scope", "target-scope"):
        if attrs.get(key) not in (None, ""):
            row[key] = number(attrs[key], 0, 255)
    if attrs.get("check-gateway") not in (None, ""):
        from openros_route_check import METHODS
        if attrs["check-gateway"] not in METHODS:
            raise ValueError("Expected check-gateway to be " + ", ".join(METHODS))
        row["check-gateway"] = attrs["check-gateway"]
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
    ids, slots = set(), {}
    for row in rows:
        normalized = _route_record(config, row, kept=True)
        if ".id" not in row and row.get("gateway"):
            # Older records stored a literal IPv6 spelling while the kernel
            # received the equivalent compressed address.
            normalized["gateway"] = row["gateway"]
        if (normalized != row or any(type(v) is not type(normalized[k]) for k, v in row.items())
                or ".id" not in row and row.keys() - {"dst-address", "gateway", "interface"}):
            raise ValueError("Invalid stored route fields")
        ident = _route_id(row)
        if ident in ids:
            raise ValueError("Duplicate route ID or destination, table and metric")
        ids.add(ident)
        if row.get("disabled"):
            continue
        others = slots.setdefault(_route_key(row), [])
        for other in others:
            if row.get("blackhole") or other.get("blackhole") or _way(row) == _way(other):
                raise ValueError("Duplicate route ID or destination, table and metric")
            if row.get("pref-source") != other.get("pref-source"):
                raise ValueError("Routes that share their traffic need the same preferred source")
        others.append(row)


def _way(row):
    return row.get("gateway"), row.get("interface")


def sharing(config):
    """The routes with the same destination, table and distance as another one. Linux spreads the traffic over them."""
    groups = {}
    for row in config["routes"]:
        if not row.get("disabled"):
            groups.setdefault(_route_key(row), []).append(row)
    return [row for group in groups.values() if len(group) > 1 for row in group]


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


def _kernel_routes(version, prefix=None):
    # Numeric table/protocol values are stable even with local rt_tables aliases.
    result = []
    for raw in json.loads(command("ip", "-j", "-d", "-N", "-" + str(version), "route", "show", "table", "all",
                                  *(("exact", prefix) if prefix else ()))):
        table = str(raw.get("table", "main"))
        if table in ("local", "255", "default", "253"):
            continue
        dst = raw.get("dst", "default")
        if dst == "default":
            dst = "0.0.0.0/0" if version == 4 else "::/0"
        item = {**raw, "dst": str(ip.ip_network(dst, strict=False)), "table": "254" if table == "main" else table}
        proto = str(item.get("protocol", "boot"))
        item["protocol"] = {"2": "kernel", "3": "boot", "4": "static", "9": "ra", "16": "dhcp",
                            "186": "bgp", "187": "isis", "188": "ospf", "189": "rip", "248": "vpn"}.get(proto, proto)
        kind = str(item.get("type", "unicast"))
        item["type"] = {"1": "unicast", "6": "blackhole", "7": "unreachable",
                        "8": "prohibit", "9": "throw"}.get(kind, kind)
        result.append(item)
    return result


def _used(row):
    """What the kernel gets of a route. One that drops its packets may keep a gateway, for when it stops doing that."""
    return {key: value for key, value in row.items() if key not in ("gateway", "interface")} if row.get("blackhole") else row


def _same_route(row, live):
    row = _used(row)
    # A route with the same prefix can belong to an entirely different service.
    return (live["type"] == ("blackhole" if row.get("blackhole") else "unicast")
            and live["protocol"] == ("static" if ".id" in row else "boot")
            and live.get("gateway", "") == (str(ip.ip_address(row["gateway"])) if row.get("gateway") else "")
            and (not row.get("interface") or live.get("dev") == row["interface"])
            and live.get("prefsrc", "") == row.get("pref-source", "")
            and "onlink" not in live.get("flags", []) and live.get("weight", 1) == 1
            and not any(k in live for k in ("nexthops", "nhid", "encap", "via", "from", "tos", "expires",
                                             "metrics", "mtu", "advmss", "realm", "realms")))


def _ways(live):
    """The ways of a route in the kernel, each as a route of its own."""
    hops = live.get("nexthops")
    if not hops:
        return [live]
    return [{**{key: value for key, value in live.items() if key != "nexthops"}, "flags": [], **hop} for hop in hops]


def _slot(live):
    return live["dst"], live["table"], int(live.get("metric", 0))


def _live_slot(row, config):
    table = row.get("routing-table", "main")
    return row["dst-address"], str(route_table(config, table) or "no table " + table), _priority(row)


def _at(slot):
    return [row for row in _kernel_routes(ip.ip_network(slot[0]).version, slot[0]) if _slot(row) == slot]


class _Table:
    """The kernel's routes, read once for many questions. A destination that changed since is asked for by itself."""
    def __init__(self):
        self.known, self.changed = {}, set()

    def at(self, slot):
        if slot[0] in self.changed:
            return _at(slot)
        version = ip.ip_network(slot[0]).version
        if version not in self.known:
            self.known[version] = {}
            for row in _kernel_routes(version):
                self.known[version].setdefault(_slot(row), []).append(row)
        return self.known[version].get(slot, [])


def _occupied(row, config, kernel=None):
    table = row.get("routing-table", "main")
    slot = _live_slot(row, config)
    if config.get("links", {}).get(table, {}).get("kind") == "vrf":
        dev = json.loads(command("ip", "-j", "-d", "link", "show", "dev", table))
        info = dev[0].get("linkinfo", {}) if len(dev) == 1 else {}
        if info.get("info_kind") != "vrf" or str(info.get("info_data", {}).get("table")) != slot[1]:
            raise ValueError("Managed VRF is missing or its kernel table has changed")
    return kernel.at(slot) if kernel else _at(slot)


def usable(row):
    """False for a route that is kept and cannot be in the table: it names no way out, or its gateway
    may only be looked up among routes of a smaller scope than a connected network has."""
    if row.get("blackhole") or row.get("interface") and not row.get("gateway"):
        return True
    return bool(row.get("gateway")) and int(row.get("target-scope", CONNECTED_SCOPE)) >= CONNECTED_SCOPE


def route(r, removing=False, *, config=None, new=False, kernel=None):
    """Replay or undo one exact route. Never replace an existing Linux route, unless it is made of routes kept here:
    those with the same destination, table and distance are one route with several ways. kernel: a _Table, for many routes."""
    if r.get("disabled") is True:
        return False
    config = load() if config is None else config
    row = _used(_route_record(config, r, kept=True))
    if row.get("disabled") or not usable(row):
        return False
    if row.get("interface") and not (Path("/sys/class/net") / row["interface"]).exists():
        from openros_ppp_follow import dialed
        if row["interface"] in dialed():
            return False  # It gets the route when it is connected.
    prefix = ip.ip_network(row["dst-address"])
    table = route_table(config, row.get("routing-table", "main"))
    if table is None:
        return False
    if not removing:
        from openros_keepalive import lost
        if lost(row):
            return False
    if row.get("check-gateway", "none") != "none" and not removing:
        import openros_route_check as check
        if check.target(row):
            check.start()
            if check.silent(row):
                return False
    from openros_mpls import check_route
    check_route(prefix, table)
    occupied = _occupied(row, config, kernel)
    ways = _ways(occupied[0]) if len(occupied) == 1 else []
    mine = [way for way in ways if _same_route(row, way)]
    others = [way for way in ways if way not in mine]
    if occupied:
        slot = _live_slot(row, config)
        kept = others and [other for other in config["routes"] if ".id" in other and not other.get("disabled")
                           and other["dst-address"] == slot[0] and _live_slot(other, config) == slot]
        if (not ways or mine and new or others and (row.get("blackhole") or not (removing and mine) and not all(
                any(_same_route(other, way) for other in kept) for way in others))):
            raise ValueError("A conflicting or externally modified route occupies this table, prefix and metric")
        if bool(mine) != removing:
            return False
    elif removing:
        return False
    if kernel:
        kernel.changed.add(row["dst-address"])
    # A way through an interface that is off keeps Linux from taking the others. It comes back with the interface.
    others = [way for way in others if "dead" not in way.get("flags", ())]
    args = ["ip", "-" + str(prefix.version), "route", "replace" if others else "del" if removing else "add"]
    if row.get("blackhole"):
        args.append("blackhole")
    args += [str(prefix), "table", table, "proto", "static" if ".id" in row else "boot", "metric", _priority(row)]
    if others:
        import openros_route_check as check
        if row.get("pref-source"):
            args += ["src", row["pref-source"]]
        ways = [[word for key, value in (("via", way.get("gateway")), ("dev", way.get("dev"))) if value for word in (key, value)]
                for way in others]
        if not removing:
            ways.append([word for key, value in (("via", row.get("gateway")), ("dev", row.get("interface"))) if value
                         for word in (key, value)])
            check.start()
        for way in ways:
            args += ["nexthop", *way] if len(ways) > 1 else way
        return _install(args, row, removing)
    if row.get("gateway"):
        args += ["via", row["gateway"]]
    device = row.get("interface") or (mine[0].get("dev") if removing and not row.get("blackhole") else None)
    if device:
        if (not removing and device != row.get("routing-table")
                and config.get("links", {}).get(row.get("routing-table"), {}).get("kind") == "vrf"):
            links = json.loads(command("ip", "-j", "link", "show", "dev", name(device)))
            if len(links) != 1 or links[0].get("master") != row["routing-table"]:
                raise ValueError("The outgoing device is not attached to the selected VRF")
        args += ["dev", name(device)]
    if row.get("pref-source"):
        args += ["src", row["pref-source"]]
    return _install(args, row, removing)


def _install(args, row, removing):
    try:
        command(*args)
    except ValueError as exc:
        # A gateway on none of the router's networks, or an interface that is off: the route is kept, and is in no
        # table until that changes.
        if removing or not re.search(r"is not up|Network is down" if not row.get("gateway") else
                                     r"invalid gateway|is unreachable|No route to host|is not up|Network is down", str(exc)):
            raise
        return False
    return True


def settle_addresses(c, dev):
    """Put the link-local addresses that were given to an interface on it again. Linux drops those when the interface
    is turned off, and keeps the others because of keep_addr_on_down."""
    for named, cidr in c["addresses"]:
        if named == dev and ip.ip_interface(cidr).version == 6 and ip.ip_interface(cidr).ip.is_link_local:
            try:
                address(dev, cidr)
            except (ValueError, OSError, subprocess.SubprocessError):
                pass


def settle_routes(c, rows=None):
    """Try the kept routes again, or some of them. A new address may have put the gateway of one within reach, and
    Linux drops the routes through an interface that is turned off, and those whose preferred source went with it."""
    kernel = _Table()
    for row in c["routes"] if rows is None else rows:
        if (not row.get("blackhole") or row.get("pref-source")) and not row.get("disabled"):
            try:
                route(row, config=c, kernel=kernel)
            except (ValueError, OSError, subprocess.SubprocessError):
                pass


def route_rows(version):
    config = load()
    owners = _quick_routes()
    tables = {"254": "main", **{str(ident): table for table, ident in routing_tables().items()}}
    for dev, link in config["links"].items():
        if link.get("kind") == "vrf" and str(link.get("table")) not in ("253", "254", "255"):
            tables[str(link.get("table"))] = dev
    pending = [(_live_slot(r, config), r) for r in config["routes"] if ip.ip_network(r["dst-address"]).version == version]
    observed = _kernel_routes(version)
    from collections import Counter
    counts = Counter(_slot(item) for item in observed)
    output = []

    def gone(saved):
        if saved.get("check-gateway", "none") == "none":
            return False
        from openros_route_check import silent
        return silent(saved)

    def append(row, item):
        managed = row is not None
        saved = row or {}
        table = tables.get(item.get("table"), item.get("table")) if item else saved.get("routing-table", "main")
        dst = item.get("dst", saved.get("dst-address"))
        dev = item.get("dev", saved.get("interface", ""))
        gateway = item.get("gateway", saved.get("gateway", ""))
        metric = _metric(saved) if managed else item.get("metric", 0)
        protocol = item.get("protocol", "static")
        kind = item.get("type", "blackhole" if saved.get("blackhole") else "unicast")
        local = item.get("prefsrc", saved.get("pref-source", ""))
        active = bool(item) and not set(item.get("flags", ())).intersection({"dead", "linkdown"})
        protected = managed and _quick_default(saved, owners)
        status = ("quick-set" if protected else "disabled" if saved.get("disabled") else "installed" if active
                  else "link down" if item else "gateway does not answer" if gone(saved)
                  else "conflict" if _live_slot(saved, config) in counts else "not installed")
        via = gateway + ("%" + dev if dev and gateway else "") or dev
        detail = " ".join(part for part in (kind if kind != "unicast" else "", "via " + gateway if gateway else "",
                                             "dev " + dev if dev else "", "src " + local if local else "") if part)
        hops = item.get("nexthops", [])
        output.append({**saved, ".id": _route_id(saved if managed else item),
                       "dst-address": dst, "dst": "default" if dst in ("0.0.0.0/0", "::/0") else dst,
                       "gateway": gateway, "interface": dev, "routing-table": table, "metric": metric,
                       # The gateway as it was given, when that names its interface too.
                       "way": f"{saved['gateway']}%{saved['interface']}" if saved.get("gateway") and saved.get("interface") else "",
                       "distance": metric, "pref-source": local, "local-address": local, "blackhole": kind == "blackhole",
                       "ecmp": bool(hops) or item.get("ecmp", False),
                       # The scope of a route a user added is the one they gave. The kernel's scope of a
                       # route through a device is another number and is shown only for the kernel's own routes.
                       "scope": str(saved.get("scope", "" if managed else item.get("scope", ""))), "dynamic": not managed,
                       "active": active,
                       "managed": managed and not protected, "disabled": saved.get("disabled", False),
                       "rank": _priority(saved) if managed else metric, "status": status, "detail": detail, "immediate-gateway": via, "belongs-to": protocol,
                       "afi": "ip" if version == 4 else "ipv6", "vrf-interface": table if table in config["links"] else "",
                       "nexthops": ",".join(h.get("gateway", "") + ("%" + h["dev"] if h.get("dev") else "") for h in hops) or via,
                       "weight": ",".join(str(h.get("weight", 1)) for h in hops),
                       "labels": item["encap"].get("dst", "") if item.get("encap", {}).get("encap_type") == "mpls" else ""})

    for item in observed:
        key, ways = _slot(item), _ways(item)
        found = []
        for way in ways if counts[key] == 1 else ():
            at = next((at for at, (slot, saved) in enumerate(pending)
                       if slot == key and not saved.get("disabled") and _same_route(saved, way)), None)
            if at is not None:
                found.append((pending.pop(at)[1], way))
        for saved, way in found:
            append(saved, {**way, "ecmp": len(ways) > 1})
        rest = [way for way in ways if all(way is not taken for _, taken in found)]
        if rest:
            append(None, item if not found else {**item, "nexthops": rest})
    for _, row in pending:
        append(row, {})
    # Linux keeps routes of several distances. Only those of the smallest one carry traffic.
    best = {}
    for row in output:
        if row["active"]:
            place = row["dst-address"], row["routing-table"]
            best[place] = min(best.get(place, row["rank"]), row["rank"])
    for row in output:
        if row["active"] and row["rank"] > best[row["dst-address"], row["routing-table"]]:
            row.update(active=False, candidate=True, status="waits behind a route of a smaller distance")
        del row["rank"]
    # Several tunnels to one address: each has a route of its own there.
    same = Counter((row["dst-address"], row["routing-table"]) for row in output if row["active"] and row["belongs-to"] == "kernel")
    for row in output:
        if (row["active"] and row["belongs-to"] == "kernel" and same[row["dst-address"], row["routing-table"]] > 1
                and not row["dst-address"].startswith(("fe80:", "ff"))):
            row["ecmp"] = True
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


def keep(c, table, key, value):
    """Keep a value that most items do not have. An empty one, and an empty table, are not saved."""
    if value:
        c.setdefault(table, {})[key] = value
    elif c.get(table, {}).pop(key, None) is not None and not c[table]:
        del c[table]


def note(value):
    if len(value) > 255 or not value.isprintable() and value:
        raise ValueError("Use a short comment on one line")
    return value


def pool_chain(c, pool):
    """A pool and the ones that take over when it has no free address left, each once."""
    found = []
    while pool in c["pools"] and pool not in found:
        found.append(pool)
        pool = c.get("pool-next", {}).get(pool)
    return found


def rename_pool(c, old, new):
    """What names a pool follows its new name."""
    if new in c["pools"] or old not in c["pools"]:
        raise ValueError(f"There is a pool {new}" if new in c["pools"] else f"There is no pool {old}")
    c["pools"] = {new if n == old else n: v for n, v in c["pools"].items()}
    for row in (*c["servers"].values(), *c.get("dhcp-matchers", {}).values()):
        if row.get("address-pool") == old:
            row["address-pool"] = new
    if "pool-next" in c:
        c["pool-next"] = {new if n == old else n: new if v == old else v for n, v in c["pool-next"].items()}


def renamed_pools(before, after):
    """{old name: new name}. A pool keeps its place when its name changes, and one command changes one pool."""
    return {old: new for old, new in zip(before, after) if old not in after and new not in before} if len(before) == len(after) else {}


def valid_pool(value):
    """Check the ranges given for a pool and return them as they are kept.

    Ranges are written first-last and separated by commas, and one address stands for itself. A lone
    first,last without a dash is one range, as older configurations wrote it. Each range is kept as
    first,last and several are joined by semicolons.
    """
    parts = value.split(",") if "-" in value or value.count(",") != 1 else [value]
    kept = ";".join(valid_range(part if "-" in part or "," in part else f"{part}-{part}") for part in parts)
    last = None
    for first, end in sorted(pool_ranges(kept)):
        if last is not None and first <= last:
            raise ValueError("The ranges of a pool cannot overlap")
        last = end
    return kept


def pool_ranges(value):
    """The inclusive ranges of a kept pool, in the order they were given."""
    return [tuple(map(ip.IPv4Address, valid_range(part).split(","))) for part in value.split(";")]


def pool_text(value):
    """A kept pool the way it is listed: first-last, several separated by commas."""
    return ",".join(part.replace(",", "-") for part in value.split(";"))


def ips(s):
    return ",".join(str(ip.IPv4Address(x)) for x in s.split(","))


def reservation(c, kv):
    from openros_dhcp import reservation as checked
    return checked(c, kv)


def static_record(attrs):
    from openros_dns_static import record
    return record(attrs)


def dns_static(c, args, kv):
    from openros_dhcp import read, select_key, selector
    action = args.pop(0) if args else "print"
    records = c.setdefault("dns-static", {})
    rows = {key: {**row, ".id": key} for key, row in records.items()}
    if action in ("get", "find", "print"):
        from openros_dns_static import guests, neighbors
        given = {f"*{0xF0000000 + at:X}": {**row, ".id": f"*{0xF0000000 + at:X}", "dynamic": True} for at, row in enumerate(
            [*guests(), *neighbors()])}
        return read({**given, **rows}, "dns-static", action, args, kv)
    if action not in ("set", "add", "remove", "enable", "disable", "move"):
        raise ValueError("unsupported DNS static operation")
    destination = kv.pop("destination", "end") if action == "move" else None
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
    if args or action in ("remove", "enable", "disable", "move") and kv:
        raise ValueError("unexpected DNS parameters")
    if action == "remove":
        result = records.pop(key)
    elif action == "move":
        # The records with a pattern are tried in this order.
        result = records.pop(key)
        order = list(records.items())
        at = len(order) if destination == "end" else next((i for i, item in enumerate(order) if item[0] == destination), None)
        if at is None:
            raise ValueError("unknown destination")
        order.insert(at, (key, result))
        records.clear()
        records.update(order)
    else:
        if action in ("enable", "disable"):
            kv["disabled"] = action == "disable"
        from openros_dns_static import edited, same
        result = edited(records.get(key, {}), kv)
        if any(k != key and same(r, result) for k, r in records.items()):
            raise ValueError("duplicate static DNS record")
        records[key] = result
    restart_dns(c)
    return {**result, ".id": key}


def _clients(c, dhcp):
    """The interfaces whose clients the DNS service answers: None for all that are in no VRF.

    Someone who turns allow-remote-requests on gets what the word says. A configuration in which it stands for the networks
    of the DHCP servers keeps that, so that an update opens nothing.
    """
    asked, vrf = c["dns"].get("allow-remote-requests"), c["dns"].get("vrf")
    if asked == "all":
        return [vrf, *(dev for dev, master in c["ports"].items() if master == vrf)] if vrf else None
    devices = [line.removeprefix("interface=") for line in dhcp if line.startswith("interface=")] if asked else []
    return [dev for dev in devices if c["ports"].get(dev) == vrf] if vrf else devices


def _labels(devices):
    """The labels that the kernel gave the further addresses of a renamed interface, like WAN:2. dnsmasq goes by these."""
    return [row["label"] for link in json.loads(command("ip", "-j", "-4", "addr", "show")) if link.get("ifname") in devices
            for row in link["addr_info"] if row.get("label", link["ifname"]) != link["ifname"]]


def dns_config(c):
    from openros_dhcp import configuration
    from openros_dns_static import options as limits
    from openros_resolver import options
    dns, vrf = c["dns"], c["dns"].get("vrf")
    resolver = ["bind-dynamic"]
    _, rules = options(c)
    # The static records, the names no server knows and the cache are in the DNS cache behind it.
    resolver += ["no-resolv", "cache-size=0", *limits(dns)]
    resolver.extend(rules)
    # DHCP match tags, static bindings and boot options belong exclusively to the DHCP instance.
    dhcp = configuration(c)
    if any(row.get("add-dns-entries") and not row.get("disabled") for row in c["servers"].values()):
        from openros_dhcp import HOSTS
        resolver.append("addn-hosts=" + str(HOSTS))
    devices = _clients(c, dhcp)
    if devices is None:
        # The service works in one VRF. Clients in another one are not its clients.
        vrfs = {n for n, link in c["links"].items() if link["kind"] == "vrf"}
        others = [*vrfs, *(dev for dev, master in c["ports"].items() if master in vrfs)]
        return {"dns": [*resolver, *("except-interface=" + dev for dev in (*others, *(_labels(others) if others else ())))],
                "dns-vrf": [], "dhcp": dhcp}
    remote = ["interface=" + x for x in (*devices, *(_labels(devices) if devices else ()))]
    if not vrf:
        return {"dns": [*resolver, "interface=lo", *remote], "dns-vrf": [], "dhcp": dhcp}
    # The router itself asks at its loopback address, which no VRF reaches. So the clients get a server of their own.
    from openros_dns_proxy import ENDPOINT, GATE
    own, address = "server=%s#%d" % ENDPOINT, _gate(c, devices)
    return {"dns": [*resolver, "interface=lo"], "dhcp": dhcp,
            "dns-vrf": [VRF_MARK + vrf, *(f"server={address}#{GATE}" if row == own else row for row in resolver),
                        "except-interface=lo", *remote] if address else []}


VRF_MARK = "# vrf "


def _gate(c, devices):
    """The address at which the DNS server in a VRF reaches the DNS cache."""
    return next((str(ip.ip_interface(addr).ip) for dev, addr in c["addresses"] if dev in devices and ":" not in addr), None)


def follow_accounts():
    """The DHCP servers leave out what the PPP accounts have from the same pools."""
    with Path("/run/openros-network.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        c = load()
        if any(not server.get("disabled") for server in c["servers"].values()):
            restart_dns(c)


def restart_dns(c):
    from openros_dhcp import carry_later, configure_alerts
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
            first = data.partition("\n")[0]
            place = ["ip", "vrf", "exec", name(first.removeprefix(VRF_MARK))] if first.startswith(VRF_MARK) else []
            command(*place, "dnsmasq", f"--conf-file={path}", f"--pid-file={pidfile}")

    from openros_resolver import plan, schedule
    schedule(c)
    import openros_dns_proxy as proxy
    vrf, served = c["dns"].get("vrf"), [row.removeprefix("server=") for row in configs["dns-vrf"] if row.startswith("server=")]
    # A device that was made again is another one, even with the same name.
    device = Path("/sys/class/net") / (vrf or "lo") / "ifindex"
    old_plan = proxy.configure({**plan(c), "gate": {
        "vrf": vrf, "address": served[0].partition("#")[0], "index": device.read_text().strip() if device.exists() else ""}
        if served else None})
    changed = []
    try:
        for service, lines in configs.items():
            data = "\n".join(lines) + "\n" if lines else ""
            if data != old[service] or (data and not Path(f"/run/openros-{service}.pid").exists()):
                changed.append(service)
                launch(service, data)
        configure_alerts(c)
        configure_leases(c)
        carry_later(c)
    except Exception:
        if old_plan is not None:
            proxy.configure(old_plan)
        for service in changed:
            launch(service, old[service])
        raise


def dhcp_client(dev, enabled, config=None):
    from openros_dhcp_client import activate
    if enabled:
        from openros_interfaces import hear
        hear(dev)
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
            from openros_dns_static import settings
            from openros_dns_proxy import used
            return {"servers": items.get("servers", []),
                    "dynamic-servers": dynamic_dns(c),
                    "allow-remote-requests": bool(items.get("allow-remote-requests")), **settings(items),
                    "answers": {"all": "all", True: "dhcp-servers"}.get(items.get("allow-remote-requests"), "none"),
                    "cache-used": used()}
        if menu == "pool":
            following = c.get("pool-next", {})
            return [{"name": n, "ranges": pool_text(v), **({"next-pool": following[n]} if n in following else {})}
                    for n, v in items.items()]
        return list(items.values())
    if menu == "dns" and action == "set":
        from openros_dns_static import USUAL, change, fits
        unknown = kv.keys() - {"servers", "allow-remote-requests", *USUAL}
        if unknown:
            raise ValueError(f"{sorted(unknown)[0]} is not a DNS setting of this router")
        change(items, {word: value for word, value in kv.items() if word in USUAL})
        if "cache-size" in kv:
            fits(items.get("cache-size", USUAL["cache-size"]))
        if "servers" in kv or args:
            given = kv["servers"] if "servers" in kv else ",".join(args)
            # With no list the router has no server but the ones a DHCP client learns, as on the reference.
            from openros_dns_proxy import _unicast
            items["servers"] = [_unicast(server) for server in given.split(",")] if given else []
        if "allow-remote-requests" in kv:
            # A setup that needs the service for one network alone asks for that.
            asked = kv["allow-remote-requests"]
            items["allow-remote-requests"] = True if asked == "dhcp-servers" else "all" if yes(asked) else False
        result = items
    elif menu == "pool":
        n = kv.get("name") or arg
        if not n or not re.fullmatch(r"[a-zA-Z0-9_.-]+", n):
            raise ValueError("pool name is required")
        if action == "remove":
            from openros_hotspot import names_pool
            if (names_pool(n) or any(x["address-pool"] == n for x in c["servers"].values())
                    or any(x.get("address-pool") == n for x in c.get("dhcp-matchers", {}).values())
                    or any(after == n and before != n for before, after in c.get("pool-next", {}).items())):
                raise ValueError("pool is in use")
            result = items.pop(n)
            keep(c, "pool-next", n, "")
        elif action in ("add", "set"):
            if action == "set" and arg and n != arg:
                rename_pool(c, arg, n)
                items = c["pools"]
            if "ranges" in kv or len(args) > 1 or n not in items:
                items[n] = valid_pool(kv.get("ranges", args[1] if len(args) > 1 else ""))
            if "next-pool" in kv:
                after = "" if kv["next-pool"] == "none" else kv["next-pool"]
                if after and after not in items:
                    raise ValueError(f"There is no pool {after}")
                keep(c, "pool-next", n, after)
            result = items[n]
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
            settle_peers(c, n, allowed(entry))
            # A peer that is added again later must not start with the old preshared key.
            from openros_interfaces import drop_secrets
            drop_secrets(n, pub)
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
        if kind == "vrf":
            return add_vrf(c, kv)
        if kv.get("interface"):
            kv.setdefault("link", kv["interface"])
        return add_link(c, kind, kv)
    kind = group
    if group in KINDS or group == "ethernet":
        group = args.pop(0)
    # With the interface named first, interface= is a new parent for a VLAN. dispatch() has taken a new name out.
    selected = bool(args)
    n = name(args.pop(0) if args else kv.get("name") or kv.get("interface") or kv.get("numbers"))
    if group == "remove":
        related = {n}
        if c["links"].get(n, {}).get("kind") == "veth":
            related.add(c["links"][n]["peer"])
        sources = {str(ip.ip_interface(addr).ip) for dev, addr in c["addresses"] if dev in related}
        if any(r.get("routing-table") in related or r.get("interface") in related or r.get("pref-source") in sources
               for r in c["routes"]):
            raise ValueError("Remove dependent static routes or their Quick Set owner before deleting this device")
        check_features(related)
        if (any(v.get("link") in related for v in c["links"].values())
                or any(x in c["servers"] or x in c.get("dhcp-alerts", {}) for x in related)):
            raise ValueError("remove dependent interfaces, DHCP servers and alerts first")
        if c.get("dns", {}).get("vrf") in related:
            raise ValueError("The DNS service works in this VRF. Set vrf of /ip dns to main first")
        check_clients(c, related)
        command("ip", "link", "del", "dev", n)
        for iface in related:
            c["settings"].pop(iface, None)
            c["dhcp"].pop(iface, None)
            c.get("dhcp-clients", {}).pop(iface, None)
            if iface in c.get("dhcp-client-removed", []):
                c["dhcp-client-removed"].remove(iface)
            c["queues"].pop(iface, None)
        c["ports"] = {k: v for k, v in c["ports"].items() if k not in related and v not in related}
        keep(c, "vrf-comments", n, "")
        for table in ("addresses", "addresses-off"):
            c[table] = [v for v in c[table] if v[0] not in related]
        for iface in related:
            c["address-peers"].pop(iface, None)
        from openros_interfaces import drop_secrets
        off = c["links"].get(n, {}).get("options", {}).get("peers-off", {})
        for peer in (*c["peers"].values(), *off.values()):
            if peer["interface"] in related:
                drop_secrets(peer["interface"], peer["public-key"])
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
        remade = {}
        if selected and group == "set" and kind == "vlan":
            if "interface" in kv:
                kv.setdefault("link", kv["interface"])
            remade = {k: kv[k] for k in ("vlan-id", "link") if k in kv}
        if not values and "address" not in kv and not remade:
            raise ValueError("no supported settings specified")
        from openros_pppoe import guard_interface
        from openros_fabric import meshed
        if not meshed(n):
            guard_interface(n)
        from openros_eoip import owns as eoip_owns
        if eoip_owns(n):
            raise ValueError("Change this interface from its EoIP menu")
        if remade:
            remake_link(c, n, remade)
        set_link(n, values, c)
        if "disabled" in values and not yes(values["disabled"]):
            settle_addresses(c, n)
            settle_routes(c)
        if values:
            c["settings"].setdefault(n, {}).update(values)
        if kv.get("address"):
            pair = address(n, kv["address"])
            if pair not in c["addresses"]:
                c["addresses"].append(pair)
        return c["settings"].get(n, {})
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
                    selected = [r for r in selected if (wanted in map(str, {_metric(r), _priority(r)}) if field in ("metric", "distance")
                                                        else str(r.get(field)) == wanted)]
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
        if not old and not values.keys() & {"distance", "metric"} and ":" in str(values.get("dst-address")):
            # Linux would use 1024, which loses to every other route. The usual distance of a static route is 1.
            values["distance"] = "1"
        new = _route_record(config, {**fields, **values, ".id": ident}, version)
        if new.get("check-gateway") and new["check-gateway"] != (old or {}).get("check-gateway"):
            from openros_route_check import checked
            checked(new)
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
    if sub == "vrf":
        if action != "add":
            return set_vrf(c, action, args, kv)
        if args:
            kv.setdefault("name", args.pop(0))
        if args:
            raise ValueError("Write the settings of a VRF as name=value")
        return add_vrf(c, kv)
    if sub in ("route", "static"):
        return _edit_route(c, menu, action, args, kv, [] if route_undo is None else route_undo)
    if action not in ("add", "remove") and not (sub == "address" and action in ("enable", "disable")):
        raise ValueError("expected add or remove")
    if sub == "address":
        dev = name(kv.get("interface") or (args.pop(0) if args else None))
        value = kv.get("address") or (args.pop(0) if args else "")
        addr = ip.ip_interface(value)
        if menu == "ipv6" and addr.version != 6:
            raise ValueError("expected IPv6 address")
        pair, off = [dev, str(addr)], c["addresses-off"]
        old, peer = peer_of(c, *pair), None
        if action == "add" and kv.get("network") and addr.network.prefixlen == 32 and kv["network"] != str(addr.ip):
            peer = str(ip.IPv4Address(kv["network"]))
        if action == "add":
            if old and old != peer and pair in c["addresses"]:
                # The same address towards another place is another address to Linux.
                address(dev, pair[1], True, True, old)
                c["addresses"].remove(pair)
            if peer:
                c["address-peers"].setdefault(dev, {})[pair[1]] = peer
        elif action != "remove":
            peer = old
        if old and action in ("add", "remove") and not peer:
            del c["address-peers"][dev][pair[1]]
            if not c["address-peers"][dev]:
                del c["address-peers"][dev]
        if action == "add":
            action = "disable" if yes(kv.get("disabled", "no")) else "enable" if pair in off else "add"
            if action == "disable" and pair not in c["addresses"]:
                # A new address that starts off: kept, and not put on the interface.
                from openros_pppoe import guard_interface
                guard_interface(dev)
                if pair not in off:
                    off.append(pair)
                return {"interface": dev, "address": pair[1], "disabled": True}
        elif action in ("enable", "disable") and pair not in off and pair not in c["addresses"]:
            raise ValueError("no such address")
        if pair in off:
            # An address that is off is not on the interface, so nothing there depends on it.
            if action == "disable":
                return {"interface": dev, "address": pair[1], "disabled": True}
            off.remove(pair)
            if action == "remove":
                return {"interface": dev, "address": pair[1]}
        elif action == "enable":
            return {"interface": dev, "address": pair[1]}
        removing = action in ("remove", "disable")
        if removing and any(r.get("pref-source") == str(addr.ip) for r in c["routes"]):
            raise ValueError("Remove or change routes that use this preferred source first")
        if removing and addr.version==4:
            from openros_serial_access import check_detach as serial_check
            from openros_socks import check_detach as socks_check
            serial_check({dev},address=str(addr.ip))
            socks_check({dev},address=str(addr.ip))
        row = address(dev, str(addr), removing, pair in c["addresses"], old if removing else peer)
        if row in c["addresses"]:
            c["addresses"].remove(row)
        if not removing:
            c["addresses"].append(row)
            settle_routes(c)
        elif action == "disable":
            off.append(row)
        from openros_vrrp import virtual
        if virtual(dev):
            from openros_redundancy import readdress
            readdress(c)
        if addr.version == 4 and any(not item.get("disabled") for item in c["servers"].values()):
            # A DHCP server serves the network of its interface, and waits while there is none.
            restart_dns(c)
        return {"interface": dev, "address": row[1], **({"disabled": True} if action == "disable" else {})}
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
              or menu in ("ip", "ipv6") and sub == "address" and action in ("enable", "disable")
              or menu in ("ip", "ipv6") and sub == "route" and action in ("set", "enable", "disable")
              or (menu, sub, action) == ("routing", "static", "add")
              or (menu, sub) == ("ip", "vrf") and action in ("add", "set", "enable", "disable", "move")):
        return False
    if menu == "interface" and "set" in (sub, action) and "name" in kv and args[args.index("set") + 1:]:
        # The interface comes first here, so name= is its new name.
        from openros_rename import rename
        old, new = name(args[args.index("set") + 1]), kv.pop("name")
        others = args[-1] != old or kv
        rename(old, new, others and (lambda: dispatch([*args, *(f"{k}={v}" for k, v in kv.items()), *(["--json"] if output_json else [])])))
        if not others:
            print(json.dumps({"name": new}, indent=None if output_json else 2))
        return True
    with Path("/run/openros-network.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        c = load()
        before = json.dumps(c)
        route_undo = []
        if '"ipsec-secret"' in before:
            from openros_interfaces import seal
            seal(c, every=menu == "interface")
        result = edit(c, args, kv, route_undo)
        if json.dumps(c) != before:
            if '"ipsec-secret"' in before:
                seal(c)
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
            if menu == "ip" and sub in ("dhcp-server", "pool"):
                from openros_access import renew
                from openros_hotspot import renew as renew_guests
                renew(json.loads(before)["pools"], c["pools"])
                renew_guests(json.loads(before)["pools"], c["pools"])
            if menu == "ip" and sub in ("dhcp-server", "pool", "dns"):
                from openros_ipsec import renew as renew_tunnels
                renew_tunnels(json.loads(before)["pools"], c["pools"])
        if output_json or result is not None:
            print(json.dumps(result, indent=None if output_json else 2))
    if sub == "vrf" and "table" in kv and action == "set":
        was = json.loads(before)["links"]
        for dev, link in c["links"].items():
            if link["kind"] == "vrf" and link["table"] != was.get(dev, link).get("table"):
                from openros_rename import retabled
                retabled(dev)
    if '"kind": "vrf"' in before or any(link["kind"] == "vrf" for link in c["links"].values()):
        if vrf_names(json.loads(before)) != vrf_names(c):
            from openros_routing_rules import refresh
            refresh()
    return True


def absent(c):
    """Devices the configuration names that this router does not have now, such as an unplugged adapter."""
    named = {*c["settings"], *c["ports"], *c["ports"].values(), *c["dhcp"], *(dev for dev, _ in c["addresses"]),
             *(row["interface"] for row in c["routes"] if row.get("interface"))}
    return {dev for dev in named if dev not in c["links"] and not (Path("/sys/class/net") / name(dev)).exists()}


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
    import openros_ipsec
    import openros_switch_chip
    # The tunnels start next. What belongs into IPsec waits for it.
    openros_ipsec.protect()
    openros_eoip.prepare()
    import openros_fabric
    openros_fabric.prepare()
    openros_switch_chip.protect()
    from openros_wifi_ports import protect
    protect()
    fresh = not STATE.exists()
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

    # What bridges keep between their ports is there before the first of them.
    import openros_snooping
    attempt(openros_snooping.settle, c)
    # Keys may be replayed in a different JSON order after backup/restore.
    pending = list(c["links"].values())
    while pending:
        d = next((item for item in pending if not any(
            dep["name"] == item.get("link") for dep in pending)), pending[0])
        pending.remove(d)
        attempt(create_link, d)
    # What is kept for a device that is not there waits for it. The rest of the configuration still applies.
    gone = absent(c)
    if gone:
        print("OpenROS: no such interface now, its settings wait: " + ", ".join(sorted(gone)), file=sys.stderr)
    for dev, values in c["settings"].items():
        if dev not in gone:
            attempt(set_link, dev, values, c)
    # The L3 forwarding switch does not block Ethernet forwarding. If a
    # bridge policy cannot be applied, leave its ports detached at boot.
    for policy in section_settings()["tables"].get(switching.SETTINGS, []):
        switching.boot(policy)
    from openros_wifi_ports import reserved
    from openros_lines import owns as dedicated
    from openros_switch_rules import boot as switch_rules_boot
    from openros_fabric import held as fabric_port
    switch_rules_boot()
    for dev, bridge in c["ports"].items():
        if gone & {dev, bridge}:
            continue
        if reserved(dev) or dedicated(dev) or fabric_port(dev):
            raise ValueError("Cannot replay an unmanaged bridge attachment on a dedicated port")
        attempt(command, "ip", "link", "set", "dev", name(dev), "master", name(bridge))
    openros_switch_chip.boot()
    import openros_interfaces
    attempt(openros_interfaces.boot)
    for dev, addr in c["addresses"]:
        if dev not in gone:
            attempt(address, dev, addr, False, False, peer_of(c, dev, addr))
    clients = {dev: enabled for dev, enabled in c["dhcp"].items() if dev not in gone}
    from openros_ports import physical as hardware
    physical = hardware()
    if physical:
        from openros_pppoe import owns
        wan = physical[0]
        if ((Path("/sys/class/net") / wan / "device/driver").resolve().name != "cdc_mbim"
                and not owns(wan) and not reserved(wan) and not dedicated(wan) and not fabric_port(wan)
                and not any(n == wan and ":" not in a for n, a in c["addresses"])
                and wan not in c["servers"] and wan not in c["ports"] and wan not in c["dhcp-client-removed"]):
            clients.setdefault(wan, True)
            if fresh:
                # What a new router starts with is part of its configuration, as on the reference.
                c["dhcp"][wan], c["dhcp-clients"][wan] = True, {"name": "client1"}
                atomic(STATE, json.dumps(c))
    for dev, enabled in clients.items():
        if enabled and not yes(c["settings"].get(dev, {}).get("disabled", "no")):
            attempt(dhcp_client, dev, True, c)
    # The routes need their interfaces. A client turns its own port on.
    attempt(openros_interfaces.raise_ports, c, None, [dev for dev, enabled in clients.items() if enabled])
    waiting = {str(ip.ip_interface(addr).ip) for dev, addr in c["addresses"] if dev in gone}
    for r in c["routes"]:
        if r.get("interface") not in gone and r.get("pref-source") not in waiting:
            attempt(route, r)
    from openros_leases import restore as restore_leases
    attempt(restore_leases, c)
    attempt(restart_dns, c)
    for p in c["peers"].values():
        attempt(apply_peer, p)
    attempt(settle_peers, c)
    openros_interfaces.boot_peers()
    for q in c["queues"].values():
        if q["target"] not in gone:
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
