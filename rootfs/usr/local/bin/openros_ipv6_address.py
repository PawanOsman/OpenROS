# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""IPv6 addresses of the interfaces with what OpenROS keeps beyond the address itself, and the IPv6 settings.

The network configuration holds every address that is on an interface. The tables here, saved with the other IPv6
tables, add the comment, the pool an address is made from, and whether its prefix is advertised.
"""
from __future__ import annotations

import ipaddress as ip
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zlib

import openros_network as net

ADDRESS, SETTINGS = "ipv6/address", "ipv6/settings"
DEFAULTS = {"from-pool": "", "from-pool-policy": "recommended", "eui-64": False, "advertise": True, "no-dad": False,
            "auto-link-local": True, "comment": "", "disabled": False}
POLICIES = ("recommended", "strict", "without-acquire")
WHEN = ("no", "yes-if-forwarding-disabled", "yes")
CONF, NEIGH = Path("/proc/sys/net/ipv6/conf"), Path("/proc/sys/net/ipv6/neigh")
HASH = Path("/proc/sys/net/ipv6/fib_multipath_hash_policy")
HASHES = ("l3", "l4", "l3-inner")
LIMITS = {"stale-neighbor-detect-interval": "gc_interval", "stale-neighbor-timeout": "gc_stale_time",
          "min-neighbor-entries": "gc_thresh1", "soft-max-neighbor-entries": "gc_thresh2", "max-neighbor-entries": "gc_thresh3"}
SIZES = ("min-neighbor-entries", "soft-max-neighbor-entries", "max-neighbor-entries")
CHOICES = {"accept-redirects": WHEN[:2], "accept-router-advertisements": WHEN, "multipath-hash-policy": HASHES}
TABLES = (ADDRESS, SETTINGS)


def _store():
    import openros_ipv6
    return openros_ipv6


def _flag(value):
    return value if type(value) is bool else net.yes(str(value).lower())


def _label(value):
    from openros_firewall_rules import set_name
    set_name(value)
    return value


# ---- what is saved ----
def clean(path, item):
    if not isinstance(item, dict) or not re.fullmatch(r"\*[0-9A-F]{1,8}", str(item.get(".id", ""))):
        raise ValueError("invalid IPv6 record ID")
    row = {".id": item[".id"]}
    known = {"interface", "address", "actual", *DEFAULTS} if path == ADDRESS else {
        "disable-ipv6", "disable-link-local-address", "accept-router-advertisements-on", *LIMITS, *CHOICES}
    if item.keys() - known - {".id"}:
        raise ValueError("unsupported or read-only IPv6 property")
    for key, value in item.items():
        if key != ".id" and not isinstance(value, bool) and (not str(value).isprintable() or len(str(value).encode()) > 512):
            raise ValueError("invalid IPv6 property " + key)
    return _clean_address({**DEFAULTS, **item}, row) if path == ADDRESS else _clean_settings(item, row)


def _clean_address(item, row):
    if net.name(item.get("interface")) in ("all", "default"):
        raise ValueError("Choose one interface")
    if item.get("from-pool") and not item.get("address"):
        item["address"] = "::/64"
    if "%" in str(item.get("address")):
        raise ValueError("Enter the address without an interface")
    given = str(item.get("address") or "")
    # An address alone stands in a network of 64 bits.
    address = ip.IPv6Interface(given if "/" in given or not given else given + "/64")
    row.update({"interface": item["interface"], "address": str(address), "actual": ""})
    for key, usual in DEFAULTS.items():
        row[key] = _flag(item[key]) if isinstance(usual, bool) else str(item[key])
    if row["from-pool-policy"] not in POLICIES:
        raise ValueError("Choose recommended, strict or without-acquire")
    if address.ip.is_multicast or address.ip.ipv4_mapped:
        raise ValueError("Enter a unicast address")
    if row["eui-64"] and address.network.prefixlen > 64:
        raise ValueError("An address made from the MAC address needs a prefix of 64 bits or fewer")
    if row["from-pool"]:
        _label(row["from-pool"])
    elif not row["eui-64"] and (address.ip.is_unspecified or address.network.prefixlen < 127
                                and address.ip == address.network.network_address):
        raise ValueError("Enter the address of the router, not only its network")
    if item.get("actual"):
        row["actual"] = str(ip.IPv6Interface(item["actual"]))
    return row


def _clean_settings(item, row):
    for key, value in item.items():
        if key in ("disable-ipv6", "disable-link-local-address"):
            row[key] = _flag(value)
        elif key in CHOICES:
            if value not in CHOICES[key]:
                raise ValueError("Choose " + " or ".join(CHOICES[key]))
            row[key] = value
        elif key in LIMITS:
            row[key] = net.number(value, 1, 0x7FFFFFFF)
        elif key != ".id":
            # The number of a list takes the place of its name when it is removed.
            row[key] = value if re.fullmatch(r"\*[0-9A-F]{1,8}", value) else _label(value)
    sizes = [row[key] for key in SIZES if key in row]
    if sizes != sorted(sizes):
        raise ValueError("The neighbor limits must not decrease from Min over Soft-Max to Max")
    return row


def check(tables):
    pairs = [(row["interface"], row["actual"]) for row in tables.get(ADDRESS, []) if row["actual"]]
    if len(set(pairs)) != len(pairs):
        raise ValueError("This address is on the interface already")


# ---- addresses ----
def _pools():
    import openros_dhcp6
    import openros_dhcp_edge
    rows = [*openros_dhcp6.read(openros_dhcp6.POOL), *openros_dhcp_edge.dynamic_pools()]
    return {row["name"]: ip.IPv6Network(row["actual-prefix"]) for row in rows if row.get("actual-prefix")}


def _leased():
    """What clients and other pools have, each with the pool it is from."""
    import openros_dhcp6
    import openros_dhcp_edge
    return [(row["pool"], ip.IPv6Network(row["prefix"])) for row in [*openros_dhcp6.leased(), *openros_dhcp_edge.used_prefixes()]]


def machine_part(mac):
    """The last 64 bits that belong to a MAC address."""
    return int.from_bytes(bytes((mac[0] ^ 2, *mac[1:3], 0xFF, 0xFE, *mac[3:])), "big")


def _machine_part(dev):
    text = (Path("/sys/class/net") / dev / "address").read_text().strip()
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", text):
        raise ValueError(dev + " has no MAC address to make an IPv6 address from")
    return machine_part(bytes.fromhex(text.replace(":", "")))


def free_block(pool, length, taken):
    """The first free block of this length in a pool."""
    start, size = int(pool.network_address), 1 << (128 - length)
    for first, last in sorted((int(block.network_address), int(block.broadcast_address)) for block in taken if block.overlaps(pool)):
        if first >= start + size:
            break
        start = max(start, (last + size) // size * size)
    return ip.IPv6Network((start, length)) if start + size - 1 <= int(pool.broadcast_address) else None


def place(row, pools, taken, machine=None):
    """The address of a row as it goes on the interface. Nothing when its pool has no room for it."""
    wanted = ip.IPv6Interface(row["address"])
    block = wanted.network
    if row["from-pool"]:
        pool = pools.get(row["from-pool"])
        if not pool or block.prefixlen < pool.prefixlen:
            return ""
        named = ip.IPv6Network((int(pool.network_address) | int(block.network_address) & int(pool.hostmask), block.prefixlen))
        now = ip.IPv6Interface(row["actual"]).network if row["actual"] else None

        def free(part):
            return part.prefixlen == named.prefixlen and part.subnet_of(pool) and not any(part.overlaps(other) for other in taken)
        if row["from-pool-policy"] == "without-acquire":
            block = named
        elif row["from-pool-policy"] == "strict":
            if not free(named):
                return ""
            block = named
        elif now and free(now):
            block = now
        else:
            block = named if free(named) else free_block(pool, named.prefixlen, taken)
            if not block:
                return ""
    host = machine if row["eui-64"] else int(wanted.ip) & int(block.hostmask)
    return f"{ip.IPv6Address(int(block.network_address) | host)}/{block.prefixlen}"


def _acquires(row):
    return row["from-pool"] and row["actual"] and not row["disabled"] and row["from-pool-policy"] != "without-acquire"


def _placed(row, others, pools=None, leased=None):
    machine = _machine_part(row["interface"]) if row["eui-64"] else None
    if not row["from-pool"]:
        return place(row, {}, (), machine)
    taken = [ip.IPv6Interface(other["actual"]).network for other in others
             if other[".id"] != row[".id"] and other["from-pool"] == row["from-pool"] and _acquires(other)]
    taken += [block for pool, block in (_leased() if leased is None else leased) if pool == row["from-pool"]]
    return place(row, _pools() if pools is None else pools, taken, machine)


def flags(dev, cidr):
    """Options for ip when it puts an address on an interface."""
    store = _store()
    if ":" not in cidr or not store.STATE.is_file():
        return []
    return ["nodad"] if any(row["no-dad"] and (row["interface"], row["actual"]) == (dev, cidr)
                            for row in store.saved().get(ADDRESS, [])) else []


def advertised(tables):
    """The prefixes that router advertisements carry because an address of the router asks for it."""
    found = []
    for row in tables.get(ADDRESS, []):
        if row["advertise"] and not row["disabled"] and row["actual"]:
            block = ip.IPv6Interface(row["actual"]).network
            if (row["interface"], block) not in found and not block.is_link_local and block.prefixlen < 128:
                found.append((row["interface"], block))
    import openros_ppp_ipv6
    return found + [item for item in openros_ppp_ipv6.announced() if item not in found]


def used():
    """What the addresses take from the pools."""
    import openros_ppp_ipv6
    return [{".id": f"*{0x40000000 | int(row['.id'][1:], 16):X}", "pool": row["from-pool"], "owner": "Address",
             "info": row["interface"], "prefix": str(ip.IPv6Interface(row["actual"]).network)}
            for row in _store().saved().get(ADDRESS, []) if _acquires(row)] + openros_ppp_ipv6.used()


def _pairs():
    """The addresses of the network configuration: on an interface, and kept but off."""
    config = net.load()
    return [[tuple(pair) for pair in config[key] if ":" in pair[1]] for key in ("addresses", "addresses-off")]


def _own_id(dev, cidr):
    return f"*{0x80000000 | zlib.crc32(f'{dev} {cidr}'.encode()) & 0x3FFFFFFF:X}"


def _live():
    return {(link["ifname"], f"{item['local']}/{item['prefixlen']}"): item
            for link in json.loads(net.command("ip", "-j", "-6", "address", "show"))
            for item in link.get("addr_info", []) if "local" in item}


def _rows(tables):
    """Saved rows as the network configuration has them, then addresses there that have no row yet. Those advertise
    nothing. An address that the console removed, or that went with its interface, has no row any more."""
    on, off = _pairs()
    rows = [{**row, "disabled": (row["interface"], row["actual"]) in off} if row["actual"] else dict(row)
            for row in tables.get(ADDRESS, []) if not row["actual"] or (row["interface"], row["actual"]) in on + off]
    known = {(row["interface"], row["actual"]) for row in rows}
    for pairs, disabled in ((on, False), (off, True)):
        rows += [{**DEFAULTS, ".id": _own_id(*pair), "interface": pair[0], "address": pair[1], "actual": pair[1],
                  "advertise": False, "disabled": disabled} for pair in pairs if pair not in known]
    return rows


def _reachable(port):
    """The kernel keeps a generated address on a port of a bridge and on a tunnel that is down, where nobody can use it."""
    return not port.get("slave") and port.get("running", True)


def read():
    from openros_interfaces import view
    shown = {row["name"]: row for row in view()[0]}
    tables, live = _store().saved(), _live()
    rows = _rows(tables)
    known = {(row["interface"], row["actual"]) for row in rows}
    rows += [{**DEFAULTS, ".id": _own_id(*pair), "interface": pair[0], "address": pair[1], "actual": pair[1], "advertise": False,
              "dynamic": True} for pair, item in live.items() if pair not in known and pair[0] in shown
             and (item.get("protocol") != "kernel_ll" or _reachable(shown[pair[0]]))]
    for row in rows:
        item, port = live.get((row["interface"], row["actual"])), shown.get(row["interface"], {})
        if row["actual"] and not row["disabled"]:
            row["address"] = row["actual"]
        address = ip.IPv6Interface(row["address"]).ip
        if row.get("dynamic") and address.is_link_local:
            # pppd gives its address together with the one of the other end. Its network is that of every link.
            row["address"] = f"{address}/64"
        row.update({"dynamic": row.get("dynamic", False),
                    "invalid": not row["disabled"] and (not item or bool(item.get("dadfailed")) or not port.get("running", True)),
                    "deprecated": bool(item and item.get("deprecated")), "slave": bool(port.get("slave")), "vrf": port.get("vrf") or "main",
                    "scope": 3 if address.is_loopback else 1 if address.is_link_local else 0})
        for key, field in (("valid", "valid_life_time"), ("preferred", "preferred_life_time")):
            left = item.get(field, 0xFFFFFFFF) if item else 0xFFFFFFFF
            if left != 0xFFFFFFFF:
                row[key] = f"{left}s"
    return rows


def _network(verb, dev, cidr, *more):
    from openros_management import cli
    cli("ipv6", "address", verb, "interface=" + dev, "address=" + cidr, *more)


def _save(data):
    store = _store()
    data = store.validate_settings(data)
    net.atomic(store.STATE, json.dumps(data, separators=(",", ":")) + "\n")


def _changed(verb, attrs, old, saved, data):
    """The new row of a change, in its place among the saved ones."""
    if verb in ("enable", "disable"):
        attrs = {"disabled": verb == "disable"}
    new = {**(old or {}), **attrs}
    if old and attrs.get("address") == old["actual"]:
        # The client sends back the address it was shown, which a pool or the MAC address may have completed.
        new["address"] = old["address"]
    if old is None or all(row[".id"] != old[".id"] for row in saved):
        new[".id"] = f"*{data['next_id']:X}"
        data["next_id"] += 1
        saved.append(new)
    new = clean(ADDRESS, new)
    saved[:] = [new if row[".id"] == new[".id"] else row for row in saved]
    new["actual"] = "" if new["disabled"] and new["from-pool"] else _placed(new, saved)
    return new


def change(verb, attrs):
    store, attrs = _store(), dict(attrs)
    ident = attrs.pop(".id", None)
    with store._lock():
        data = store._load()
        saved = data["tables"].setdefault(ADDRESS, [])
        rows = _rows(data["tables"])
        saved[:] = [row for row in rows if row[".id"] in {item[".id"] for item in saved}]
        old = next((row for row in rows if row[".id"] == ident), None)
        if verb != "add" and old is None:
            raise ValueError("The router or a DHCP client made this address. It cannot be changed here")
        before = [dict(row) for row in saved]
        if verb == "remove":
            saved[:] = [row for row in saved if row[".id"] != ident]
            new = None
        else:
            new = _changed(verb, attrs, old, saved, data)
        check(data["tables"])
        first, last = ((row["interface"], row["actual"]) if row and row["actual"] else None for row in (old, new))
        if last and last != first and last in [pair for pairs in _pairs() for pair in pairs]:
            raise ValueError("This address is on the interface already")
        # The options of the address must be known before the network puts it on the interface.
        _save(data)
        done = []
        try:
            if last and last != first:
                _network("add", *last, *(["disabled=yes"] if new["disabled"] else []))
                done.append(("remove", last))
            elif last and new["disabled"] != old["disabled"]:
                _network("disable" if new["disabled"] else "enable", *last)
                done.append(("disable" if old["disabled"] else "enable", last))
            if first and first != last:
                _network("remove", *first)
        except Exception:
            for undo, pair in reversed(done):
                _network(undo, *pair)
            data["tables"][ADDRESS] = before
            _save(data)
            raise
    follow()
    if any(row and row["from-pool"] for row in (old, new)):
        _tell()
    return {".id": new[".id"] if new else ident}


def _tell():
    """What an address takes from a pool, the DHCPv6 server must not give away."""
    import openros_dhcp6
    try:
        openros_dhcp6.wake()
    except (OSError, ValueError, subprocess.SubprocessError) as reason:
        print("DHCPv6:", reason, file=sys.stderr)


def follow():
    """Bring what depends on the addresses in line with them: advertisements, and whether the kernel makes its own."""
    store = _store()
    with store._lock():
        tables = store._load()["tables"]
        _link_local(tables)
        store.advertise(tables)


def refresh():
    """Pools change with every lease of a DHCPv6 client, and a new interface needs the settings too."""
    import openros_dhcp6
    import openros_dhcp_edge
    for service in (openros_dhcp6, openros_dhcp_edge):
        try:
            service.wake()
        except (OSError, ValueError, subprocess.SubprocessError) as reason:
            print("DHCPv6:", reason, file=sys.stderr)
    for follow_leases in (openros_dhcp6.settle, openros_dhcp_edge.lend):
        try:
            follow_leases()
        except (OSError, ValueError, subprocess.SubprocessError) as reason:
            print("DHCPv6:", reason, file=sys.stderr)
    store = _store()
    if not store.STATE.is_file():
        return
    moved = False
    with store._lock():
        data = store._load()
        before, known = data["tables"].get(ADDRESS, []), _rows(data["tables"])
        rows = [row for row in known if row[".id"] in {item[".id"] for item in before}]
        if rows:
            data["tables"][ADDRESS] = rows
        else:
            data["tables"].pop(ADDRESS, None)
        if rows != before:
            moved = True
            _save(data)
        pools = leased = None
        for row in rows:
            if row["disabled"] or not (row["from-pool"] or row["eui-64"]):
                continue
            if row["from-pool"] and pools is None:
                pools, leased = _pools(), _leased()
            try:
                wanted = _placed(row, rows, pools or {}, leased or [])
            except (OSError, ValueError):
                continue
            if wanted != row["actual"]:
                first, row["actual"], moved = row["actual"], wanted, True
                _save(data)
                if wanted:
                    _network("add", row["interface"], wanted)
                if first:
                    _network("remove", row["interface"], first)
        apply(data["tables"])
    if moved:
        follow()
        _tell()


def soon():
    """Ask for a refresh from a process that must not wait for one."""
    subprocess.Popen([sys.executable, "-B", str(Path(__file__).resolve()), "refresh"], stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, start_new_session=True,
                     env={**os.environ, "PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"})


# ---- settings ----
def _write(path, value):
    try:
        if path.read_text().strip() != str(value):
            path.write_text(f"{value}\n")
            return True
    except FileNotFoundError:
        pass  # the interface went away
    return False


def _devices():
    return [directory for directory in sorted(CONF.iterdir()) if directory.name not in ("all", "default", "lo") and directory.is_dir()]


def without_link_local(dev):
    """Whether nobody wants a generated link-local address on this interface."""
    try:
        return (CONF / "default/addr_gen_mode").read_text().strip() == "1" or dev in json.loads((_store().RUN / "linklocal.json").read_text())
    except (OSError, ValueError):
        return False


def _link_local(tables):
    """Whether the kernel makes link-local addresses. A manual one may take the place of the generated one."""
    marker = _store().RUN / "linklocal.json"
    before = set(json.loads(marker.read_text())) if marker.is_file() else set()
    everywhere = (tables.get(SETTINGS) or [{}])[0].get("disable-link-local-address", False)
    without = {row["interface"] for row in tables.get(ADDRESS, []) if not row["disabled"] and row["actual"]
               and not row["auto-link-local"] and ip.IPv6Interface(row["actual"]).ip.is_link_local}
    if not everywhere and not without and not before:
        return
    now, live = set(), _live()
    for directory in _devices():
        dev = directory.name
        if everywhere or dev in without:
            now.add(dev)
            _write(directory / "addr_gen_mode", 1)
            for (link, cidr), item in live.items():
                if link == dev and item.get("protocol") == "kernel_ll":
                    net.command("ip", "-6", "address", "del", cidr, "dev", dev)
        elif dev in before:
            try:
                own = (directory / "stable_secret").read_text()
            except OSError:
                own = None  # See openros_network.own_link_local().
            _write(directory / "addr_gen_mode", 2 if own else 0)
    _write(CONF / "default/addr_gen_mode", int(everywhere))
    net.atomic(marker, json.dumps(sorted(now)))


def settings():
    """The settings in force. forward is kept with the section settings, where the boot reads it."""
    from openros_management import execute
    kept = execute("ipv6/settings/print", {}, encrypted=True)[0][0]
    row = (_store().saved().get(SETTINGS) or [{}])[0]
    default, neigh = CONF / "default", NEIGH / "default"
    now = {"forward": kept["forward"], "disable-ipv6": (CONF / "all/disable_ipv6").read_text().strip() == "1",
           "accept-redirects": WHEN[int((default / "accept_redirects").read_text()) > 0],
           "accept-router-advertisements": WHEN[int((default / "accept_ra").read_text())],
           "accept-router-advertisements-on": "all", "disable-link-local-address": False,
           "multipath-hash-policy": HASHES[min(int(HASH.read_text()), 2)],
           **{key: int((neigh / name).read_text()) for key, name in LIMITS.items()}}
    return {**now, **{key: value for key, value in row.items() if key != ".id"}}


def change_settings(attrs):
    from openros_management import execute
    attrs, store = dict(attrs), _store()
    if attrs.keys() & {*SIZES}:
        # The three limits belong together, so all of them are kept with the first.
        attrs = {**{key: value for key, value in settings().items() if key in SIZES}, **attrs}
    if attrs.get("accept-router-advertisements-on", "all") not in ("all", "none"):
        from openros_firewall_rules import check as known
        known({"in-interface-list": attrs["accept-router-advertisements-on"]})
    if "forward" in attrs:
        execute("ipv6/settings/set", {"forward": attrs.pop("forward")}, encrypted=True)
    if not attrs:
        return
    with store._lock():
        data = store._load()
        rows = data["tables"].setdefault(SETTINGS, [])
        if not rows:
            rows.append({".id": f"*{data['next_id']:X}"})
            data["next_id"] += 1
        rows[0] = clean(SETTINGS, {**rows[0], **attrs})
        _save(data)
        apply(data["tables"])


def _listed(name):
    """The interfaces of a list. None stands for all."""
    if name in ("all", "none"):
        return None if name == "all" else set()
    from openros_firewall_rules import members
    return set(members([name]).get(name, ()))


def apply(tables):
    row = (tables.get(SETTINGS) or [{}])[0]
    if "disable-ipv6" in row:
        came = _write(CONF / "all/disable_ipv6", int(row["disable-ipv6"])) and not row["disable-ipv6"]
        _write(CONF / "default/disable_ipv6", int(row["disable-ipv6"]))
        if came:
            # The kernel dropped every address when IPv6 went off.
            for dev, cidr in _pairs()[0]:
                net.address(dev, cidr)
            net.settle_routes(net.load())
    chosen = _listed(row.get("accept-router-advertisements-on", "all"))
    for directory in (CONF / "default", *_devices()):
        if "accept-router-advertisements" in row or chosen is not None:
            inside = chosen is None or directory.name in chosen
            _write(directory / "accept_ra", WHEN.index(row.get("accept-router-advertisements", WHEN[1])) if inside else 0)
        if "accept-redirects" in row:
            _write(directory / "accept_redirects", WHEN.index(row["accept-redirects"]))
    for key, name in LIMITS.items():
        if key in row:
            for directory in NEIGH.iterdir() if name == "gc_stale_time" else (NEIGH / "default",):
                _write(directory / name, row[key])
    if "multipath-hash-policy" in row:
        _write(HASH, HASHES.index(row["multipath-hash-policy"]))
    _link_local(tables)


if __name__ == "__main__" and sys.argv[1:] == ["refresh"]:
    refresh()
