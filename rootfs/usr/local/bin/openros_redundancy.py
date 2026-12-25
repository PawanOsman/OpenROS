# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""IPv4 router redundancy, multicast forwarding and static Linux bridge entries."""
from __future__ import annotations

from contextlib import contextmanager, suppress
from copy import deepcopy
import fcntl
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import signal
import subprocess
import sys
import time

import openros_network as net
import openros_storage as storage
import openros_vrrp as vrrp

VRRP = "interface/vrrp"
PROXY = "routing/igmp-proxy"
PORT = PROXY + "/interface"
MFC = PROXY + "/mfc"
ALL = "all"  # every downstream that has no row of its own
HOST = "interface/bridge/host"
MDB = "interface/bridge/mdb"
EDIT = "add set remove enable disable"
SCHEMAS = {
    VRRP: (EDIT, "*name *interface address #vrid #priority interval #version ?preemption-mode authentication password v3-protocol "
           "?v3-checksum-as-v2 group-authority ~on-master ~on-backup ~on-fail arp arp-timeout remote-address "
           "#connection-tracking-port connection-tracking-mode ?disabled comment !vlan-id !running !state !mac-address"),
    PROXY: ("set", "?enabled ?quick-leave !running !status"),
    PORT: (EDIT, "*interface ?upstream #threshold alternative-subnets ?disabled comment !source-ip-address !running !rx-bytes !rx-packets !tx-bytes !tx-packets"),
    MFC: ("", "!group !source !upstream-interface !active-downstream-interfaces !bytes !packets !wrong-packets"),
    HOST: (EDIT, "*mac-address *bridge *interface #vid ?disabled comment !state !flags !managed !active"),
    MDB: (EDIT, "*bridge *interface *group #vid ?disabled comment !state !managed !active"),
}
SINGLE = {PROXY}
SECRET_FIELDS = {VRRP: ("password",)}
HINTS = {
    VRRP: "Add the virtual addresses to the new interface with /ip address or /ipv6 address. address= puts one IPv4 address on the interface below instead. Starts disabled. Permit VRRP protocol 112 between peers.",
    PROXY: "Enable after configuring one IPv4 upstream and at least one downstream. Quick leave assumes only one receiver per group downstream.",
    PORT: "Threshold is a minimum TTL. Alternative source networks are comma-separated IPv4 prefixes on the upstream only.",
    MFC: "Live IPv4 multicast forwarding cache from the Linux kernel.",
    HOST: "Static unicast forwarding on managed bridge ports. Specify the VID if VLAN filtering is active. Only managed entries can be removed.",
    MDB: "Permanent multicast memberships on managed bridge ports. Set the VID on VLAN-aware bridges. Learned entries are read-only.",
}
STATE = Path("/etc/openros/redundancy.json")
RUN = Path("/run/openros-redundancy")
SYS = Path("/sys/class/net")
PROGRAM = {VRRP: "keepalived", PROXY: "igmpproxy"}
DEFAULTS = {
    VRRP: {"vrid": 1, "priority": 100, "version": 3, "interval": "1s", "preemption-mode": True, "disabled": True, **vrrp.LATER},
    PROXY: {"enabled": False, "quick-leave": False},
    PORT: {"upstream": False, "threshold": 1, "alternative-subnets": "", "disabled": False},
    HOST: {"vid": 0}, MDB: {"vid": 0},
}
LIMITS = {VRRP: 64, PROXY: 1, PORT: 32, HOST: 512, MDB: 512}


@contextmanager
def _locked():
    # Serialize with creation, deletion and bridge membership in openros_network.
    fd = os.open("/run/openros-network.lock", os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _label(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", value):
        raise ValueError("Expected a simple Linux interface name")
    if value == "lo":
        raise ValueError("Loopback is not eligible")
    return value


def _address(value):
    try:
        peer = ip.IPv4Interface(str(value))
    except ValueError:
        raise ValueError("Expected a single virtual IPv4 address") from None
    addr = peer.ip
    if (peer.network.prefixlen != 32 or addr.is_multicast or addr.is_unspecified or addr.is_loopback
            or addr.is_reserved or addr.is_link_local or int(addr) < 1 << 24):
        raise ValueError("Specify a unicast virtual IPv4 address with no prefix or /32")
    return str(addr)


def _prefixes(value):
    if value == "":
        return ""
    if not isinstance(value, str) or len(value) > 512:
        raise ValueError("Invalid alternative source networks")
    networks = []
    for raw in value.split(","):
        try:
            prefix = ip.IPv4Network(raw.strip())
        except ValueError:
            raise ValueError("Expected IPv4 network prefixes") from None
        if (prefix.prefixlen < 8 or len(networks) >= 16 or any(prefix.overlaps(n) for n in networks)
                or any(prefix.overlaps(ip.IPv4Network(net)) for net in
                       ("0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3"))):
            raise ValueError("Use at most 16 distinct unicast source networks, /8 or narrower")
        networks.append(prefix)
    return ",".join(map(str, networks))


def _normalize(path, values):
    fields = {k.lstrip("*#?~") for k in SCHEMAS[path][1].split() if not k.startswith("!")}
    if values.keys() - fields:
        raise ValueError("Unknown or read-only attribute")
    clean = {}
    for key, value in values.items():
        if key in ("interface", "bridge", "name"):
            value = _label(value)
        elif key == "address":
            value = _address(value) if value else ""
        elif key == "alternative-subnets":
            value = _prefixes(value)
        elif key == "group":
            try:
                addr = ip.ip_address(str(value))
            except ValueError:
                raise ValueError("Expected an IPv4 or IPv6 multicast group") from None
            if (not addr.is_multicast or "%" in str(addr)
                    or addr in ip.ip_network("224.0.0.0/24") or addr in ip.ip_network("ff02::/16")):
                raise ValueError("Choose a multicast group outside the link-local control range")
            value = str(addr)
        elif key == "mac-address":
            if (not isinstance(value, str) or not re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", value)
                    or int(value[:2], 16) & 1 or value == "00:00:00:00:00:00"):
                raise ValueError("Expected a unicast MAC address")
            value = value.lower()
        elif key == "interval" or path == VRRP and key in vrrp.LATER and key != "v3-checksum-as-v2":
            value = vrrp.clean(key, value)
        elif key in ("version", "vrid", "priority", "threshold", "vid"):
            bounds = {"version": (2, 3), "vrid": (1, 255), "priority": (1, 254),
                      "threshold": (1, 255), "vid": (0, 4094)}
            if not re.fullmatch("[0-9]{1,4}", str(value)):
                raise ValueError("Expected an unsigned integer")
            value = net.number(value, *bounds[key])
        elif key == "comment":
            if not isinstance(value, str) or len(value) > 255 or not value.isprintable():
                raise ValueError("Invalid comment")
        else:
            value = net.yes(str(value).lower())
        clean[key] = value
    return clean


def _key(path, row):
    if path == HOST:
        return row["bridge"], row["vid"], row["mac-address"].lower()
    if path == MDB:
        return row["bridge"], row["vid"], row["interface"], row["group"]
    if path == VRRP:
        return row["interface"], row["vrid"]
    return row.get("interface")


def validate_settings(data):
    """Pure schema and cross-row validation, also used for offline restore."""
    if (not isinstance(data, dict) or set(data) != {"schema", "tables"}
            or type(data["schema"]) is not int or data["schema"] != 1
            or not isinstance(data["tables"], dict) or data["tables"].keys() != LIMITS.keys()):
        raise ValueError("Invalid redundancy configuration")
    tables = data["tables"]
    ids, names, addresses = set(), set(), set()
    for path, rows in tables.items():
        if not isinstance(rows, list) or len(rows) > LIMITS[path] or (path == PROXY and len(rows) != 1):
            raise ValueError("Invalid number of redundancy records")
        keys = set()
        required = {k[1:] for k in SCHEMAS[path][1].split() if k.startswith("*")}
        for row in rows:
            if (not isinstance(row, dict) or not isinstance(row.get(".id"), str)
                    or not re.fullmatch(r"\*[0-9A-F]{8}", row[".id"]) or row[".id"] in ids
                    or not (required | DEFAULTS[path].keys() - (vrrp.LATER.keys() if path == VRRP else set())) <= row.keys()):
                raise ValueError("Invalid or incomplete redundancy record")
            ids.add(row[".id"])
            values = {k: v for k, v in row.items() if k != ".id"}
            clean = _normalize(path, values)
            if clean != values or any(type(clean[k]) is not type(v) for k, v in values.items()):
                raise ValueError("Noncanonical redundancy record")
            key = _key(path, row)
            if key in keys:
                raise ValueError("already have such interface" if path == PORT else
                                 "Duplicate interface, router ID or forwarding entry")
            keys.add(key)
            if path == VRRP:
                row = {**vrrp.LATER, **row}
                if row["name"] in names or row["address"] and row["address"] in addresses:
                    raise ValueError("VRRP names and virtual addresses must be unique")
                names.add(row["name"])
                addresses.add(row["address"])
                vrrp.check(row)
            if path == PORT and row["interface"] == ALL and row["upstream"]:
                raise ValueError("Select one interface as the upstream")
            if path == PORT and row["alternative-subnets"] and not row["upstream"]:
                raise ValueError("Only the upstream can have alternative source networks")
            if path in (HOST, MDB) and row["interface"] == row["bridge"]:
                raise ValueError("Specify a bridge member port")
    active = [r for r in tables[PORT] if not r["disabled"]]
    upstream = sum(r["upstream"] for r in active)
    if upstream > 1:
        raise ValueError("only one upstream interface allowed")
    if (tables[PROXY][0]["enabled"] and (not upstream or len(active) < 2)):
        raise ValueError("IGMP proxy needs exactly one active upstream and at least one downstream")


def _load():
    if not STATE.exists():
        tables = {path: [] for path in LIMITS}
        tables[PROXY] = [{".id": "*00000001", **DEFAULTS[PROXY]}]
        return {"schema": 1, "tables": tables}
    data = json.loads(storage._read(STATE))
    validate_settings(data)
    vrrp.upgraded(data["tables"], VRRP)
    return data


def check_detach(devices, *, port_only=False):
    # Called under the network lock, before detaching a port or removing a link.
    tables = _load()["tables"]
    for path in (HOST, MDB):
        if any(r["interface"] in devices or (not port_only and r["bridge"] in devices) for r in tables[path]):
            raise ValueError("Remove managed bridge hosts and multicast memberships first")
    if not port_only and any(r["interface"] in devices for path in (VRRP, PORT) for r in tables[path]):
        raise ValueError("Remove VRRP and IGMP proxy references before removing the interface")


def _edit(tables, path, verb, attrs):
    rows = tables[path]
    values = dict(attrs)
    selector = values.pop(".id", None)
    if verb == "add":
        if selector is not None:
            raise ValueError("An ID is assigned on creation")
        row = {".id": "*" + secrets.token_hex(4).upper(), **DEFAULTS[path], **_normalize(path, values)}
        rows.append(row)
        return row
    if path == PROXY and selector is None:
        selector = rows[0][".id"]
    row = next((r for r in rows if r[".id"] == selector), None)
    if not row:
        raise ValueError("Select a managed record by ID")
    if verb != "set" and values:
        raise ValueError("Expected only an entry selector")
    if verb == "remove":
        rows.remove(row)
    elif verb in ("enable", "disable"):
        row["disabled"] = verb == "disable"
    else:
        if not values:
            raise ValueError("Missing settings")
        row.update(_normalize(path, values))
    return row


def _live_id(value):
    return "*D" + hashlib.sha256(str(value).encode()).hexdigest()[:8].upper()


def _text(file):
    try:
        return Path(file).read_text().strip()
    except OSError:
        return ""


def _json(*args):
    return json.loads(net.command(*args) or "[]")


def _learned(path):
    if path == HOST:
        found = _json("bridge", "-j", "fdb", "show")
        # A VXLAN interface has a table of its own that tells behind which router an address is.
        far = {(item.get("ifname"), item.get("mac")): item["dst"] for item in found if item.get("dst")}
        untagged = {(item["ifname"], vlan["vlan"]) for item in _json("bridge", "-j", "vlan", "show")
                    for vlan in item.get("vlans", []) if "PVID" in vlan.get("flags", [])} if far else set()
        for item in found:
            dev = item.get("ifname") or item.get("dev")
            bridge, mac = item.get("master"), item.get("mac")
            if not dev or not mac or not bridge or item.get("dst"):
                continue
            vid = int(item.get("vlan") or 0)
            row = {"interface": dev, "bridge": bridge, "mac-address": mac.lower(), "vid": vid, "flags": item.get("flags", []),
                   "state": item.get("state", "dynamic")}
            if (dev, mac) in far and row["state"] != "permanent" and (
                    (dev, vid) in untagged if _text(SYS / bridge / "bridge/vlan_filtering") == "1" else not vid):
                row["remote-ip"] = far[dev, mac]
            yield row
        return
    data = _json("bridge", "-j", "mdb", "show")
    for block in ([data] if isinstance(data, dict) else data):
        for item in block.get("mdb", []):
            bridge = item.get("dev") or block.get("ifname") or block.get("dev")
            group = item.get("grp")
            if not bridge or not item.get("port") or not group or item.get("src"):
                continue
            yield {"bridge": bridge, "interface": item["port"], "group": group,
                   "vid": int(item.get("vid") or 0), "state": item.get("state", "")}


def _matches(path, saved, item):
    # Local/permanent FDB entries belong to the kernel. The static records
    # installed with 'master static' have NUD_NOARP (reported as static).
    return (saved["interface"] == item["interface"]
            and item["state"] == ("static" if path == HOST else "permanent"))


def _used(path, item):
    """Whether the bridge looks at such an entry: one with a VLAN ID needs VLAN filtering, a multicast group snooping."""
    bridge = SYS / item["bridge"] / "bridge"
    filtering = _text(bridge / "vlan_filtering") == "1"
    if path == HOST:
        return filtering or not item["vid"]
    return _text(bridge / "multicast_snooping") == "1" and filtering == bool(item["vid"])


def _bridge_rows(path, tables):
    saved = [_key(path, entry) for entry in tables[path]]
    live = [item for item in _learned(path) if _key(path, item) in saved or _used(path, item)]
    # Entries of earlier versions do not say that they are on.
    saved = [{"disabled": False, **entry} for entry in tables[path]]
    wanted = {_key(path, entry): entry for entry in saved if not entry["disabled"]}
    rows = []
    for item in live:
        key = _key(path, item)
        row = wanted.get(key)
        if row and _matches(path, row, item):
            rows.append({**row, **item, "active": True, "managed": True})
            del wanted[key]
        else:
            rows.append({".id": _live_id((path, key, item["interface"])), **item,
                         "active": True, "managed": False})
    return rows + [dict(row, state="absent", managed=True, active=False)
                   for row in saved if row["disabled"] or _key(path, row) in wanted]


def _bridge_command(path, entry, adding):
    action = "add" if adding else "del"
    if path == HOST:
        args = ["bridge", "fdb", action, entry["mac-address"], "dev", entry["interface"], "master", "static"]
        if entry["vid"]:
            args.extend(("vlan", entry["vid"]))
    else:
        args = ["bridge", "mdb", action, "dev", entry["bridge"], "port", entry["interface"], "grp", entry["group"]]
        if adding:
            args.append("permanent")
        if entry["vid"]:
            args.extend(("vid", entry["vid"]))
    net.command(*args)


def _bridge_change(path, entry, adding, *, replay=False):
    import openros_switching as switching
    matches = [v for v in _learned(path) if _key(path, v) == _key(path, entry)]
    if matches:
        exact = len(matches) == 1 and _matches(path, entry, matches[0])
        if replay and exact:
            return False
        if adding or not exact:
            raise ValueError("A conflicting live bridge entry exists. Learned or unmanaged rows cannot be replaced")
    elif not adding:
        return False
    bridge, dev = entry["bridge"], entry["interface"]
    cfg = net.load()
    if (cfg["links"].get(bridge, {}).get("kind") != "bridge" or cfg["ports"].get(dev) != bridge
            or (SYS / dev / "master").resolve().name != bridge):
        raise ValueError("Select a managed bridge and an attached port")
    if adding:
        filtering = _text(SYS / bridge / "bridge/vlan_filtering")
        if filtering != ("1" if entry["vid"] else "0"):
            raise ValueError("A VID is required only when bridge VLAN filtering is enabled")
        if entry["vid"] and dev not in switching._vlan_map(cfg).get((bridge, entry["vid"]), {}):
            raise ValueError("The selected port is not a member of that VLAN")
    _bridge_command(path, entry, adding)
    return True


def _bridge_apply(path, before, after):
    """Put after in the place of before in the kernel. Either may be absent or off. Return what undoes it."""
    plain = [{k: v for k, v in row.items() if k != "comment"} if row and not row.get("disabled") else None for row in (before, after)]
    if plain[0] == plain[1]:
        return lambda: None
    steps = []

    def restore():
        for entry, added in reversed(steps):
            _bridge_command(path, entry, not added)

    try:
        for entry, adding in ((plain[0], False), (plain[1], True)):
            if entry and _bridge_change(path, entry, adding):
                steps.append((entry, adding))
    except Exception:
        restore()
        raise
    return restore


def _vifs():
    for line in _text("/proc/net/ip_mr_vif").splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 6 and all(fields[i].isdigit() for i in (0, 2, 3, 4, 5)):
            yield int(fields[0]), {"interface": fields[1], "rx-bytes": int(fields[2]), "rx-packets": int(fields[3]),
                                   "tx-bytes": int(fields[4]), "tx-packets": int(fields[5])}


def _mfc_rows():
    ports = {index: item["interface"] for index, item in _vifs()}
    for line in _text("/proc/net/ip_mr_cache").splitlines()[1:]:
        fields = line.split()
        if (len(fields) < 6 or not all(re.fullmatch("[a-fA-F0-9]{8}", value) for value in fields[:2])
                or not all(value.isdecimal() for value in fields[2:6])):
            continue
        group, source = (str(ip.IPv4Address(int(word, 16).to_bytes(4, sys.byteorder))) for word in fields[:2])
        downstream = [ports[int(i)] for col in fields[6:] if (i := col.split(":")[0]).isdigit() and int(i) in ports]
        yield {".id": _live_id((source, group, fields[2])), "source": source, "group": group,
               "upstream-interface": ports.get(int(fields[2]), ""), "active-downstream-interfaces": ",".join(downstream),
               "packets": int(fields[3]), "bytes": int(fields[4]), "wrong-packets": int(fields[5])}


def _interfaces():
    links = {link["ifname"]: link for link in _json("ip", "-j", "-d", "link", "show")}
    addresses = {}
    for entry in _json("ip", "-j", "-4", "address", "show"):
        for addr in entry.get("addr_info", []):
            if addr.get("local") and addr.get("scope") == "global":
                value = ip.IPv4Interface(f"{addr['local']}/{addr['prefixlen']}")
                addresses.setdefault(entry["ifname"], []).append(value)
    return links, addresses


def _eligible(dev, links, addresses):
    link = links.get(dev, {})
    flags = set(link.get("flags", []))
    if (link.get("link_type") != "ether" or link.get("master") or not {"UP", "MULTICAST"} <= flags
            or not addresses.get(dev)):
        raise ValueError(f"{dev} needs an up, numbered, multicast-capable Ethernet, bridge or VLAN interface")
    if link.get("linkinfo", {}).get("info_kind") == "vlan":
        detail = link["linkinfo"].get("info_data", {})
        cfg = net.load()["links"].get(dev, {})
        if (cfg.get("kind") != "vlan" or str(cfg.get("vlan-id")) != str(detail.get("id"))
                or cfg.get("link") != link.get("link")):
            raise ValueError("Use a managed VLAN with the configured parent and VLAN ID")


def _vrrp_config(rows, previous, kept=False):
    """kept: the routers with address= were checked when they were set, and are only written again."""
    links, addresses = _interfaces()
    old = {(r["interface"], r["address"]) for r in previous if not r["disabled"]}
    virtual = {v["address"] for v in rows} | {addr for _, addr in old}
    local = [(dev, addr) for dev, values in addresses.items() for addr in values]
    config = net.load() if _pending is None else _pending
    managed = {str(ip.IPv4Interface(cidr).ip) for _, cidr in config["addresses"] if ":" not in cidr}
    lines = vrrp.instances(rows, links, config)
    for row in rows:
        if vrrp.own(row):
            continue
        dev, vip = row["interface"], ip.IPv4Address(row["address"])
        if kept:
            lines += vrrp.instance(row, [f"{vip}/32 dev {dev}"]) if dev in links else []
            continue
        _eligible(dev, links, addresses)
        if (str(vip) in managed or any(a.ip == vip and (d != dev or (d, str(vip)) not in old
                                                      or a.network.prefixlen != 32) for d, a in local)):
            raise ValueError("A virtual address cannot replace an existing local address")
        if not any(str(a.ip) not in virtual and vip in a.network and a.network.prefixlen < 31
                   and vip not in (a.network.network_address, a.network.broadcast_address) for a in addresses[dev]):
            raise ValueError(f"The virtual address must be a distinct host on an IPv4 subnet of {dev}")
        lines += vrrp.instance(row, [f"{vip}/32 dev {dev}"])
    return "\n".join(lines).encode()


def _each(rows, links, addresses):
    """The rows with one for each interface that a row for all of them stands for."""
    named = {row["interface"] for row in rows}
    for row in rows:
        if row["interface"] != ALL:
            yield row
            continue
        for dev in sorted(set(links) - named - {"lo"}):
            with suppress(ValueError):
                _eligible(dev, links, addresses)
                yield {**row, "interface": dev}


def _igmp_config(settings, rows):
    """None as long as the proxy has no way up or none down. An interface that cannot take part yet is left out."""
    links, addresses = _interfaces()
    lines = ["quickleave"] if settings["quick-leave"] else []
    configured, ready = set(), []
    for row in _each(rows, links, addresses):
        with suppress(ValueError):
            _eligible(row["interface"], links, addresses)
            ready.append(row)
    if {row["upstream"] for row in ready} != {True, False}:
        return None
    for row in ready:
        dev = row["interface"]
        configured.add(dev)
        role = "upstream" if row["upstream"] else "downstream"
        lines.append(f"phyint {dev} {role} ratelimit 0 threshold {row['threshold']}")
        if row["alternative-subnets"]:
            lines.extend("    altnet " + subnet for subnet in row["alternative-subnets"].split(","))
    # Some igmpproxy versions treat unspecified ports as downstream. Never
    # implicitly include a management, wireless, VLAN or container interface.
    for dev in sorted(set(links) - configured - {"lo"}):
        lines.append(f"phyint {_label(dev)} disabled")
    return ("\n".join(lines) + "\n").encode()


def _program(service):
    binary = shutil.which(PROGRAM[service], path="/usr/sbin:/sbin:/usr/bin:/bin")
    if not binary:
        raise ValueError(f"{PROGRAM[service]} is unavailable on this image")
    return Path(binary).resolve()


def _owner_file(service):
    return RUN / (PROGRAM[service] + ".owner")


def _conf_file(service):
    return RUN / (PROGRAM[service] + ".conf")


def _identity(proc):
    fields = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    if fields[0] in ("Z", "X"):
        return None
    return fields[19]


def _owner(service):
    try:
        owner = json.loads(storage._read(_owner_file(service), 256))
        pid = owner["pid"]
        if type(pid) is not int or pid <= 1:
            raise ValueError("Invalid service owner")
        fd = os.pidfd_open(pid)
    except (FileNotFoundError, ProcessLookupError):
        return None
    proc = Path("/proc") / str(pid)
    try:
        # pidfd pins the process across the identity check and signal. A
        # recycled numeric PID or an unrelated distro service is never killed.
        if (owner["start"] and _identity(proc) == owner["start"] and os.getsid(pid) == pid
                and (proc / "exe").resolve(strict=True) == _program(service)):
            return fd
    except (ProcessLookupError, FileNotFoundError):
        pass
    except Exception:
        os.close(fd)
        raise
    os.close(fd)
    return None


def _running(service):
    fd = _owner(service)
    if fd is None:
        return False
    os.close(fd)
    return True


def _stop(service):
    fd = _owner(service)
    if fd is None:
        return
    try:
        with suppress(ProcessLookupError):
            signal.pidfd_send_signal(fd, signal.SIGTERM)
        if not select.select([fd], [], [], 6)[0]:
            raise ValueError(f"Timed out stopping managed {PROGRAM[service]}")
        _owner_file(service).unlink(missing_ok=True)
    finally:
        os.close(fd)


def _reload(service, content):
    """Give a running keepalived other settings. The virtual routers that stay the same keep their state."""
    fd = _owner(service)
    if fd is None:
        raise ValueError(f"{PROGRAM[service]} is not running")
    try:
        storage._write(_conf_file(service), content)
        signal.pidfd_send_signal(fd, signal.SIGHUP)
        if select.select([fd], [], [], .3)[0]:
            raise ValueError(f"{PROGRAM[service]} ended with the new settings")
    finally:
        os.close(fd)


def _prepare(service, content):
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise ValueError("Safe process control is unavailable")
    binary = _program(service)
    RUN.mkdir(mode=0o700, exist_ok=True)
    if RUN.is_symlink() or RUN.stat().st_uid != 0 or RUN.stat().st_mode & 0o077:
        raise ValueError("Expected a private runtime directory")
    if service == VRRP:
        candidate = RUN / "candidate.conf"
        storage._write(candidate, content)
        try:
            result = subprocess.run([binary, "-t", "-P", "-f", candidate], timeout=20,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
            if result.returncode:
                raise ValueError("Keepalived rejected the generated VRRP configuration")
        except subprocess.TimeoutExpired:
            raise ValueError("Keepalived configuration validation timed out") from None
        finally:
            candidate.unlink(missing_ok=True)


def _start(service, content):
    binary = _program(service)
    for proc in Path("/proc").glob("[0-9]*"):
        with suppress(OSError):
            if (proc / "exe").resolve(strict=True) == binary:
                raise ValueError(f"Another {PROGRAM[service]} service is running")
    if service == PROXY and next(_vifs(), None):
        raise ValueError("IPv4 multicast forwarding is already in use")
    config = _conf_file(service)
    storage._write(config, content)
    if service == VRRP:
        child_pid = RUN / "vrrp.pid"
        child_pid.unlink(missing_ok=True)
        args = [binary, "-n", "-P", "-f", config, "-p", RUN / "keepalived.pid", "-r", child_pid]
    else:
        # -d keeps igmpproxy in the foreground. We supervise the precise
        # process we launched and do not consult its global pidfile.
        args = [binary, "-d", config]
    proc = subprocess.Popen(args, start_new_session=True, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    try:
        start = _identity(Path(f"/proc/{proc.pid}"))
        if not start:
            raise ValueError("Managed service exited early")
        target = {line.split()[1] for line in content.decode().splitlines()
                  if line.startswith("phyint ") and not line.endswith(" disabled")}
        # A router that starts with everything set up has a lot to do.
        deadline = time.monotonic() + 20
        while proc.poll() is None and time.monotonic() < deadline:
            if service == VRRP:
                child = _text(child_pid)
                if child.isdecimal():
                    child_proc = Path("/proc") / child
                    if (os.getsid(int(child)) == proc.pid and (child_proc / "exe").resolve() == binary):
                        break
            elif target and target == {v["interface"] for _, v in _vifs()}:
                break
            time.sleep(.08)
        else:
            raise ValueError(f"{PROGRAM[service]} could not activate all required components")
        owner = {"pid": proc.pid, "start": start}
        storage._write(_owner_file(service), json.dumps(owner).encode())
        if not _running(service):
            raise ValueError("Service ownership could not be confirmed")
    except Exception:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        raise


def _configure(service, tables, old, kept=False):
    previous = [r for r in old[VRRP] if not r["disabled"]]
    running = _running(service)
    if service == VRRP:
        rows = [r for r in tables[VRRP] if not r["disabled"]]
        content = _vrrp_config(rows, previous if running else [], kept) if rows else None
        # Nothing runs while every virtual router waits for an address or its interface.
        content = content or None
    else:
        settings = tables[PROXY][0]
        if settings["enabled"]:
            from openros_routing import guard_igmp_proxy
            guard_igmp_proxy()
        ports = [r for r in tables[PORT] if not r["disabled"]]
        content = _igmp_config(settings, ports) if settings["enabled"] else None
    prior = storage._read(_conf_file(service)) if running else None
    if prior == content:
        return lambda: None
    if content is not None:
        _prepare(service, content)

    def restore():
        if service == VRRP and prior is not None and _running(service):
            return _reload(service, prior)
        _stop(service)
        if prior is not None:
            _start(service, prior)
        else:
            _conf_file(service).unlink(missing_ok=True)

    again = service == VRRP and running and content is not None
    if running and not again:
        _stop(service)
    try:
        if again:
            _reload(service, content)
        elif content is not None:
            _start(service, content)
        else:
            _conf_file(service).unlink(missing_ok=True)
    except Exception:
        restore()
        raise
    return restore


def read(path):
    if path not in SCHEMAS:
        raise ValueError("Unknown redundancy menu")
    if path == MFC:
        return list(_mfc_rows())
    tables = _load()["tables"]
    if path in (HOST, MDB):
        return _bridge_rows(path, tables)
    running = _running(VRRP if path == VRRP else PROXY)
    if path == PROXY:
        row = tables[path][0]
        status = "running" if running else ("unavailable" if row["enabled"] else "disabled")
        return [dict(row, running=running, status=status)]
    if not tables[path]:
        return []
    links, addresses = _interfaces()
    ports = {r["interface"]: r for _, r in _vifs()} if path == PORT and running else {}
    result = []
    config, found = (net.load(), vrrp.present()) if path == VRRP else (None, None)
    for row in tables[path]:
        dev = row["interface"]
        local = [str(addr.ip) for addr in addresses.get(dev, [])]
        if path == PORT:
            waiting = ""
            if not row["disabled"] and dev not in ports:
                try:
                    if dev != ALL:
                        _eligible(dev, links, addresses)
                    if not ports:
                        waiting = "the proxy needs one interface with upstream=yes and another one without it"
                except ValueError as error:
                    waiting = str(error)
            if dev == ALL:
                named = {item["interface"] for item in tables[path]}
                others = [] if row["disabled"] else [name for name in ports if name not in named]
                result.append({**row, "running": bool(others), "waiting": waiting})
                result += [{**row, **ports[name], ".id": _live_id((path, name)), "comment": "", "dynamic": True, "running": True,
                            "source-ip-address": str(next((addr.ip for addr in addresses.get(name, [])), ""))} for name in others]
                continue
            result.append({**row, **ports.get(dev, {}), "source-ip-address": local[0] if local else "", "waiting": waiting,
                           "running": bool(dev in ports and not row["disabled"])})
            continue
        info = links.get(dev, {}).get("linkinfo", {})
        vid = info.get("info_data", {}).get("id", "") if info.get("info_kind") == "vlan" else ""
        active = running and not row["disabled"]
        if vrrp.own(row):
            status = vrrp.state(row, tables[path], running, links, config, found)
            active = status in ("address-active", "waiting")
        elif row["disabled"]:
            status = "disabled"
        elif not active or dev not in links:
            status = "unavailable"
        elif not links[dev].get("flags") or "LOWER_UP" not in links[dev]["flags"]:
            status = "link-down"
        else:
            # A missing address on a live link could mean BACKUP, INIT or
            # FAULT. Do not claim an election result from link status alone.
            status = "address-active" if row["address"] in local else "waiting"
        result.append({**{key: value for key, value in row.items() if key != "password"}, "vlan-id": vid, "running": active, "state": status,
                       "mac-address": vrrp.mac(row)})
    return result


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported redundancy operation")
    with _locked():
        old = _load()
        data = deepcopy(old)
        row = _edit(data["tables"], path, verb, attrs)
        validate_settings(data)
        if path == VRRP:
            _named(old["tables"][path], data["tables"][path], verb, row)
        if path in (HOST, MDB):
            restore = _bridge_apply(path, next((r for r in old["tables"][path] if r[".id"] == row[".id"]), None),
                                    None if verb == "remove" else row)
        else:
            restore = _configure(VRRP if path == VRRP else PROXY, data["tables"], old["tables"])
        try:
            storage._write(STATE, (json.dumps(data, sort_keys=True) + "\n").encode())
        except OSError:
            restore()
            raise
        if path == VRRP:
            _settled(data["tables"][path])
            if verb == "remove":
                _orphaned(row)
        return {".id": row[".id"], "removed": True} if verb == "remove" else row


def _named(before, after, verb, row):
    """Whether the name of a virtual router is free, and the leader of its group there."""
    was = next((entry for entry in before if entry[".id"] == row[".id"]), None)
    if verb not in ("add", "set"):
        return
    if vrrp.own(row) and (not was or not vrrp.own(was) or was["name"] != row["name"]):
        if (SYS / row["name"]).exists() or row["name"] in net.load()["links"]:
            raise ValueError(f"already have interface with name {row['name']}")
        net.unlisted(row["name"])
    leader = row["group-authority"]
    if (leader not in ("", "self") and (not was or was["group-authority"] != leader)
            and not any(vrrp.own(entry) and entry["name"] == leader for entry in after)):
        raise ValueError("group-authority names no VRRP interface")


def _settled(rows):
    with suppress(OSError, ValueError, subprocess.SubprocessError):
        vrrp.finish(rows, _interfaces()[0], net.load() if _pending is None else _pending)


def _orphaned(row):
    """The addresses of an interface go with it."""
    config = net.load()
    left = [pair for pair in config["addresses"] if pair[0] != row["name"]]
    if vrrp.own(row) and left != config["addresses"]:
        config["addresses"] = left
        net.atomic(net.STATE, json.dumps(config, indent=2) + "\n")


# The settings of the network while a command of theirs that has the lock is not finished.
_pending = None


def readdress(config):
    """The addresses of a VRRP interface changed. The caller has the lock and saves config afterwards."""
    global _pending
    tables, _pending = _load()["tables"], config
    try:
        _configure(VRRP, tables, tables, kept=True)
        _settled(tables[VRRP])
    finally:
        _pending = None


def _reached(rows):
    """Linux drops the routes through a virtual router when another router takes its addresses. They come back with them."""
    config = net.load()
    routers = [row for row in rows if vrrp.own(row) and not row["disabled"]]
    names = {row["name"] for row in routers}
    places = [entry.network for row in routers for part in vrrp.addresses(row, config) for entry in part]
    net.settle_routes(config, [route for route in config["routes"] if route.get("interface") in names or route.get("gateway") and any(
        ip.ip_address(route["gateway"]) in place for place in places)])


def follow(undone=False):
    """Take interfaces that came or went into the proxy and into the virtual routers.

    undone: Safe Mode put back an older configuration, so also the last virtual router may have gone."""
    if not STATE.exists() and not undone:
        return
    with _locked():
        tables = _load()["tables"]
        if undone or any(vrrp.own(row) and not row["disabled"] for row in tables[VRRP]):
            _configure(VRRP, tables, tables, kept=True)
            _settled(tables[VRRP])
            with suppress(OSError, ValueError, subprocess.SubprocessError):
                _reached(tables[VRRP])
        if tables[PROXY][0]["enabled"]:
            _configure(PROXY, tables, tables)


def boot():
    """Called after bridge policies, VLAN addressing, firewall and forwarding."""
    if not STATE.exists():
        return
    with _locked():
        tables = _load()["tables"]
        failed = set()
        for path in (HOST, MDB):
            for row in tables[path]:
                if row.get("disabled"):
                    continue
                try:
                    _bridge_change(path, row, True, replay=True)
                except (OSError, ValueError, subprocess.SubprocessError):
                    failed.add(path)
        for service in PROGRAM:
            try:
                _configure(service, tables, tables)
            except (OSError, ValueError, subprocess.SubprocessError):
                failed.add(service)
        _settled(tables[VRRP])
        if failed:
            raise ValueError("Could not restore " + ", ".join(sorted(failed)))


if __name__ == "__main__":
    if sys.argv[1:] != ["replay"]:
        raise SystemExit("Expected replay")
    boot()
