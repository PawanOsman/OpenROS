# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Managed DHCPv6 address and prefix assignment using a private Kea instance.

An empty installation starts no listener. Entries are disabled on creation
unless explicitly enabled. No interfaces or routes are changed here.
"""
from __future__ import annotations

from contextlib import contextmanager
import copy
import csv
import fcntl
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import time

from openros_network import atomic, command, name, number, yes
from openros_dhcp import elapsed, interval, label, members

STATE = Path("/etc/openros/dhcp6.json")
RUN = Path("/run/openros-dhcp6")
KEA = "/usr/sbin/kea-dhcp6"
CONFIG = RUN / "managed.conf"
PID = RUN / "managed.kea-dhcp6.pid"
LEASES = RUN / "leases6.csv"
POOL, USED = "ipv6/pool", "ipv6/pool/used"
SERVER = "ipv6/dhcp-server"
BINDING, OPTION, SETS = SERVER + "/binding", SERVER + "/option", SERVER + "/option/sets"
SINGLE = set()
SCHEMAS = {
    POOL: ("add set remove", "*name *prefix *#prefix-length !actual-prefix comment"),
    USED: ("", "!pool !prefix !owner !info"),
    SERVER: ("add set remove enable disable",
             "*name *interface prefix-pool address-pool lease-time dhcp-options ?rapid-commit ?disabled comment !status !subnet"),
    BINDING: ("add set remove enable disable make-static",
              "*address *duid *server binding-type dhcp-options ?disabled comment !iaid !active-server "
              "!life-time !expire-time !last-seen !status !dynamic !prefix-or-address-pool"),
    OPTION: ("add set remove", "*name *#code *value !raw-value comment"),
    SETS: ("add set remove", "*name *options comment"),
}
HINTS = {
    POOL: "Choose a routed IPv6 prefix. Use prefix length 128 for addresses, or a shorter length for delegations.",
    USED: "Live address and prefix leases and enabled static reservations, grouped by their assigned pool.",
    SERVER: "New servers start disabled. Assign a LAN IPv6 address before enabling. Configure router advertisements separately in ND.",
    BINDING: "Use a client DUID and server name. Fixed addresses and delegated prefixes are reserved by DUID. IAID is observed only.",
    OPTION: "Use 0x followed by hex bytes. DNS server option 23 also accepts IPv6 addresses, and option 24 accepts domain names.",
    SETS: "Enter comma-separated option names. Assign option sets and individual options through DHCP Options.",
}
LIMITS = {POOL: 256, SERVER: 64, OPTION: 256, SETS: 128, BINDING: 2048}


def _unicast(value):
    if "%" in value:
        raise ValueError("expected an unscoped IPv6 address")
    addr = ip.IPv6Address(value)
    if addr.is_unspecified or addr.is_link_local or addr.is_loopback or addr.is_multicast or addr.ipv4_mapped:
        raise ValueError("expected a unicast DHCPv6 address")
    return addr


def _prefix(value):
    if "%" in value or "/" not in value:
        raise ValueError("expected an IPv6 prefix")
    net = ip.IPv6Network(value)
    _unicast(str(net.network_address))
    if net.prefixlen < 8:
        raise ValueError("DHCPv6 prefix is too broad")
    return net


def _duid(value):
    if not re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){2,129}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{2}){3,130}", value):
        raise ValueError("expected a hexadecimal DUID")
    data = bytes.fromhex(value.replace(":", ""))
    if not any(data):
        raise ValueError("empty DHCPv6 DUID")
    return data.hex(":")


def _option(item):
    code = number(item["code"], 1, 65535)
    value = item["value"]
    # Kea must retain exclusive ownership of transport, IDs, IA containers,
    # relay, authentication, status and reconfiguration protocol options.
    if code <= 16 or code in {18, 19, 20, 25, 26, 32, 36, 37, 38, 39, 43, 44, 45, 46, 67, 79}:
        raise ValueError("reserved DHCPv6 control option")
    if value.startswith("0x"):
        if not re.fullmatch(r"0x(?:[0-9a-fA-F]{2}){1,1024}", value):
            raise ValueError("expected complete DHCPv6 hex octets")
        raw = bytes.fromhex(value[2:])
    elif code == 23:
        raw = b"".join(_unicast(addr.strip()).packed for addr in value.split(","))
    elif code == 24:
        raw = bytearray()
        for domain in value.split(","):
            domain = domain.strip().removesuffix(".")
            if len(domain) > 253:
                raise ValueError("domain is too long")
            for part in domain.split("."):
                if not re.fullmatch("[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part):
                    raise ValueError("invalid DNS search domain")
                raw.append(len(part))
                raw.extend(part.encode("ascii"))
            raw.append(0)
    elif value.startswith("'") and value.endswith("'") and len(value) >= 3:
        raw = value[1:-1].encode()
    else:
        raise ValueError("expected 0x hex bytes or a quoted text option")
    if not 1 <= len(raw) <= 1024 or code == 23 and len(raw) % 16:
        raise ValueError("invalid DHCPv6 option length")
    return {"code": code, "space": "dhcp6", "csv-format": False, "data": raw.hex()}


def _record(path, source):
    if not isinstance(source, dict) or not re.fullmatch(r"\*[1-9A-F][0-9A-F]{0,7}", str(source.get(".id", ""))):
        raise ValueError("invalid DHCPv6 object ID")
    fields = {field.lstrip("*#?"): field for field in SCHEMAS[path][1].split() if not field.startswith("!")}
    if source.keys() - fields.keys() - {".id"}:
        raise ValueError("unsupported or read-only DHCPv6 field")
    row = {".id": source[".id"]}
    for key, spec in fields.items():
        value = source.get(key)
        if value is None or value == "":
            if "*" in spec:
                raise ValueError("missing DHCPv6 " + key)
            continue
        if "?" in spec:
            row[key] = value if type(value) is bool else yes(str(value).lower())
        elif "#" in spec:
            row[key] = number(value, 1, 65535)
        elif (isinstance(value, str) and value.isprintable()
              and len(value.encode()) <= (2050 if key == "value" else 512)):
            row[key] = value
        else:
            raise ValueError("invalid DHCPv6 " + key)
    if "name" in fields:
        label(row["name"])
        if row["name"] in ("all", "static-only", "none"):
            raise ValueError("reserved DHCPv6 name")
    if path == POOL:
        net = _prefix(row["prefix"])
        row["prefix"] = str(net)
        number(row["prefix-length"], net.prefixlen, 128)
    elif path == SERVER:
        if name(row["interface"]) in ("lo", "all", "default"):
            raise ValueError("select a single LAN interface")
        row.setdefault("disabled", True)
        row.setdefault("rapid-commit", True)
        row.setdefault("prefix-pool", "static-only")
        row.setdefault("address-pool", "static-only")
        number(interval(row.setdefault("lease-time", "3d")), 60, 0x7fffffff)
    elif path == BINDING:
        row.setdefault("disabled", False)
        row["duid"] = _duid(row["duid"])
        net = _prefix(row["address"]) if "/" in row["address"] else ip.IPv6Network(_unicast(row["address"]))
        kind = "prefix" if net.prefixlen < 128 else "address"
        if row.get("binding-type", kind).lower() != kind:
            raise ValueError("binding type must match the address or delegated prefix")
        row["binding-type"] = kind
        row["address"] = str(net) if kind == "prefix" else str(net.network_address)
    elif path == OPTION:
        _option(row)
    for key in ("options", "dhcp-options"):
        if key in row:
            row[key] = ",".join(members(row[key], limit=32))
    return row


def _options(tables, row):
    definitions = {o["name"]: o for o in tables.get(OPTION, [])}
    groups = {o["name"]: o for o in tables.get(SETS, [])}
    wanted = []
    for ref in members(row.get("dhcp-options", ""), limit=32):
        if ref in groups:
            wanted.extend(members(groups[ref]["options"], limit=32))
        else:
            wanted.append(ref)
    if "options" in row:
        wanted.extend(members(row["options"], limit=32))
    values = {}
    for key in wanted:
        if key not in definitions:
            raise ValueError("unknown or referenced DHCPv6 option: " + key)
        entry = _option(definitions[key])
        if entry["code"] in values:
            raise ValueError("duplicate option code in DHCPv6 assignment")
        values[entry["code"]] = entry
    if sum(len(opt["data"]) // 2 + 4 for opt in values.values()) > 1024:
        raise ValueError("combined DHCPv6 options exceed 1024 bytes")
    return list(values.values())


def validate_settings(data):
    """Validate the complete persistent graph without accessing live interfaces."""
    if (not isinstance(data, dict) or data.keys() != {"next_id", "tables"}
            or type(data["next_id"]) is not int or not 1 <= data["next_id"] <= 0xfffffffe
            or not isinstance(data["tables"], dict) or data["tables"].keys() - LIMITS.keys()):
        raise ValueError("invalid DHCPv6 state")
    tables, seen = {}, set()
    for path, limit in LIMITS.items():
        values = data["tables"].get(path, [])
        if not isinstance(values, list) or len(values) > limit:
            raise ValueError("invalid DHCPv6 table size")
        rows = tables[path] = [_record(path, item) for item in values]
        for row in rows:
            rid = row[".id"]
            if rid in seen or int(rid[1:], 16) >= data["next_id"]:
                raise ValueError("invalid or duplicate DHCPv6 object ID")
            seen.add(rid)
    for rows, field in ((tables[POOL], "name"), (tables[SERVER], "name"), (tables[SERVER], "interface"),
                        (tables[OPTION] + tables[SETS], "name")):
        if len({r[field] for r in rows}) != len(rows):
            raise ValueError("duplicate DHCPv6 " + field)
    pools, blocks = {}, []
    for row in tables[POOL]:
        net = _prefix(row["prefix"])
        if any(net.overlaps(old) for old in blocks):
            raise ValueError("overlapping DHCPv6 pool prefixes")
        pools[row["name"]] = row
        blocks.append(net)
    for group in tables[SETS]:
        _options(tables, group)
    servers, used = {}, set()
    for server in tables[SERVER]:
        servers[server["name"]] = server
        _options(tables, server)
        for key in ("address-pool", "prefix-pool"):
            ref = server[key]
            if ref == "static-only":
                continue
            if ref not in pools:
                raise ValueError("unknown or referenced DHCPv6 pool: " + ref)
            if ref in used:
                raise ValueError("a DHCPv6 pool may serve only one interface")
            used.add(ref)
            if (pools[ref]["prefix-length"] == 128) != (key == "address-pool"):
                raise ValueError("address pools require length 128, delegated prefixes require a shorter length")
    reserved, hosts, codes = [], set(), {}
    for binding in tables[BINDING]:
        server = servers.get(binding["server"])
        if not server:
            raise ValueError("unknown or referenced DHCPv6 server")
        kind = binding["binding-type"]
        key = (binding["server"], binding["duid"])
        if (*key, kind) in hosts:
            raise ValueError("one fixed address and one fixed prefix per DUID and server")
        hosts.add((*key, kind))
        opts = _options(tables, binding)
        if opts and key in codes and codes[key] != opts:
            raise ValueError("reservations for one DUID must share DHCP options")
        if opts:
            codes[key] = opts
        net = ip.IPv6Network(binding["address"])
        if any(net.overlaps(old) for old in reserved):
            raise ValueError("overlapping DHCPv6 reservations")
        reserved.append(net)
        for pool in pools.values():
            block = _prefix(pool["prefix"])
            if net.overlaps(block) and (server[kind + "-pool"] != pool["name"]
                                        or net.prefixlen != pool["prefix-length"] or not net.subnet_of(block)):
                raise ValueError("reservation conflicts with a DHCPv6 pool")
    return {"next_id": data["next_id"], "tables": tables}


def _link(dev, required):
    """Pick the unique configured subnet containing all on-link assignments."""
    devices = json.loads(command("ip", "-j", "-6", "address", "show", "dev", name(dev)))
    if len(devices) != 1 or devices[0].get("ifname") != dev:
        raise ValueError("unknown DHCPv6 interface")
    addresses = []
    for entry in devices[0].get("addr_info", []):
        if "local" not in entry or entry.get("tentative") or entry.get("dadfailed"):
            continue
        addresses.append(ip.IPv6Interface(f"{entry['local']}/{entry['prefixlen']}"))
    if not any(a.ip.is_link_local for a in addresses):
        raise ValueError("DHCPv6 needs a usable link-local address on " + dev)
    choices = {a.network for a in addresses if not a.ip.is_link_local and not a.ip.is_loopback
               and all(prefix.subnet_of(a.network) for prefix in required)}
    if len(choices) != 1:
        raise ValueError("expected one matching IPv6 LAN subnet on " + dev)
    return choices.pop(), {a.ip for a in addresses}


def _ranges(block, exclude):
    """Keep interface addresses and subnet-router anycast out of IA_NA allocation."""
    start, end = int(block.network_address), int(block.broadcast_address)
    ranges = []
    for reserved in sorted({int(addr) for addr in exclude if addr in block} | {end + 1}):
        if start < reserved:
            ranges.append({"pool": f"{ip.IPv6Address(start)} - {ip.IPv6Address(reserved - 1)}"})
        start = reserved + 1
    if not ranges:
        raise ValueError("address pool contains no assignable IPv6 address")
    return ranges


def _configuration(tables):
    from openros_dhcp_edge import check_servers
    pools = {row["name"]: row for row in tables[POOL]}
    check_servers(6, [r["interface"] for r in tables[SERVER] if not r["disabled"]],
                  pools, [p["prefix"] for p in pools.values()])
    devices, subnets, links, delegated = [], [], {}, []
    for server in tables[SERVER]:
        if server["disabled"]:
            continue
        dev = server["interface"]
        address = pools.get(server["address-pool"])
        pd = pools.get(server["prefix-pool"])
        fixed = [b for b in tables[BINDING] if b["server"] == server["name"] and not b["disabled"]]
        if not address and not pd and not fixed:
            raise ValueError("enable a pool or reservation before enabling a static-only server")
        required = [ip.IPv6Network(b["address"]) for b in fixed if b["binding-type"] == "address"]
        if address:
            required.append(_prefix(address["prefix"]))
        link, local = _link(dev, required)
        if any(link.overlaps(other) for other in links.values()):
            raise ValueError("DHCPv6 interfaces must have distinct, non-overlapping subnets")
        links[server["name"]] = link
        devices.append(dev)
        lifetime = interval(server["lease-time"])
        subnet = {"id": int(server[".id"][1:], 16), "subnet": str(link), "interface": dev,
                  "rapid-commit": server["rapid-commit"], "valid-lifetime": lifetime,
                  "preferred-lifetime": lifetime * 3 // 4, "renew-timer": lifetime // 2,
                  "rebind-timer": lifetime * 4 // 5, "option-data": _options(tables, server)}
        if address:
            subnet["pools"] = _ranges(_prefix(address["prefix"]), local | {link.network_address})
        if pd:
            block = _prefix(pd["prefix"])
            delegated.append(block)
            subnet["pd-pools"] = [{"prefix": str(block.network_address), "prefix-len": block.prefixlen,
                                   "delegated-len": pd["prefix-length"]}]
        reservations = {}
        for binding in fixed:
            duid = binding["duid"]
            record = reservations.setdefault(duid, {"duid": duid})
            if binding["binding-type"] == "prefix":
                delegated.append(_prefix(binding["address"]))
                record["prefixes"] = [binding["address"]]
            else:
                if _unicast(binding["address"]) in local | {link.network_address}:
                    raise ValueError("DHCPv6 reservation uses a local or anycast address")
                record["ip-addresses"] = [binding["address"]]
            if binding.get("dhcp-options"):
                record["option-data"] = _options(tables, binding)
        if reservations:
            subnet["reservations"] = list(reservations.values())
        subnets.append(subnet)
    if not devices:
        return "", {}
    if any(delegation.overlaps(link) for delegation in delegated for link in links.values()):
        raise ValueError("a delegated prefix overlaps a DHCPv6 LAN")
    config = {"Dhcp6": {
        "interfaces-config": {"interfaces": devices, "service-sockets-require-all": True},
        "lease-database": {"type": "memfile", "persist": True, "name": str(LEASES), "lfc-interval": 1800},
        "host-reservation-identifiers": ["duid"], "reservations-in-subnet": True,
        "subnet6": subnets,
    }}
    text = json.dumps(config, separators=(",", ":"))
    if len(text) > 4 << 20:
        raise ValueError("generated DHCPv6 configuration exceeds 4 MiB")
    return text, {server: str(net) for server, net in links.items()}


def _env():
    return {"PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "KEA_PIDFILE_DIR": str(RUN), "KEA_LOCKFILE_DIR": str(RUN)}


def _owned(stop=False):
    """Refuse foreign PIDs. Signal by pidfd so process ID reuse is harmless."""
    try:
        pid = number(PID.read_text().strip(), 2, 1 << 24)
        handle = os.pidfd_open(pid)
    except (FileNotFoundError, ProcessLookupError):
        return False
    proc = Path("/proc") / str(pid)
    try:
        argv = (proc / "cmdline").read_bytes().split(b"\0")
        if Path(os.readlink(proc / "exe")).name != "kea-dhcp6" or argv[:3] != [
                os.fsencode(KEA), b"-c", os.fsencode(CONFIG)]:
            raise ValueError("refusing to manage an unrelated DHCPv6 process")
        if stop:
            signal.pidfd_send_signal(handle, signal.SIGTERM)
            import select
            if not select.select([handle], [], [], 5)[0]:
                raise ValueError("managed DHCPv6 server did not stop")
        return True
    except (FileNotFoundError, ProcessLookupError):
        return False
    finally:
        os.close(handle)


def _launch(content):
    if not content:
        CONFIG.unlink(missing_ok=True)
        return
    # Avoid opening even a wildcard multicast socket alongside an existing
    # server or relay. Service ownership is never inferred from the UDP port.
    for line in Path("/proc/net/udp6").read_text().splitlines()[1:]:
        fields = line.split()
        if len(fields) > 1 and fields[1].upper().endswith(":0223"):
            raise ValueError("another IPv6 service is using UDP port 547")
    atomic(CONFIG, content)
    PID.unlink(missing_ok=True)
    child = subprocess.Popen([KEA, "-c", str(CONFIG)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, env=_env(), close_fds=True, start_new_session=True)
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if child.poll() is not None:
                break
            if PID.is_file() and PID.read_text().strip() == str(child.pid) and _owned():
                # Kea writes the PID before opening all requested interfaces.
                sockets = set()
                for fd in (Path("/proc") / str(child.pid) / "fd").iterdir():
                    try:
                        link = os.readlink(fd)
                    except FileNotFoundError:
                        continue
                    if link.startswith("socket:["):
                        sockets.add(link[8:-1])
                for line in Path("/proc/net/udp6").read_text().splitlines()[1:]:
                    fields = line.split()
                    if len(fields) > 9 and fields[1].upper().endswith(":0223") and fields[9] in sockets:
                        return
            time.sleep(.05)
        raise ValueError("DHCPv6 failed to bind the requested interfaces")
    except Exception:
        if child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        raise


def _activate(content):
    old = CONFIG.read_text() if CONFIG.is_file() else ""
    active = _owned()
    if content == old and bool(content) == active:
        return
    if content:
        pending = RUN / "pending.conf"
        try:
            atomic(pending, content)
            result = subprocess.run([KEA, "-t", str(pending)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=10, env=_env())
            if result.returncode:
                raise ValueError("Kea rejected the proposed DHCPv6 configuration")
        finally:
            pending.unlink(missing_ok=True)
    if active:
        _owned(stop=True)
    try:
        _launch(content)
    except (ValueError, OSError, subprocess.SubprocessError):
        if active:
            _launch(old)
        elif old:
            atomic(CONFIG, old)
        else:
            CONFIG.unlink(missing_ok=True)
        raise


def _live(tables):
    """Read Kea's memfile journal in rollover order. A later row supersedes
    an earlier lease, including explicit release and expiration records.
    """
    subnets = {int(s[".id"][1:], 16): s for s in tables[SERVER]}
    journal = {}
    budget = 32 << 20
    for path in (Path(str(LEASES) + ".2"), Path(str(LEASES) + ".1"), LEASES):
        try:
            size = path.stat().st_size
            budget -= size
            if budget < 0:
                raise ValueError("DHCPv6 lease journal exceeds the read limit")
            with path.open(encoding="utf-8", errors="replace", newline="") as stream:
                for entry in csv.DictReader(stream):
                    if not entry.get("address") or not entry.get("lease_type"):
                        continue
                    journal[(entry["address"], entry["lease_type"])] = entry
        except FileNotFoundError:
            continue
        except csv.Error:
            raise ValueError("invalid DHCPv6 lease journal") from None
    now = int(time.time())
    active = []
    for item in journal.values():
        if item.get("state", "0") != "0" or item.get("lease_type") not in ("0", "2"):
            continue
        try:
            expire = number(item["expire"], 0, 0x7fffffffffffffff)
            life = number(item["valid_lifetime"], 1, 0xffffffff)
            if expire <= now:
                continue
            server = subnets[int(item["subnet_id"])]
            address = str(_unicast(item["address"]))
            duid = _duid(item["duid"])
            iaid = number(item["iaid"], 0, 0xffffffff)
            kind = "prefix" if item["lease_type"] == "2" else "address"
            if kind == "prefix":
                address = str(_prefix(address + "/" + item["prefix_len"]))
        except (KeyError, ValueError, TypeError, AttributeError):
            continue
        key = "/".join((server[".id"], kind, address, duid, str(iaid)))
        active.append({".id": "*D" + hashlib.sha256(key.encode()).hexdigest()[:7].upper(),
                       "server": server["name"], "active-server": server["name"], "address": address,
                       "binding-type": kind, "duid": duid, "iaid": iaid, "dynamic": True,
                       "status": "bound", "disabled": False, "life-time": elapsed(life),
                       "expire-time": elapsed(expire - now), "last-seen": elapsed(now - (expire - life)),
                       "prefix-or-address-pool": server[kind + "-pool"]})
    return active


def _bindings(tables):
    leases = _live(tables)
    static = {}
    servers = {s["name"]: s for s in tables[SERVER]}
    for row in tables[BINDING]:
        static[(row["server"], row["duid"], row["address"])] = {
            **row, "dynamic": False, "status": "waiting",
            "prefix-or-address-pool": servers[row["server"]][row["binding-type"] + "-pool"]}
    dynamic = []
    for lease in leases:
        key = lease["server"], lease["duid"], lease["address"]
        if key in static:
            item = static[key]
            item.update({k: v for k, v in lease.items() if k not in (".id", "disabled", "dynamic")})
        else:
            dynamic.append(lease)
    return [*static.values(), *dynamic]


def _rows(tables, path):
    if path == POOL:
        return [{**r, "actual-prefix": r["prefix"]} for r in tables[POOL]]
    if path == USED:
        rows = []
        pools = {p["name"]: _prefix(p["prefix"]) for p in tables[POOL]}
        for r in _bindings(tables):
            pool = r["prefix-or-address-pool"]
            network = ip.IPv6Network(r["address"])
            if r["disabled"] or pool not in pools or not network.subnet_of(pools[pool]):
                continue
            rows.append({".id": r[".id"], "pool": pool, "prefix": str(network), "owner": r["server"],
                         "info": "dynamic lease" if r["dynamic"] else "static reservation"})
        return rows
    if path == SERVER:
        live = {}
        if tables[SERVER] and _owned() and CONFIG.exists():
            live = {s["id"]: s["subnet"] for s in json.loads(CONFIG.read_text())["Dhcp6"]["subnet6"]}
        rows = []
        for row in tables[SERVER]:
            net = live.get(int(row[".id"][1:], 16), "")
            status = "disabled" if row["disabled"] else "running" if net else "stopped"
            rows.append({**row, "subnet": net, "status": status})
        return rows
    if path == BINDING:
        return _bindings(tables)
    if path == OPTION:
        return [{**row, "raw-value": _option(row)["data"]} for row in tables[OPTION]]
    return tables[path]


def _load():
    data = json.loads(STATE.read_text()) if STATE.is_file() else {"next_id": 1, "tables": {}}
    return validate_settings(data)


@contextmanager
def _lock():
    RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (RUN / "settings.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def read(path):
    if path not in SCHEMAS:
        raise ValueError("unknown DHCPv6 menu")
    with _lock():
        return _rows(_load()["tables"], path)


def _select(rows, attrs):
    refs = [str(attrs.pop(k)) for k in ("numbers", ".id", "id") if k in attrs]
    if len(refs) != 1:
        raise ValueError("expected one DHCPv6 ID")
    matches = [row for row in rows if refs[0].upper() == row[".id"] or refs[0] == row.get("name")]
    if not matches and refs[0].isdecimal() and int(refs[0]) < len(rows):
        return rows[int(refs[0])]
    if len(matches) != 1:
        raise ValueError("unknown or ambiguous DHCPv6 ID")
    return matches[0]


def _rename(tables, path, old, new):
    if path == POOL:
        fields = ((SERVER, "address-pool"), (SERVER, "prefix-pool"))
    elif path == SERVER:
        fields = ((BINDING, "server"),)
    elif path in (OPTION, SETS):
        fields = [(SERVER, "dhcp-options"), (BINDING, "dhcp-options")]
        if path == OPTION:
            fields.append((SETS, "options"))
    else:
        return
    for menu, key in fields:
        for item in tables[menu]:
            if key in item:
                item[key] = ",".join(new if ref == old else ref for ref in item[key].split(","))


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split() or not isinstance(attrs, dict):
        raise ValueError("unsupported DHCPv6 operation")
    attrs = attrs.copy()
    with _lock():
        data = _load()
        tables = data["tables"]
        rows = tables[path]
        if verb != "add":
            current = _select(_bindings(tables) if path == BINDING else rows, attrs)
            if current.get("dynamic"):
                if verb != "make-static" or attrs.keys() - {"comment", "dhcp-options"}:
                    raise ValueError("use make-static to reserve this dynamic binding")
                attrs.update({k: current[k] for k in ("server", "address", "duid", "binding-type")})
                verb = "add"
            elif verb == "make-static":
                raise ValueError("this binding is already static")
            else:
                row = next(r for r in rows if r[".id"] == current[".id"])
                if verb != "set" and attrs:
                    raise ValueError("unexpected DHCPv6 fields")
                if verb == "remove":
                    rows.remove(row)
                elif verb == "set":
                    if not attrs:
                        raise ValueError("missing DHCPv6 changes")
                    if "name" in attrs and "name" in row:
                        _rename(tables, path, row["name"], label(attrs["name"]))
                    row.update(attrs)
                else:
                    row["disabled"] = verb == "disable"
        if verb == "add":
            if attrs.keys() & {"numbers", ".id", "id"}:
                raise ValueError("cannot assign a DHCPv6 ID")
            row = {".id": f"*{data['next_id']:X}", **attrs}
            data["next_id"] += 1
            rows.append(row)
        data = validate_settings(data)
        tables = data["tables"]
        encoded = json.dumps(data, separators=(",", ":"))
        if len(encoded) > 2 << 20:
            raise ValueError("DHCPv6 settings exceed 2 MiB")
        if path == BINDING and verb not in ("remove", "disable"):
            fixed = next(r for r in tables[BINDING] if r[".id"] == row[".id"])
            if not fixed["disabled"]:
                network = ip.IPv6Network(fixed["address"])
                for active in _live(tables):
                    if (network.overlaps(ip.IPv6Network(active["address"]))
                            and (active["duid"], active["server"], active["address"]) !=
                            (fixed["duid"], fixed["server"], fixed["address"])):
                        raise ValueError("reservation conflicts with an active DHCPv6 lease")
        config, _ = _configuration(tables)
        _activate(config)
        try:
            atomic(STATE, encoded + "\n")
        except OSError:
            _activate(_configuration(_load()["tables"])[0])
            raise
        if verb == "remove":
            return {".id": row[".id"], "removed": True}
        return next(r for r in tables[path] if r[".id"] == row[".id"])


def boot():
    if STATE.is_file():
        with _lock():
            config, _ = _configuration(_load()["tables"])
            _activate(config)
