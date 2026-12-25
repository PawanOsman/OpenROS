# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Opt-in DHCPv6 clients and DHCP relays of both families.

A client or relay whose interface cannot be used yet is saved and starts as soon as it can. RUN/waiting.json says why it waits.
"""
from __future__ import annotations

from contextlib import contextmanager
import copy
import fcntl
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import time

import openros_dhcp6 as server6
from openros_dhcp import elapsed, interval, label, members, names
from openros_dhcp6 import Waits
from openros_network import atomic, command, load as network, name, number, yes

STATE = Path("/etc/openros/dhcp-edge.json")
RUN = Path("/run/openros-dhcp-edge")
WORKER = Path(__file__).with_name("openros_dhcp6_client.py")
RELAY_WORKERS = {"r4": WORKER.with_name("openros_dhcp_relay.py"), "r6": WORKER.with_name("openros_dhcp6_relay.py")}
CLIENT, RELAY4, RELAY6 = "ipv6/dhcp-client", "ip/dhcp-relay", "ipv6/dhcp-relay"
OPTION = CLIENT + "/option"
RELAY_OPTION = RELAY6 + "/option"
BINDING = RELAY6 + "/binding"
WAITING = RUN / "waiting.json"
SINGLE = set()
CONTROL = "add set remove enable disable"
RELAY_FIELDS = "*name *interface upstream-interface *dhcp-server ?disabled comment !status !running"
# This option is always there. It carries the Ethernet address of the client, where the router knows it.
CLIENT_MAC = {".id": "*FFFFFFF3", "name": "client_mac", "code": 79, "value": "0x0001$(CLIENT_MAC)", "only-if-client-mac-available": True}
SCHEMAS = {
    CLIENT: (CONTROL + " renew release",
             "*interface request pool-name #pool-prefix-length prefix-hint ?accept-prefix-without-address "
             "custom-client-duid ?use-interface-duid #custom-iana-id #custom-iapd-id ?rapid-commit dhcp-options prefix-address-lists "
             "?use-peer-dns ?add-default-route #default-route-distance default-route-tables ?validate-server-duid "
             "downstream-interface #subnet-id ~script ?disabled comment !status !duid !server !address "
             "!address-expires-after !address-preferred-lifetime !prefix !prefix-expires-after !prefix-preferred-lifetime "
             "!downstream-address !dns-servers"),
    OPTION: ("add set remove", "*name *#code value !raw-value comment"),
    RELAY4: (CONTROL + " reset-counters", RELAY_FIELDS + " local-address ?local-address-as-src-ip dhcp-server-vrf delay-threshold "
             "?add-relay-info relay-info-remote-id !requests !responses"),
    RELAY6: (CONTROL, RELAY_FIELDS + " link-address ?store-relayed-bindings dhcp-options trusted-relays delay-threshold"),
    RELAY_OPTION: ("add set remove", "*name *#code value ?only-if-client-mac-available !raw-value comment"),
    BINDING: ("", "!relay !prefix !peer-address !client-address !relay-depth !life-time !last-seen !iaid !preferred-life-time !deprecated"),
}
HINTS = {
    CLIENT: "Select info, address, prefix or address,prefix. A prefix needs a pool name. "
            "Optionally assign the first host of a delegated subnet to a downstream interface. "
            "The default route goes to the router that answered, in the default table or in those named as table or table:distance. "
            "Release pauses the client until renew or restart.",
    OPTION: "Use 0x followed by hex bytes, or text in single quotes. A quoted number or address stands for its bytes, with an s in "
            "front of the quotes for its letters. The client sends the control options of the protocol itself.",
    RELAY4: "Choose the client-facing interface and up to ten server IPv4 addresses. "
            "The relay uses the first IPv4 address of the client-facing interface, or the local address you enter. "
            "Answers through another interface than the upstream interface are left out when one is chosen. "
            "Relay information names the interface, and the Ethernet address of the client or the remote ID you enter. "
            "With a delay threshold, requests of clients that have looked for a server for less time are left to others.",
    RELAY6: "Choose the client-facing interface and up to ten server IPv6 addresses. "
            "Without an upstream interface the route to the first server selects it. "
            "An explicit link address must belong to the client-facing interface. Use distinct link addresses. "
            "For chained relays enter up to eight trusted downstream IPv6 addresses, separated by commas. "
            "With a delay threshold, requests of clients that have looked for a server for less time are left to others.",
    RELAY_OPTION: "For example Interface-ID (18), Remote-ID (37, including four enterprise octets) or Subscriber-ID "
                  "(38). Use single-quoted text or 0x hex. Use code 79 with value auto to send a known "
                  "Ethernet address. MAC conditions use a valid neighbor on this downstream link.",
    BINDING: "Live prefix delegations from correlated DHCPv6 Replies. Expire on timeout or relay restart. No routes are installed.",
}
# What the client writes into its messages by itself.
RESERVED = {*range(1, 16), 18, 19, 20, 23, 24, 25, 26, 32, 36, 37, 38, 43, 44, 45, 46, 67, 79}
LIMITS = {CLIENT: 32, OPTION: 128, RELAY4: 32, RELAY6: 32, RELAY_OPTION: 128}
# Menus whose numbers and switches can be unset.
CLEARS = {CLIENT}


def _device(value):
    if name(value) in ("lo", "default", "all") or ":" in value:
        raise ValueError("expected one physical or virtual interface")
    return value


def _server(value, family):
    addr = ip.ip_address(value)
    if (addr.version != family or addr.is_loopback or addr.is_unspecified or addr.is_multicast
            or "%" in value or family == 4 and (addr.is_reserved or int(addr) >> 24 == 0)
            or family == 6 and addr.ipv4_mapped is not None):
        raise ValueError(f"expected a unicast IPv{family} server")
    return str(addr)


def _option(item, relay=False):
    code, value = item["code"], item.get("value", "")
    number(code, 1, 65535)
    if relay and value in ("auto", CLIENT_MAC["value"]):
        if code != 79:
            raise ValueError("Only option 79 carries the address of the client")
        return "auto"
    data = server6.octets(value)
    if len(data) > 512:
        raise ValueError("DHCPv6 option exceeds 512 bytes")
    if relay and code == 37 and value and (len(data) < 5 or not int.from_bytes(data[:4], "big")):
        raise ValueError("Remote-ID requires a nonzero enterprise number and identifier")
    return data.hex()


def _options(row, tables, relay=False):
    by_name = {r["name"]: r for r in ([CLIENT_MAC, *tables[RELAY_OPTION]] if relay else tables[OPTION])}
    values = {}
    for key in members(row.get("dhcp-options", ""), limit=16):
        if key not in by_name:
            raise ValueError("unknown or referenced DHCPv6 option " + key)
        item = by_name[key]
        if item["code"] in values:
            raise ValueError("duplicate DHCPv6 option code")
        if item["code"] in ((9, 13) if relay else RESERVED):
            raise ValueError("the protocol sets this DHCPv6 option itself: " + key)
        values[item["code"]] = _option(item, relay)
    if sum(4 + (8 if v == "auto" else len(v) // 2) for v in values.values()) > 512:
        raise ValueError("combined DHCPv6 options exceed 512 bytes")
    return list(values.items())


def _client(row):
    request = members(row.setdefault("request", "address"), limit=2)
    if set(request) != {"info"} and not set(request) <= {"address", "prefix"}:
        raise ValueError("request must be info, address, prefix or address,prefix")
    row["request"] = ",".join(sorted(request))
    row.setdefault("rapid-commit", False)
    if "default-route-distance" in row:
        number(row["default-route-distance"], 1, 255)
    if "default-route-tables" in row:
        for part in members(row["default-route-tables"], str, 16):
            table, _, distance = part.partition(":")
            if not label(table) or distance and not number(distance, 1, 255):
                raise ValueError("expected routing tables, each as table or table:distance")
    if "custom-client-duid" in row:
        row["custom-client-duid"] = server6._duid(row["custom-client-duid"])
    if "dhcp-options" in row:
        row["dhcp-options"] = ",".join(members(row["dhcp-options"], limit=16))
    if "prefix-address-lists" in row:
        row["prefix-address-lists"] = names(row["prefix-address-lists"])
    if "prefix" in request and "pool-name" not in row:
        raise ValueError("a client that asks for a prefix needs a pool name")
    if "pool-name" in row and label(row["pool-name"]) in ("all", "static-only", "none"):
        raise ValueError("expected a distinct delegated pool name")
    size = number(row.get("pool-prefix-length", 64), 32, 128)
    if "prefix-hint" in row:
        hint = ip.IPv6Network(row["prefix-hint"])
        if not hint.network_address.is_unspecified:
            server6._prefix(row["prefix-hint"])
        if hint.prefixlen and not 8 <= hint.prefixlen <= size:
            raise ValueError("prefix hint is incompatible with the requested pool")
        row["prefix-hint"] = str(hint)
        if not hint.prefixlen:
            del row["prefix-hint"]
    if "downstream-interface" in row:
        if size > 126 or row["interface"] == row["downstream-interface"]:
            raise ValueError("use a separate downstream interface and a pool length of at most 126")
        row.setdefault("subnet-id", 0)
    elif "subnet-id" in row:
        raise ValueError("subnet-id requires a downstream interface")


def _record(path, source):
    if not isinstance(source, dict) or not re.fullmatch(r"\*[1-9A-F][0-9A-F]{0,7}", str(source.get(".id", ""))):
        raise ValueError("invalid DHCP client or relay ID")
    fields = {s.lstrip("*#?~"): s for s in SCHEMAS[path][1].split() if not s.startswith("!")}
    if source.keys() - fields.keys() - {".id"}:
        raise ValueError("unknown or read-only DHCP client or relay field")
    row = {".id": source[".id"]}
    for key, spec in fields.items():
        value = source.get(key)
        if value is None or value == "":
            if "*" in spec:
                raise ValueError("missing " + key)
            continue
        if "?" in spec:
            row[key] = value if type(value) is bool else yes(str(value).lower())
        elif "#" in spec:
            row[key] = number(value, 0, 0xffffffff)
        elif key == "script":
            from openros_script_events import validate_lease_script
            row[key] = validate_lease_script(value)
        elif isinstance(value, str) and value.isprintable() and len(value.encode()) <= (1026 if key == "value" else 512):
            row[key] = value
        else:
            raise ValueError("invalid " + key)
    if "name" in row:
        label(row["name"])
    for key in ("interface", "downstream-interface", "upstream-interface"):
        if key in row:
            _device(row[key])
    if path in (OPTION, RELAY_OPTION):
        _option(row, path == RELAY_OPTION)
        return row
    row.setdefault("disabled", True)
    if path == CLIENT:
        _client(row)
    else:
        if row["interface"] == row.get("upstream-interface"):
            raise ValueError("select a separate upstream interface")
        family = 4 if path == RELAY4 else 6
        row["dhcp-server"] = ",".join(members(row["dhcp-server"], lambda v: _server(v, family), 10))
        if path == RELAY4:
            row.setdefault("add-relay-info", False)
            if "local-address" in row:
                row["local-address"] = _server(row["local-address"], 4)
            if row.get("dhcp-server-vrf", "main") == "main":
                row.pop("dhcp-server-vrf", None)
            else:
                _device(row["dhcp-server-vrf"])
            if not re.fullmatch(r"[ -~]{0,200}", row.get("relay-info-remote-id", "")):
                raise ValueError("Use up to 200 plain characters for the remote ID")
        elif "link-address" in row:
            row["link-address"] = str(server6._unicast(row["link-address"]))
        if path == RELAY6 and "dhcp-options" in row:
            row["dhcp-options"] = ",".join(members(row["dhcp-options"], limit=4))
        if "delay-threshold" in row and row["delay-threshold"] == "none":
            del row["delay-threshold"]
        elif "delay-threshold" in row:
            number(interval(row["delay-threshold"]), 1, 65535 if path == RELAY4 else 655)
        if path == RELAY6 and "trusted-relays" in row:
            peers = members(row["trusted-relays"],lambda v:_server(v,6),8)
            if set(peers).intersection(row["dhcp-server"].split(",")):
                raise ValueError("Downstream relays cannot be upstream servers")
            row["trusted-relays"] = ",".join(peers)
    return row


def validate_settings(data):
    """Pure, bounded validation for storage restore and edits."""
    if (not isinstance(data, dict) or data.keys() != {"next_id", "tables"}
            or type(data["next_id"]) is not int or not 1 <= data["next_id"] <= 0x7fffffff
            or not isinstance(data["tables"], dict) or data["tables"].keys() - LIMITS.keys()):
        raise ValueError("invalid DHCP edge settings")
    tables, seen = {}, set()
    for path, limit in LIMITS.items():
        rows = data["tables"].get(path, [])
        if not isinstance(rows, list) or len(rows) > limit:
            raise ValueError("invalid DHCP edge table size")
        rows = tables[path] = [_record(path, row) for row in rows]
        for row in rows:
            rid = row[".id"]
            if rid in seen or int(rid[1:], 16) >= data["next_id"]:
                raise ValueError("invalid or duplicate DHCP edge ID")
            seen.add(rid)
        for field in ("name", "interface", "pool-name"):
            all_names = [r[field] for r in rows if field in r]
            if len(set(all_names)) != len(all_names):
                raise ValueError("duplicate " + field)
    links = set()
    downstream = set()
    for row in tables[RELAY6]:
        _options(row, tables, relay=True)
        if not row["disabled"]:
            peers = {v for v in members(row.get("trusted-relays",""),ip.IPv6Address) if not v.is_link_local}
            if downstream & peers:
                raise ValueError("Downstream unicast relays cannot be shared across links")
            downstream.update(peers)
    for row in tables[CLIENT]:
        _options(row, tables)
        if not row["disabled"]:
            for key in ("interface", "downstream-interface"):
                if key in row:
                    if row[key] in links:
                        raise ValueError("conflicting DHCPv6 client interfaces")
                    links.add(row[key])
    rows = [r for r in tables[RELAY6] if not r["disabled"]]
    if len({(r.get("upstream-interface"), r["dhcp-server"]) for r in rows}) > 1:
        raise ValueError("IPv6 relays must share an upstream and servers")
    if rows and rows[0].get("upstream-interface") in {r["interface"] for r in rows}:
        raise ValueError("a relay upstream cannot also be a client-facing relay interface")
    if any(links & {r["interface"], r.get("upstream-interface")} for r in rows):
        raise ValueError("DHCPv6 client and relay interfaces overlap")
    return {"next_id": data["next_id"], "tables": tables}


def _load():
    if STATE.is_file() and STATE.stat().st_size > 1 << 20:
        raise ValueError("DHCP edge settings exceed 1 MiB")
    return validate_settings(json.loads(STATE.read_text()) if STATE.is_file() else {"next_id": 1, "tables": {}})


@contextmanager
def _lock():
    RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (RUN / "settings.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _key(row):
    return "c" + row[".id"][1:]


def _entries(job):
    return job if isinstance(job, list) else [job]


# What a client that does not ask for a prefix keeps, and does not use.
DELEGATED = ("pool-name", "pool-prefix-length", "prefix-hint", "downstream-interface", "subnet-id", "accept-prefix-without-address")


def _jobs(tables):
    jobs = {}
    for row in tables[CLIENT]:
        if not row["disabled"]:
            unused = () if "prefix" in row["request"] else DELEGATED
            left = ("comment", "dhcp-options", "prefix-address-lists", "script", *unused)
            config = {"pool-prefix-length": 64, **{k: v for k, v in row.items() if k not in left}}
            config["options"] = _options(row, tables)
            jobs[_key(row)] = config
    for path, key in ((RELAY4, "r4"), (RELAY6, "r6")):
        rows = [{k: v for k, v in row.items() if k not in ("name", "comment")}
                for row in tables[path] if not row["disabled"]]
        if rows:
            if path == RELAY6:
                for r in rows:
                    r["options"] = _options(r, tables, relay=True)
                    chosen = members(r.get("dhcp-options", ""), limit=4)
                    r["mac-required"] = [o["code"] for o in (CLIENT_MAC, *tables[RELAY_OPTION])
                                         if o["name"] in chosen and (o.get("only-if-client-mac-available")
                                                                    or o["code"] == 79)]
            jobs[key] = rows
    return jobs


def _link(dev, family):
    if not (Path("/sys/class/net") / _device(dev)).exists():
        raise Waits("The interface does not exist: " + dev)
    links = json.loads(command("ip", "-j", "-" + str(family), "address", "show", "dev", dev))
    if len(links) != 1 or links[0].get("ifname") != dev or "UP" not in links[0].get("flags", []):
        raise Waits("The interface is down: " + dev)
    return [a["local"] for a in links[0].get("addr_info", [])
            if not a.get("tentative") and not a.get("dadfailed") and "local" in a]


def _toward(server, clients):
    """The interface the routing table uses to reach a server, for a relay that names none."""
    try:
        routes = json.loads(command("ip", "-j", "-6" if ":" in server else "-4", "route", "get", server))
    except ValueError:
        routes = []
    dev = routes[0].get("dev") if len(routes) == 1 else None
    if not dev or dev == "lo" or dev in clients:
        raise Waits("No route leads to the DHCP server through another interface")
    return dev


def _argv(key, cfg):
    if key.startswith("c"):
        dev = cfg["interface"]
        v6 = server6._load()["tables"]
        if any(not r["disabled"] and r["interface"] == dev for r in v6[server6.SERVER]):
            raise ValueError("DHCPv6 server already enabled on " + dev)
        if any(r["name"] == cfg.get("pool-name") for r in v6[server6.POOL]):
            raise ValueError("delegated pool name conflicts with a static IPv6 pool")
        _link(dev, 6)
        if "downstream-interface" in cfg:
            _link(cfg["downstream-interface"], 6)
        return [sys.executable, "-Es", str(WORKER), key]
    argv = [sys.executable, "-Es", str(RELAY_WORKERS[key]), key]
    if key == "r4":
        v4 = network()
        for row in cfg:
            dev = row["interface"]
            if not v4["servers"].get(dev, {"disabled": True}).get("disabled", False):
                raise ValueError("Disable the DHCP server on " + dev + " before starting a relay there")
            if v4["dhcp"].get(dev) or Path(f"/run/udhcpc.{dev}.pid").exists():
                raise ValueError("DHCP client already enabled on " + dev)
            addresses = _link(dev, 4)
            if not addresses or row.get("local-address", addresses[0]) not in addresses:
                raise Waits("The interface has no such IPv4 address" if "local-address" in row else "The interface has no IPv4 address")
            row["local-address"] = row.get("local-address", addresses[0])
            if "upstream-interface" in row:
                _link(row["upstream-interface"], 4)
            if "dhcp-server-vrf" in row and not (Path("/sys/class/net") / row["dhcp-server-vrf"]).exists():
                raise Waits("The VRF does not exist: " + row["dhcp-server-vrf"])
        return argv
    servers = cfg[0]["dhcp-server"].split(",")
    up = cfg[0].get("upstream-interface") or _toward(servers[0], {r["interface"] for r in cfg})
    _link(up, 6)
    if any(not r["disabled"] for r in server6._load()["tables"][server6.SERVER]):
        raise ValueError("disable the local DHCPv6 server before starting a relay")
    for row in cfg:
        dev = row["interface"]
        addresses = [v for v in _link(dev, 6) if not ip.IPv6Address(v).is_link_local]
        if not addresses or row.get("link-address", addresses[0]) not in addresses:
            raise Waits("The interface has no such IPv6 address" if "link-address" in row else "The interface has no global IPv6 address")
    for address in servers:
        try:
            routes = json.loads(command("ip", "-j", "-6", "route", "get", address, "oif", up))
        except ValueError:
            routes = []
        if len(routes) != 1 or routes[0].get("dev") != up or routes[0].get("type", "unicast") != "unicast":
            raise Waits("relay target is not reachable through the selected upstream")
    for row in cfg:
        row["upstream-interface"] = up
    return argv


def _ready(key, job):
    """The command of a job, or None, and why some of its entries have to wait: {number: reason}. They are taken out of a relay job."""
    argv, waits, ready = None, {}, []
    for row in _entries(job):
        try:
            argv = _argv(key, [row] if isinstance(job, list) else row)
            ready.append(row)
        except Waits as reason:
            waits[row[".id"]] = str(reason)
    if isinstance(job, list):
        job[:] = ready
        argv = _argv(key, job) if len(ready) > 1 else argv
    return argv, waits


def _kept(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def waiting():
    return _kept(WAITING)


def passed(key="r6"):
    """{number of a relay: (requests it sent on, replies it sent on)} since the counters were set to zero."""
    now, zero = _kept(RUN / (key + ".count")) if _owner(key) else {}, _kept(RUN / (key + ".zero"))
    return {ident: tuple(max(0, count - since) for count, since in zip(counts, zero.get(ident, (0, 0)))) for ident, counts in now.items()}


def reset_passed(key="r6"):
    with _lock():
        atomic(RUN / (key + ".zero"), json.dumps(_kept(RUN / (key + ".count"))))


def _identity(pid):
    proc = Path("/proc") / str(pid)
    exe = os.readlink(proc / "exe")
    start = (proc / "stat").read_text().rsplit(")", 1)[1].split()[19]
    digest = hashlib.sha256((proc / "cmdline").read_bytes()).hexdigest()
    return [pid, start, exe, digest]


def _owner(key):
    try:
        saved = json.loads((RUN / (key + ".owner")).read_text())
        if (type(saved) is list and len(saved) == 4 and type(saved[0]) is int and saved[0] > 1
                and saved[2] == os.path.realpath(sys.executable) and _identity(saved[0]) == saved):
            return saved
    except (FileNotFoundError, ProcessLookupError):
        pass
    return None


def _signal(key, sig):
    owner = _owner(key)
    if owner is None:
        return False
    try:
        fd = os.pidfd_open(owner[0])
        try:
            if _identity(owner[0]) != owner:
                return False
            signal.pidfd_send_signal(fd, sig)
            if sig == signal.SIGTERM:
                if not select.select([fd], [], [], 4)[0]:
                    raise ValueError("DHCP worker did not stop")
                (RUN / (key + ".owner")).unlink(missing_ok=True)
        finally:
            os.close(fd)
    except (FileNotFoundError, ProcessLookupError):
        return False
    return True


def _start(key, cfg, argv):
    if _owner(key):
        raise ValueError("managed DHCP service is already running")
    status = RUN / (key + ".status")
    status.unlink(missing_ok=True)
    atomic(RUN / (key + ".json"), json.dumps(cfg))
    proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True,
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"})
    try:
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise ValueError("DHCP startup failed, check interface addresses and listener conflicts")
            if status.is_file():
                break
            time.sleep(0.04)
        if proc.poll() is not None or not status.is_file():
            raise ValueError("DHCP worker startup failed")
        atomic(RUN / (key + ".owner"), json.dumps(_identity(proc.pid)))
    except Exception:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        raise


def _activate(old, new, encoded=None):
    before, after = _jobs(old), _jobs(new)
    changed = {key for key in before.keys() | after.keys() if before.get(key) != after.get(key)}
    waits = {row[".id"] for key, job in after.items() if key not in changed for row in _entries(job)}
    waits = {ident: reason for ident, reason in waiting().items() if ident in waits}
    args, stopped, started = {}, [], []
    for key in sorted(changed & after.keys()):
        argv, more = _ready(key, after[key])
        waits.update(more)
        if argv:
            args[key] = argv
    try:
        for key in sorted(changed):
            if key in before and _signal(key, signal.SIGTERM):
                stopped.append(key)
        for key, argv in args.items():
            _start(key, after[key], argv)
            started.append(key)
        if encoded is not None:
            atomic(STATE, encoded)
    except Exception:
        for key in started:
            _signal(key, signal.SIGTERM)
        for key in stopped:
            _start(key, before[key], _ready(key, before[key])[0])
        raise
    if waits != waiting():
        atomic(WAITING, json.dumps(waits))
    for key in changed - args.keys():
        for ext in (".json", ".status", ".owner", ".pid"):
            (RUN / (key + ext)).unlink(missing_ok=True)


def _status(row):
    key = _key(row)
    if row["disabled"]:
        return {"status": "disabled"}
    if not _owner(key):
        return {"status": "stopped"}
    try:
        data = json.loads((RUN / (key + ".status")).read_text())
    except FileNotFoundError:
        return {"status": "starting"}
    now = time.monotonic()
    for field in ("prefix", "address"):
        if field in data:
            remaining = data.pop(field + "-expiry") - now
            if remaining <= 0:
                return {"status": "expired", "duid": data["duid"]}
            data[field + "-expires-after"] = elapsed(int(remaining))
            until = data.pop(field + "-preferred-until", None)
            if until is not None:
                data[field + "-preferred-lifetime"] = elapsed(max(0, int(until - now)))
    return data


def read(path):
    if path not in SCHEMAS:
        raise ValueError("unknown DHCP edge menu")
    with _lock():
        tables = _load()["tables"]
        if path == BINDING:
            if not _owner("r6") or not (RUN/"r6.status").is_file():
                return []
            names = {r[".id"]: r["name"] for r in tables[RELAY6] if r.get("store-relayed-bindings") and not r["disabled"]}
            now = time.monotonic()
            return [{".id": r[".id"], "relay": names[r["relay"]], "prefix": r["prefix"],
                     "peer-address": r["peer-address"], "life-time": elapsed(int(r["expiry"] - now)),
                     "client-address": r.get("client-address",r["peer-address"]), "relay-depth":r.get("relay-depth",0),
                     "iaid": r.get("iaid", ""), "deprecated": r.get("preferred-until", r["expiry"]) <= now,
                     "preferred-life-time": elapsed(max(0, int(r.get("preferred-until", r["expiry"]) - now))),
                     "last-seen": elapsed(max(0, int(now - r["seen"])))}
                    for r in json.loads((RUN/"r6.status").read_text()) if r["relay"] in names and r["expiry"] > now]
        rows = tables[path]
        if path in (OPTION, RELAY_OPTION):
            if path == RELAY_OPTION and all(r["name"] != CLIENT_MAC["name"] for r in rows):
                rows = [*rows, {**CLIENT_MAC, "default": True}]
            # The address of the client follows the hardware type 1 of Ethernet.
            return [{**r, "raw-value": _option(r, path == RELAY_OPTION).replace("auto", "0001")} for r in rows]
        if path == CLIENT:
            return [{**r, **_status(r)} for r in rows]
        running, waits = bool(_owner("r4" if path == RELAY4 else "r6")), waiting()
        counts = passed("r4") if path == RELAY4 else {}
        return [{**r, "running": running and not r["disabled"] and r[".id"] not in waits,
                 "status": "disabled" if r["disabled"] else "running" if running and r[".id"] not in waits else "stopped",
                 **(dict(zip(("requests", "responses"), counts.get(r[".id"], (0, 0)))) if path == RELAY4 else {})} for r in rows]


def _pool_id(row):
    return f"*{int(row['.id'][1:], 16) | 0x80000000:X}"


def dynamic_pools():
    return [{".id": _pool_id(r), "name": r["pool-name"], "prefix": r["prefix"],
             "actual-prefix": r["prefix"], "prefix-length": r.get("pool-prefix-length", 64),
             "dynamic": True, "preferred-lifetime": r.get("prefix-preferred-lifetime"), "valid-lifetime": r["prefix-expires-after"]}
            for r in read(CLIENT) if "prefix" in r]


def lend():
    """Put the prefixes of the clients into the address lists that their settings name."""
    import openros_firewall as firewall
    from openros_ipv6 import lend as keep

    def find():
        found = {}
        for row in _load()["tables"][CLIENT]:
            if row["disabled"] or "prefix-address-lists" not in row:
                continue
            try:
                data = json.loads((RUN / (_key(row) + ".status")).read_text())
                left = data["prefix-expiry"] - time.monotonic()
            except (OSError, ValueError, KeyError):
                continue  # it has no prefix now
            if left > 0:
                found.update({(label, data["prefix"]): firewall.boot_time() + left for label in row["prefix-address-lists"].split(",")})
        return found
    keep("DHCPv6 prefix", find)


def used_prefixes():
    return downstream(read(CLIENT))


def _known():
    """The clients with what they have now, without the lock, so that a server can ask."""
    return [{**row, **_status(row)} for row in _load()["tables"][CLIENT] if not row["disabled"]] if STATE.is_file() else []


def downstream(rows=None):
    """The parts of the prefixes that the clients put on an interface."""
    return [{".id": _pool_id(r), "pool": r["pool-name"],
             "prefix": str(ip.IPv6Interface(r["downstream-address"]).network),
             "owner": r["downstream-interface"], "info": "DHCPv6 delegated subnet", "dynamic": True}
            for r in (_known() if rows is None else rows) if "downstream-address" in r]


def delegated():
    """The prefixes of the clients by the name of their pool, each with the length of the parts."""
    return {row["pool-name"]: (ip.IPv6Network(row["prefix"]), row.get("pool-prefix-length", 64)) for row in _known() if "prefix" in row}


def check_detach(devices):
    if not STATE.is_file():
        return
    tables = _load()["tables"]
    for path in (CLIENT, RELAY4, RELAY6):
        for row in tables[path]:
            if not row["disabled"] and any(row.get(k) in devices for k in
                    ("interface", "upstream-interface", "downstream-interface")):
                raise ValueError("Disable the associated DHCP client or relay before removing the interface")


def check_servers(family, devices, pool_names=(), prefixes=()):
    """Permit server-side preflight without nesting the edge and server locks."""
    if not STATE.is_file():
        return
    tables = _load()["tables"]
    active = set(devices)
    if active and any(not r["disabled"] and (family == 6 or r["interface"] in active) for r in tables[RELAY4 if family == 4 else RELAY6]):
        raise ValueError(f"disable the DHCPv{family} relay before starting a local server")
    if family == 6:
        names, nets = set(pool_names), [ip.IPv6Network(p) for p in prefixes]
        for row in tables[CLIENT]:
            if row["disabled"]:
                continue
            if row["interface"] in active or row.get("pool-name") in names:
                raise ValueError("DHCPv6 server conflicts with an enabled DHCPv6 client")
            delegated = _status(row).get("prefix")
            if delegated and any(ip.IPv6Network(delegated).overlaps(net) for net in nets):
                raise ValueError("static pool overlaps a delegated prefix")


def change(path, verb, attrs):
    result = _change(path, verb, attrs)
    if path == CLIENT:
        lend()
    return result


def _change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split() or not isinstance(attrs, dict):
        raise ValueError("unsupported DHCP edge operation")
    attrs = attrs.copy()
    if verb == "reset-counters":
        return reset_passed("r4")
    if path == RELAY4 and attrs.get("relay-info-remote-id"):
        attrs.setdefault("add-relay-info", True)
    with _lock():
        data = _load()
        tables = data["tables"]
        old = copy.deepcopy(tables)
        rows = tables[path]
        if verb == "add":
            if attrs.keys() & {"numbers", ".id", "id"}:
                raise ValueError("cannot assign a DHCP edge ID")
            if path == CLIENT:
                attrs.setdefault("use-peer-dns", True)
            row = {".id": f"*{data['next_id']:X}", **attrs}
            data["next_id"] += 1
            rows.append(row)
        elif path == RELAY_OPTION and str(attrs.get(".id", "")).upper() == CLIENT_MAC[".id"]:
            raise ValueError("This option is built in and stays as it is")
        else:
            candidates = [{**r, "name": r["interface"]} for r in rows] if path == CLIENT else rows
            selected = server6._select(candidates, attrs)
            row = next(r for r in rows if r[".id"] == selected[".id"])
            if verb != "set" and attrs:
                raise ValueError("unexpected DHCP edge fields")
            if verb == "remove":
                rows.remove(row)
            elif verb == "set":
                if not attrs:
                    raise ValueError("missing DHCP edge changes")
                if path in (OPTION, RELAY_OPTION) and "name" in attrs:
                    for client in tables[CLIENT if path == OPTION else RELAY6]:
                        if "dhcp-options" in client:
                            client["dhcp-options"] = ",".join(label(attrs["name"]) if k == row["name"] else k
                                                              for k in client["dhcp-options"].split(","))
                row.update(attrs)
            elif verb in ("renew", "release"):
                if row["disabled"]:
                    raise ValueError("enable the client first")
                key = _key(row)
                if not _signal(key, signal.SIGUSR1 if verb == "renew" else signal.SIGUSR2):
                    if verb == "release":
                        raise ValueError("client is not running")
                    job = _jobs(tables)[key]
                    argv, waits = _ready(key, job)
                    if not argv:
                        raise ValueError("The client cannot run now. " + "".join(waits.values()))
                    _start(key, job, argv)
                return {".id": row[".id"], "requested": verb}
            else:
                row["disabled"] = verb == "disable"
        if attrs.get("default-route-tables"):
            from openros_firewall_rules import routing_tables
            unknown = {part.partition(":")[0] for part in str(attrs["default-route-tables"]).split(",")} - {"default", *routing_tables()}
            if unknown:
                raise ValueError("no such routing table: " + ", ".join(sorted(unknown)))
        data = validate_settings(data)
        encoded = json.dumps(data, separators=(",", ":")) + "\n"
        if len(encoded) > 1 << 20:
            raise ValueError("DHCP edge settings exceed 1 MiB")
        _activate(old, data["tables"], encoded)
        if verb == "remove":
            return {".id": row[".id"], "removed": True}
        return next(r for r in data["tables"][path] if r[".id"] == row[".id"])


def wake():
    """Start what does not run: what had to wait for its interface, and what ended by itself."""
    if not STATE.is_file():
        return
    with _lock():
        before, waits = waiting(), {}
        for key, job in _jobs(_load()["tables"]).items():
            idle = {row[".id"] for row in _entries(job)} & before.keys()
            running = _owner(key)
            if running and not idle:
                continue
            idents = [row[".id"] for row in _entries(job)]
            try:
                argv, more = _ready(key, job)
                if argv and not (running and more.keys() == idle):
                    if running:
                        _signal(key, signal.SIGTERM)
                    _start(key, job, argv)
            except (OSError, ValueError, subprocess.SubprocessError) as reason:
                more = dict.fromkeys(idents, str(reason))
            waits.update(more)
        if waits != before:
            atomic(WAITING, json.dumps(waits))


boot = wake
