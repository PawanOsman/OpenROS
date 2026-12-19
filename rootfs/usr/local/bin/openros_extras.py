# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Explicit optional package adapters for OpenROS.

Only local runtime state is read. No discovery, remote collectors, external
image registries, arbitrary OVS endpoints or client-supplied commands.
"""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time

import openros_network as network
import openros_packages as packages
import openros_storage as storage

SCHEMAS = {
    "container": ("enable disable", "!name !image !state !status !disabled !managed"),
    "container/layers": ("", "!name !size !type"),
    "openflow/switch": ("add set remove enable disable", "*+name datapath-id version controllers #passive-port "
                        "comment ?disabled !ports !managed !state"),
    "openflow/port": ("add set remove enable disable", "*+interface *+switch #port-id ?disabled !type !state !managed "
                      "!tx-bytes !rx-bytes !tx-packets !rx-packets"),
    "openflow/flow": ("", "!switch !version !table-id !priority !~match !~actions !info !bytes !packets !duration"),
    "openflow/group": ("", "!switch !id !type !bucket-count !~buckets !~bucket-stats !flow-count !reference-count !bytes !packets !duration"),
    "openflow/meter": ("", "!switch !id !band-count !~bands !~band-stats !flow-count !bytes !packets !duration"),
    "system/gps": ("", "!enabled !status !port !mode !satellites !satellites-used"),
    "system/ups": ("", "!name !port !model !status !battery-charge !battery-runtime !load"),
    "iot/bluetooth/devices": ("", "!name !public-address !type !rx-bytes !tx-bytes !rx-errors !tx-errors"),
    "iot/mqtt/brokers": ("", "!name !address !port !status"),
    "user-manager": ("", "!enabled !provider !authentication-port !accounting-port !status"),
    "user-manager/attribute": ("", "!name !type-id !value-type !standard-name"),
    "interface/wireless": ("", "!name !mac-address !mode !frequency !channel-width !state !mtu"),
    "interface/wireless/registration-table": ("", "!interface !mac-address !uptime !last-activity !signal !tx-rate !rx-rate !tx-bytes !rx-bytes"),
    "disk/btrfs": ("", "!label !uuid !devs !spaces !balance-status !scrub-status"),
    "disk/btrfs/subvolume": ("", "!name !fs !mountpoint !read-only !subvolume"),
    "disk/mounts": ("", "!device !mountpoint !filesystem !read-only !device-size"),
    "disk/raid": ("", "!name !level !state !members !member-state !raid-disks !degraded !sync-action !sync-progress !size !chunk-size"),
    "disk/nvme": ("", "!name !controller !namespace-id !state !model !firmware !transport !size !logical-block-size !read-only"),
    "dude/settings": ("", "!enabled !status"),
    "dude/devices/device": ("", "!name !addresses !type"),
    "dude/networks": ("", "!name !subnets"),
    "dude/charts/data-source": ("", "!name !type !unit !device !last-value-time !last-value"),
    "dude/routeros-info/resources": ("", "!device !uptime !free-memory !total-memory !cpu-count !cpu-load !free-hdd-space !total-hdd-size"),
    "dude/routeros-info/health": ("", "!device !name !temperature"),
    "dude/routeros-info/interfaces": ("", "!device !name !disabled !state !mtu !rx-bytes !tx-bytes"),
    "dude/routeros-info/addresses": ("", "!device !address !network !interface"),
    "dude/routeros-info/arps": ("", "!device !ip-address !mac-address !interface !status"),
    "dude/routeros-info/routes": ("", "!device !dst-address !gateway !interface !type !distance"),
    "dude/routeros-info/simple-queues": ("", "!device !name !target !max-limit"),
    "dude/routeros-info/dhcp-leases": ("", "!device !address !mac-address !server !status !dynamic"),
    "dude/routeros-info/wireless-registrations": ("", "!device !interface !mac-address !signal !tx-rate !rx-rate"),
    "dude/versions": ("", "!name !version !status"),
    "dude/mibs/mib-module": ("", "!name"),
    "dude/services": ("", "!device !probe !probe-port !status"),
}
SINGLE = {"system/gps", "user-manager", "dude/settings"}
HINTS = {
    "container": "Pause or resume an existing container labeled io.openros.pause=true. No image pulls or starts.",
    "container/layers": "Local Podman image storage. Individual layer contents are private.",
    "openflow/switch": "Use 1.3, 1.4 or 1.5, with an automatic or unique 16-hex-digit datapath ID. Use tcp:127.0.0.1:6653 or :6633, or passive-port=6653 or 6633 for loopback. Use controllers=none and passive-port=0 for standalone. Disable all ports before disabling a switch. Disabling removes the live bridge and its transient flows.",
    "openflow/port": "Internal virtual ports only. Disable detaches an unused port. Set a unique ID from 1 to 65279 while disabled, or 0 for automatic allocation.",
    "system/gps": "Local GPS daemon status and cached fix quality. Coordinates are omitted.",
    "system/ups": "Locally attached UPS devices or read-only status from the local NUT server.",
    "user-manager": "FreeRADIUS service status. Administrator and subscriber credentials are excluded.",
    "user-manager/attribute": "Standard RADIUS attributes from the installed dictionary.",
    "interface/wireless": "Existing Linux radio interfaces only. No wireless scan.",
    "disk/mounts": "Kernel block-backed mounts, including bind mounts. Device capacity in bytes, excluding remote shares.",
    "disk/raid": "Linux software RAID arrays with member states. Size and chunk size are bytes. Degraded counts missing disks.",
    "disk/nvme": "Locally attached NVMe controllers and namespaces. Capacity and logical block size are bytes.",
}
HINTS.update({path: "Local OpenROS monitoring only. No remote discovery or polling."
              for path in SCHEMAS if path.startswith("dude/")})
FLOW = Path("/etc/openros/openflow.json")
OVS = Path("/run/openvswitch")
_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"


def _row(base, ref, **values):
    ident = int.from_bytes(hashlib.sha256(f"{base}/{ref}".encode()).digest()[:4], "big") & 0x7fffffff
    return {".id": f"*{ident or 1:X}", **values}


def _text(path, default=""):
    try:
        return Path(path).read_text(errors="replace").strip()
    except OSError:
        return default


def _clean(value, size=128):
    return "".join(c for c in str(value) if c.isprintable())[:size]


def _run(program, *args):
    if program not in ("podman", "ovs-vsctl", "ovs-ofctl", "ip", "iw"):
        raise ValueError("Unknown local provider")
    binary = shutil.which(program, path=_PATH)
    if not binary:
        raise ValueError("Local provider unavailable")
    try:
        proc = subprocess.run([binary, *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, timeout=8, check=True,
                              env={"PATH": _PATH, "HOME": "/root", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError):
        raise ValueError(f"Local {program} operation failed") from None
    if len(proc.stdout) > 4 << 20:
        raise ValueError("Local response exceeds management limits")
    return proc.stdout.decode(errors="replace")


@contextmanager
def _locked():
    fd = os.open("/run/openros-extras.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _select(rows, attrs):
    if set(attrs) != {".id"}:
        raise ValueError("Select one object by .id")
    found = [row for row in rows if row[".id"] == attrs[".id"]]
    if len(found) != 1:
        raise ValueError("Object missing or ambiguous")
    return found[0]


def _containers(private=False):
    # Specify individual display fields. Do not fetch command lines,
    # environment variables, volume paths or arbitrary image labels.
    fmt = '{{.ID}}\t{{.Names}}\t{{.ImageID}}\t{{.State}}\t{{.Label "io.openros.pause"}}'
    raw = _run("podman", "--remote=false", "ps", "--all", "--no-trunc", "--format", fmt)
    rows = []
    for line in raw.splitlines():
        parts = line.split("\t")
        if len(parts) != 5 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            continue
        cid, name, image, state, opt_in = parts
        state = state.lower().strip()
        item = _row("container", cid, name=_clean(name), image=_clean(image), state=_clean(state),
                    status=_clean(state), disabled=state == "paused", managed=opt_in == "true")
        if private:
            item["_cid"] = cid
        rows.append(item)
    return rows


def _images():
    raw = _run("podman", "--remote=false", "images", "--no-trunc", "--format", "{{.ID}}\t{{.Size}}")
    rows = {}
    for line in raw.splitlines():
        ident, _, size = line.partition("\t")
        if re.fullmatch(r"(?:sha256:)?[a-f0-9]{64}", ident):
            rows[ident] = _row("container/layers", ident, name=ident, size=_clean(size), type="image")
    return list(rows.values())


def _pause(verb, attrs):
    row = _select(_containers(private=True), attrs)
    if not row["managed"] or row["state"] not in ("running", "paused"):
        raise ValueError("Expected a running or paused container with io.openros.pause=true")
    if row["disabled"] != (verb == "disable"):
        _run("podman", "--remote=false", "pause" if verb == "disable" else "unpause", row["_cid"])
    return _select(_containers(), attrs)


def _name(value):
    if not isinstance(value, str) or not re.fullmatch("[A-Za-z][A-Za-z0-9_.-]{0,14}", value) or value == "lo":
        raise ValueError("Expected a valid virtual interface name")
    return value


OF_VERSIONS = {"1.3": "OpenFlow13", "1.4": "OpenFlow14", "1.5": "OpenFlow15"}


def _target(options):
    if (not isinstance(options, dict) or set(options) - {"controllers", "passive-port", "version",
            "datapath-id", "comment", "disabled"} or not isinstance(options.get("version", "1.3"), str)
            or options.get("version", "1.3") not in OF_VERSIONS):
        raise ValueError("Use OpenFlow 1.3, 1.4 or 1.5 and supported controller settings")
    ident = options.get("datapath-id", "auto")
    if not isinstance(ident, str) or ident != "auto" and (
            not re.fullmatch(r"[a-f0-9A-F]{16}", ident) or not int(ident, 16)):
        raise ValueError("Use auto or a 16-digit nonzero hexadecimal datapath ID")
    if (type(options.get("disabled", False)) is not bool or
            options.get("comment", "") != _clean(options.get("comment", ""), 255)):
        raise ValueError("Invalid switch comment or enabled state")
    active = options.get("controllers", "none")
    passive = options.get("passive-port", 0)
    if (active not in ("none", "", "tcp:127.0.0.1:6653", "tcp:127.0.0.1:6633")
            or type(passive) is not int or passive not in (0, 6633, 6653)
            or passive and active not in ("", "none")):
        raise ValueError("Use one loopback controller or a passive loopback port")
    return f"ptcp:{passive}:127.0.0.1" if passive else active if active != "none" else ""


def validate_openflow(data):
    if (not isinstance(data, dict) or set(data) - {"controllers", "port-settings"} != {"schema", "switches"}
            or type(data["schema"]) is not int or data["schema"] != 1
            or not isinstance(data["switches"], dict) or len(data["switches"]) > 32):
        raise ValueError("Invalid OpenFlow configuration")
    options = data.get("controllers", {})
    if not isinstance(options, dict) or options.keys() - data["switches"].keys():
        raise ValueError("Invalid OpenFlow controller settings")
    listeners, identifiers = set(), set()
    for row in options.values():
        endpoint = _target(row)
        ident = row.get("datapath-id", "auto").lower()
        if ident != "auto":
            if ident in identifiers:
                raise ValueError("A datapath ID can be used only once")
            identifiers.add(ident)
        if endpoint.startswith("ptcp:"):
            if endpoint in listeners:
                raise ValueError("Passive OpenFlow port already assigned")
            listeners.add(endpoint)
    if any(_target(row).startswith("tcp:") and
           "ptcp:" + _target(row).rsplit(":", 1)[1] + ":127.0.0.1" in listeners for row in options.values()):
        raise ValueError("OpenFlow switches cannot use another managed switch as controller")
    names, members = set(), set()
    settings = data.get("port-settings", {})
    if not isinstance(settings, dict):
        raise ValueError("Invalid virtual port settings")
    for switch, ports in data["switches"].items():
        if not isinstance(ports, list) or len(ports) > 64:
            raise ValueError("Invalid OpenFlow port list")
        for name in [switch, *ports]:
            if _name(name) in names or len(names) >= 256:
                raise ValueError("Duplicate name or too many virtual interfaces")
            names.add(name)
        reserved = set()
        for name in ports:
            members.add(name)
            port = settings.get(name, {})
            if (not isinstance(port, dict) or port.keys() - {"port-id", "disabled"} or
                    type(port.get("disabled", False)) is not bool):
                raise ValueError("Invalid virtual port options")
            if options.get(switch, {}).get("disabled") and not port.get("disabled"):
                raise ValueError("Disable the virtual ports before disabling their switch")
            value = port.get("port-id", 0)
            if type(value) is not int or not 0 <= value <= 65279 or value and value in reserved:
                raise ValueError("Use a unique port ID from 1 to 65279 or zero for automatic assignment")
            if value:
                reserved.add(value)
    if settings.keys() - members:
        raise ValueError("Unknown virtual port")


def _config():
    data = json.loads(storage._read(FLOW)) if FLOW.exists() else {"schema": 1, "switches": {}}
    validate_openflow(data)
    return data


def _ovs(*args):
    return _run("ovs-vsctl", "--db=unix:/run/openvswitch/db.sock", "--timeout=4", *args)


def _decode(value):
    if isinstance(value, list) and len(value) == 2:
        typ, payload = value
        if typ == "map":
            return dict(payload)
        if typ == "set":
            return [_decode(item) for item in payload]
        if typ == "uuid":
            return payload
    return value


def _table(table, columns):
    obj = json.loads(_ovs("--format=json", "--columns=" + columns, "list", table))
    return [dict(zip(obj["headings"], map(_decode, values))) for values in obj["data"]]


def _list(value):
    return value if isinstance(value, list) else [value]


def _owned(row):
    return row.get("external_ids", {}).get("openros-managed") == "true"


def _ovs_state(path, saved=None):
    if not (OVS / "db.sock").is_socket():
        return []
    saved = _config() if saved is None else saved
    config, controllers = saved["switches"], saved.get("controllers", {})
    port_options = saved.get("port-settings", {})
    bridges = _table("Bridge", "name,datapath_id,protocols,external_ids,ports,controller,other_config,fail_mode")
    live = {r["_uuid"]: r for r in _table("Controller", "_uuid,target,is_connected")}
    def accepted(b):
        if b["name"] not in config or not _owned(b):
            return False
        opts = controllers.get(b["name"], {})
        target = _target(opts)
        ids = _list(b["controller"])
        dpid = opts.get("datapath-id", "auto").lower()
        return (not opts.get("disabled") and _list(b["protocols"]) == [OF_VERSIONS[opts.get("version", "1.3")]]
                and b["other_config"].get("datapath-id", "auto").lower() == dpid
                and b["other_config"].get("disable-in-band") == "true"
                and b["fail_mode"] == ("secure" if target else "standalone")
                and [live.get(k, {}).get("target") for k in ids] == ([target] if target else []))
    if path == "openflow/switch":
        rows = []
        for b in bridges:
            name, managed = b["name"], accepted(b)
            settings = controllers.get(name, {}) if managed else {}
            state = "standalone" if b["datapath_id"] else "pending"
            if b["controller"]:
                state = "connected" if any(live.get(k, {}).get("is_connected") for k in _list(b["controller"])) else "waiting"
            rows.append(_row(path, name, name=_clean(name), managed=managed, state=state,
                             version=settings.get("version", "1.3") if managed else ",".join(_list(b["protocols"])) or "default",
                             comment=settings.get("comment", ""), disabled=False,
                             controllers=settings.get("controllers", "none") if managed else "external",
                             ports=max(len(_list(b["ports"])) - 1, 0),
                             **{"passive-port": settings.get("passive-port", 0), "datapath-id": b["datapath_id"] or ""}))
        for name, opts in controllers.items():
            if opts.get("disabled") and not any(b["name"] == name for b in bridges):
                rows.append(_row(path, name, name=name, managed=True, state="disabled", ports=0, **opts))
        return rows
    if path != "openflow/port":
        return _of_stats(path, [b for b in bridges if accepted(b)])
    ports = {p["_uuid"]: p for p in _table("Port", "_uuid,name,interfaces,external_ids")}
    interfaces = {i["_uuid"]: i for i in _table("Interface", "_uuid,name,ofport,ofport_request,type,link_state,statistics")}
    rows = []
    for b in bridges:
        for ident in _list(b["ports"]):
            port = ports.get(ident)
            if not port or port["name"] == b["name"]:
                continue
            for iface in _list(port["interfaces"]):
                row = interfaces.get(iface)
                if not row:
                    continue
                name = row["name"]
                requested = port_options.get(name, {}).get("port-id", 0)
                owned = (accepted(b) and _owned(port) and row["type"] == "internal"
                         and not port_options.get(name, {}).get("disabled")
                         and (row["ofport_request"] or 0) == requested and len(_list(port["interfaces"])) == 1
                         and port["name"] == name and name in config.get(b["name"], []))
                stats = {key.replace("_", "-"): row["statistics"].get(key, 0)
                         for key in ("tx_bytes", "tx_packets", "rx_bytes", "rx_packets")}
                rows.append(_row(path, name, interface=_clean(name), switch=_clean(b["name"]), managed=owned,
                                 state=row["link_state"] or "", type=row["type"] or "system", disabled=False,
                                 **{"port-id": row["ofport"] or "", **stats}))
    present = {r["name"] for r in interfaces.values()}
    for switch, names in config.items():
        for name in names:
            opts = port_options.get(name, {})
            if opts.get("disabled") and name not in present:
                rows.append(_row(path, name, interface=name, switch=switch, type="internal",
                                 state="disabled", managed=True, **opts))
    return rows


def _flow_actions(text):
    """Display recognized verbs without exposing arbitrary controller payloads."""
    result = []
    depth, start = 0, 0
    for i, char in enumerate(text + ","):
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        elif char == "," and not depth:
            token = text[start:i].strip()
            start = i + 1
            if re.fullmatch(r"(?:output|group|meter|set_queue|goto_table):\d+|[0-9]+", token):
                result.append(token)
                continue
            name = re.split(r"[:(]", token, maxsplit=1)[0]
            result.append(name if name.lower() in ("normal", "flood", "in_port", "output", "drop", "controller",
                          "local", "all", "resubmit", "set_field", "load", "move", "push_vlan", "pop_vlan",
                          "strip_vlan", "push_mpls", "pop_mpls", "learn", "ct", "clone", "dec_ttl", "sample",
                          "write_actions", "clear_actions", "enqueue", "mod_vlan_vid", "mod_vlan_pcp") else "other")
            if len(result) == 64:
                break
    return ",".join(result)


def _flow_fields(head):
    matches, details = [], []
    for token in re.split(r"[\s,]+", head):
        if token in ("ip", "ipv6", "tcp", "tcp6", "udp", "udp6", "icmp", "icmp6", "arp", "rarp", "sctp"):
            matches.append(token)
        elif re.fullmatch(r"(?:in_port|dl_(?:vlan|vlan_pcp|src|dst|type)|nw_(?:src|dst|proto|tos|ttl)|"
                          r"ipv6_(?:src|dst)|tp_(?:src|dst)|icmp_(?:type|code)|vlan_tci)=[a-fA-F0-9.:/x]{1,96}", token):
            matches.append(token)
        elif re.fullmatch(r"(?:idle_timeout|hard_timeout|idle_age|hard_age|importance)=[0-9]+", token):
            details.append(token)
        elif token and token.split("=")[0] not in ("cookie", "duration", "table", "n_packets", "n_bytes", "priority"):
            if "other" not in matches:
                matches.append("other")
    return {"match": ",".join(matches) or "*", "info": ",".join(details)}


def _of_descriptions(path, lines):
    result = {}
    if path == "openflow/group":
        for line in lines:
            found = re.search(r"\bgroup_id=(\d+),type=(all|select|indirect|ff)\b", line)
            if not found:
                continue
            buckets = line.split("bucket=")[1:]
            values = [_flow_actions(b.split("actions=", 1)[1].rstrip(",")) if "actions=" in b else "other" for b in buckets]
            result[found[1]] = {"type": found[2], "bucket-count": len(values), "buckets": " | ".join(values[:64])}
    else:
        for block in re.split(r"(?m)(?=^\s*meter[:=]\d+)", "\n".join(lines)):
            meter = re.search(r"\bmeter[:=](\d+)", block)
            if not meter:
                continue
            bands = re.findall(r"\btype[=:](drop|dscp_remark|dscp-remark)([^;\n]*)", block)
            if bands:
                result[meter[1]] = {"band-count": len(bands), "bands": " | ".join(
                    " ".join([kind, *re.findall(r"(?:rate|burst_size|prec_level)[=:]\d+", body)])
                    for kind, body in bands[:64])}
    return result


def _of_stats(path, bridges):
    action = {"openflow/flow": "dump-flows", "openflow/group": "dump-group-stats",
              "openflow/meter": "meter-stats"}[path]
    rows = []
    until = time.monotonic() + 5
    for bridge in bridges[:32]:
        if time.monotonic() > until:
            raise ValueError("Local OpenFlow statistics timed out")
        name = bridge["name"]
        if not _owned(bridge) or not (OVS / (_name(name) + ".mgmt")).is_socket():
            continue
        protocol = _list(bridge["protocols"])[0]
        version = next(v for v, proto in OF_VERSIONS.items() if proto == protocol)

        def dump(operation):
            return _run("ovs-ofctl", "--timeout=3", "-O", protocol, operation,
                        "unix:/run/openvswitch/" + name + ".mgmt").splitlines()

        lines = dump(action)
        descriptions = {}
        flow_counts = None
        if action != "dump-flows" and time.monotonic() < until:
            try:
                descriptions = _of_descriptions(path, dump("dump-groups" if path == "openflow/group" else "dump-meters"))
                if path == "openflow/group" and time.monotonic() < until:
                    from collections import Counter
                    # An OVS ref_count can include other groups. Only count
                    # explicit group actions once per flow for this field.
                    flow_counts = Counter(group for flow in dump("dump-flows")
                                          for group in set(re.findall(r"\bgroup:(\d+)\b", flow.partition("actions=")[2])))
            except ValueError:
                pass
        if path == "openflow/meter":
            lines = re.split(r"(?m)(?=^ *meter[:=]\d+)", "\n".join(lines))
        for line in lines:
            head, _, actions = line.partition("actions=")
            # Stop before per-bucket counters. Their names duplicate the group totals.
            head = re.split(r",bucket\d+:|bands:", head, maxsplit=1)[0]
            fields = dict(re.findall(r"\b([a-zA-Z_]+)\s*[=:]\s*([0-9.]+)", head))
            if not fields.keys() & {"table", "group_id", "meter_id", "meter"}:
                continue
            values = {"switch": name}
            for src, target in (("table", "table-id"), ("priority", "priority"), ("meter_id", "id"),
                                ("meter", "id"), ("group_id", "id"), ("duration", "duration"),
                                ("packet_count", "packets"), ("byte_count", "bytes"), ("n_bytes", "bytes"),
                                ("packet_in_count", "packets"), ("byte_in_count", "bytes"),
                                ("n_packets", "packets"), ("flow_count", "flow-count")):
                if src in fields:
                    values[target] = fields[src]
            if action == "dump-flows":
                values.update(_flow_fields(head), version=version, actions=_flow_actions(actions))
                key = re.sub(r"\b(?:duration|n_packets|n_bytes|idle_age|hard_age)=[0-9.]+s?", "", head)
            else:
                key = values.get("id", "")
                values.update(descriptions.get(key, {}))
                if "ref_count" in fields:
                    values["reference-count"] = fields["ref_count"]
                if flow_counts is not None:
                    values["flow-count"] = flow_counts[key]
                counters = re.findall(r"(?:bucket|^ *)?(\d+):\s*packet_count[=:](\d+)[,\s]+byte_count[=:](\d+)", line, re.M)
                field = "bucket" if path == "openflow/group" else "band"
                if counters:
                    values[field + "-stats"] = ", ".join(f"{i}={p}pkts/{b}B" for i, p, b in counters[:64])
                    if field == "band":
                        values.setdefault("band-count", len(counters))
            rows.append(_row(path, (name, values.get("table-id"), key), **values))
            if len(rows) >= 1024:
                return rows
    return rows


def _unused(name):
    config = network.load()
    if (any(name in config[k] for k in ("dhcp", "ports", "links", "servers", "settings", "queues"))
            or any(link.get("link") == name for link in config["links"].values())
            or any(nic == name for nic, _ in config["addresses"])
            or any(route.get("interface") == name for route in config["routes"])):
        raise ValueError("Remove dependent network configuration first")
    for filename in ("sections.json", "firewall.json", "ipv6.json", "dhcp6.json", "wifi.json", "ipsec.json"):
        file = FLOW.with_name(filename)
        pending = [json.loads(storage._read(file))] if file.exists() else []
        while pending:
            value = pending.pop()
            if isinstance(value, list):
                pending.extend(value)
            elif isinstance(value, dict):
                for key in ("interface", "in-interface", "out-interface", "bridge", "target"):
                    if value.get(key) in (name, "!" + name):
                        raise ValueError("Remove dependent settings and policy rules first")
                pending.extend(value.values())
    device = Path("/sys/class/net") / name
    if device.exists():
        addresses = json.loads(_run("ip", "-j", "address", "show", "dev", name))
        if (any(a.get("scope") != "link" for row in addresses for a in row["addr_info"])
                or (device / "master").is_symlink() or any(device.glob("upper_*"))):
            raise ValueError("The virtual interface is in use")
        for family in ("-4", "-6"):
            routes = json.loads(_run("ip", "-j", family, "route", "show", "dev", name))
            if any(r.get("protocol") != "kernel" for r in routes):
                raise ValueError("Remove dependent routes first")


def _controller_args(name, options):
    endpoint = _target(options)
    proto = OF_VERSIONS[options.get("version", "1.3")]
    args = ["set", "Bridge", name, "protocols=" + proto, "other_config:disable-in-band=true",
            "fail_mode=" + ("secure" if endpoint else "standalone")]
    dpid = options.get("datapath-id", "auto")
    if dpid != "auto":
        args += ['other_config:datapath-id="' + dpid.lower() + '"']
    else:
        args += ["--", "remove", "Bridge", name, "other_config", "datapath-id"]
    args += ["--"]
    return args + (["set-controller", name, endpoint] if endpoint else ["del-controller", name])


def _flow_apply(switch, port, create, options=None):
    name = _name(port or switch)
    _name(switch)
    if not create:
        _unused(name)
        if port:
            _ovs("del-port", switch, name)
        else:
            _ovs("del-br", name)
        return
    if (Path("/sys/class/net") / name).exists():
        raise ValueError("An interface with that name already exists")
    if port:
        requested = (options or {}).get("port-id", 0)
        assign = ["ofport_request=" + str(requested)] if requested else []
        _ovs("add-port", switch, name, "--", "set", "Interface", name, "type=internal",
             *assign, "--", "set", "Port", name, "external_ids:openros-managed=true")
    else:
        _ovs("add-br", name, "--", "set", "Bridge", name,
             "external_ids:openros-managed=true", "--", *_controller_args(name, options or {}))


def _check_switch_ports(switch, current, config):
    active = {p for p in config["switches"][switch] if not config.get("port-settings", {}).get(p, {}).get("disabled")}
    ports = {p["interface"] for p in _ovs_state("openflow/port", config)
             if p["switch"] == switch and p["managed"] and not p["disabled"]}
    if current["ports"] != len(ports) or ports != active:
        raise ValueError("The live port set differs from the managed switch")


def _check_assignment(path, key, config, options):
    record = _select(_ovs_state(path, config), {".id": _row(path, key)[".id"]})
    if not record.get("managed") or record.get("disabled"):
        raise ValueError("OVS did not confirm the requested virtual interface settings")
    if path == "openflow/port":
        actual = record["port-id"]
        if type(actual) is not int or actual < 1 or options.get("port-id") and options["port-id"] != actual:
            raise ValueError("OVS did not assign the requested port ID")
    elif options.get("datapath-id", "auto") != "auto" and record["datapath-id"].lower() != options["datapath-id"].lower():
        raise ValueError("OVS did not assign the requested datapath ID")
    return record


def _flow_change(path, verb, attrs):
    from copy import deepcopy
    state = _config()
    original = deepcopy(state)
    switches = state["switches"]
    options = state.setdefault("controllers", {})
    settings = state.setdefault("port-settings", {})
    bridge = path == "openflow/switch"
    if path not in ("openflow/switch", "openflow/port"):
        raise ValueError("OpenFlow statistics are read-only")
    adding, removing = verb == "add", verb == "remove"
    changes = dict(attrs)
    if adding:
        switch = _name(changes.pop("name" if bridge else "switch", None))
        port = None if bridge else _name(changes.pop("interface", None))
        if bridge:
            if switch in switches:
                raise ValueError("Switch already exists")
            switches[switch] = []
        else:
            if switch not in switches:
                raise ValueError("Select a managed switch")
            switches[switch].append(port)
    else:
        selected = _select(_ovs_state(path, original), {".id": changes.pop(".id", "")})
        if not selected["managed"]:
            raise ValueError("Only OpenROS-managed virtual switches and internal ports can be edited")
        switch = _name(selected["name" if bridge else "switch"])
        port = None if bridge else _name(selected["interface"])
        if verb != "set" and changes or verb == "set" and not changes:
            raise ValueError("Unexpected or missing OpenFlow settings")
        if verb in ("enable", "disable"):
            changes = {"disabled": verb == "disable"}
        if bridge:
            _check_switch_ports(switch, selected, original)
    key = port or switch
    config = options if bridge else settings
    previous = config.get(key, {})
    desired = {**({"version": "1.3"} if bridge else {}), **previous, **changes}
    if removing:
        if bridge:
            if switches[switch]:
                raise ValueError("Remove the switch ports first")
            del switches[switch]
        else:
            switches[switch].remove(port)
        config.pop(key, None)
    else:
        config[key] = desired
    validate_openflow(state)
    before = not adding and not previous.get("disabled")
    after = not removing and not desired.get("disabled")
    if (adding or after and not before) and packages._state()["pending"].get("openflow") in ("disable", "uninstall"):
        raise ValueError("Cancel the scheduled OpenFlow deactivation first")
    if adding and ((Path("/sys/class/net") / key).exists() or
                   any(r.get("name" if bridge else "interface") == key for r in _ovs_state(path, original))):
        raise ValueError("Virtual interface name is already in use")
    if not bridge and after:
        if before and desired.get("port-id", 0) != previous.get("port-id", 0):
            raise ValueError("Disable the internal port before changing the requested ID")
        parent = _select(_ovs_state("openflow/switch", original),
                         {".id": _row("openflow/switch", switch)[".id"]})
        if not parent["managed"] or parent["disabled"]:
            raise ValueError("Select an enabled OpenROS switch")
        _check_switch_ports(switch, parent, original)
        if desired.get("port-id") and any(r["switch"] == switch and r["interface"] != port
                and r.get("port-id") == desired["port-id"] for r in _ovs_state(path, original)):
            raise ValueError("The requested ID is already assigned to a different port")
    if bridge and after:
        ident = desired.get("datapath-id", "auto").lower()
        if ident != "auto" and any(r["name"] != switch and str(r.get("datapath-id", "")).lower() == ident
                                    for r in _ovs_state(path, original)):
            raise ValueError("The requested datapath ID is in use")
    # Leave controller sessions and flows intact for comment-only edits.
    changed = bridge and before and after and any(previous.get(k) != desired.get(k)
                              for k in ("controllers", "passive-port", "version", "datapath-id"))
    if before != after:
        _flow_apply(switch, port, after, desired)
    elif changed:
        _ovs(*_controller_args(switch, desired))
    try:
        if after:
            result = _check_assignment(path, key, state, desired)
        elif removing:
            result = _row(path, key, name=key, removed=True)
        else:
            result = _row(path, key, **({"name": key} if bridge else {"interface": key, "switch": switch}),
                          state="disabled", managed=True, **desired)
        storage._write(FLOW, (json.dumps(state, sort_keys=True) + "\n").encode())
        return result
    except Exception:
        if before != after:
            if after:
                # Do not delete an object that changed owners after creation.
                check = _select(_ovs_state(path, state), {".id": _row(path, key)[".id"]})
                if not check["managed"] or bridge and check["ports"]:
                    raise ValueError("Virtual interface ownership changed during rollback") from None
            _flow_apply(switch, port, before, previous)
        elif changed:
            _ovs(*_controller_args(switch, previous))
        raise


def openflow_boot():
    packages.require("openflow")
    with _locked():
        state = _config()
        switches = state["switches"]
        if not switches:
            return
        current = {r["name"]: r for r in _ovs_state("openflow/switch", state)}
        ports = {r["interface"]: r for r in _ovs_state("openflow/port", state)}
        for switch, members in switches.items():
            opts = state.get("controllers", {}).get(switch, {})
            if switch in current and not current[switch]["managed"]:
                raise ValueError("OpenFlow switch ownership conflict")
            if opts.get("disabled"):
                continue
            if switch not in current:
                _flow_apply(switch, None, True, opts)
                _check_assignment("openflow/switch", switch, state, opts)
            elif current[switch]["ports"] != sum(r["switch"] == switch and r["managed"] and
                                               not r["disabled"] for r in ports.values()):
                raise ValueError("External interface on a managed OpenFlow switch")
            for name in members:
                settings = state.get("port-settings", {}).get(name, {})
                observed = ports.get(name)
                if observed and (not observed["managed"] or observed["switch"] != switch):
                    raise ValueError("Virtual port ownership conflict")
                if settings.get("disabled"):
                    continue
                if not observed:
                    _flow_apply(switch, name, True, settings)
                    _check_assignment("openflow/port", name, state, settings)
                elif settings.get("port-id") and settings["port-id"] != observed["port-id"]:
                    raise ValueError("A saved virtual port number could not be restored")


def _processes(*names):
    """Inspect only process names and socket handles, never argv or environment."""
    result = {}
    for entry in Path("/proc").glob("[0-9]*"):
        program = _text(entry / "comm")
        if program not in names:
            continue
        handles = result.setdefault(program, set())
        for fd in (entry / "fd").glob("*"):
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if target.startswith("socket:[") or re.fullmatch(r"/dev/tty(?:USB|ACM|S)[0-9]+", target):
                handles.add(target)
    return result


def _listeners(handles, proto="tcp"):
    rows = set()
    for suffix in ("", "6"):
        for line in _text("/proc/net/" + proto + suffix).splitlines()[1:]:
            fields = line.split()
            if (len(fields) < 10 or f"socket:[{fields[9]}]" not in handles
                    or fields[3] != ("0A" if proto == "tcp" else "07")):
                continue
            addr, port = fields[1].split(":")
            raw = b"".join(bytes.fromhex(addr[i:i+8])[::-1] for i in range(0, len(addr), 8))
            rows.add((str(ipaddress.ip_address(raw)), int(port, 16)))
    return sorted(rows)


def _loopback(handles, port):
    if not any(ip in ("0.0.0.0", "127.0.0.1", "::") and p == port for ip, p in _listeners(handles)):
        raise ValueError("No local service")
    # Only a fixed loopback address for an already running local daemon.
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(.35)
        sock.connect(("127.0.0.1", port))
        return sock
    except OSError:
        sock.close()
        raise


def _gps():
    processes = _processes("gpsd")
    handles = processes.get("gpsd", set())
    row = _row("system/gps", "gpsd", enabled=bool(processes),
               port=",".join(sorted(h for h in handles if h.startswith("/dev/"))),
               status="running" if processes else "stopped")
    if processes:
        try:
            with _loopback(handles, 2947) as sock, sock.makefile("rb") as data:
                sock.sendall(b"?POLL;\n")
                for _ in range(4):
                    obj = json.loads(data.readline(32768))
                    if obj.get("class") != "POLL":
                        continue
                    fixes, sky = obj.get("tpv", []), obj.get("sky", [])
                    row["mode"] = max((int(r.get("mode", 0)) for r in fixes), default=0)
                    satellites = [s for dev in sky for s in dev.get("satellites", [])]
                    row["satellites"] = len(satellites)
                    row["satellites-used"] = sum(bool(s.get("used")) for s in satellites)
                    row["status"] = "fix" if row["mode"] >= 2 else "no fix"
                    break
        except (OSError, ValueError, TypeError, AttributeError):
            row["status"] = "running, no local fix data"
    return [row]


def _ups():
    rows = []
    for item in Path("/sys/class/power_supply").glob("*"):
        if _text(item / "type").upper() == "UPS":
            rows.append(_row("system/ups", "kernel/" + item.name, name=item.name, port="kernel",
                             status=_text(item / "status"), model=_text(item / "model_name"),
                             **{"battery-charge": _text(item / "capacity")}))
    if not packages.enabled("ups"):
        return rows
    handles = _processes("upsd").get("upsd", set())
    fields = {"ups.status": "status", "device.model": "model", "battery.charge": "battery-charge",
              "battery.runtime": "battery-runtime", "ups.load": "load"}
    try:
        with _loopback(handles, 3493) as sock, sock.makefile("rb") as data:
            sock.sendall(b"LIST UPS\n")
            names = []
            for _ in range(34):
                words = data.readline(1024).split()
                if words[:2] == [b"END", b"LIST"]:
                    break
                if len(words) >= 2 and words[0] == b"UPS" and re.fullmatch(rb"[a-zA-Z0-9_.-]{1,64}", words[1]):
                    names.append(words[1].decode())
            for name in names:
                values = {}
                for var, key in fields.items():
                    sock.sendall(f"GET VAR {name} {var}\n".encode())
                    parts = shlex.split(data.readline(1024).decode(errors="replace"))
                    if len(parts) == 4 and parts[:3] == ["VAR", name, var]:
                        values[key] = _clean(parts[3])
                rows.append(_row("system/ups", "nut/" + name, name=name, port="local NUT", **values))
    except (OSError, ValueError):
        pass
    return rows


def _bluetooth():
    rows = []
    for item in sorted(Path("/sys/class/bluetooth").glob("hci[0-9]*")):
        if not re.fullmatch("hci[0-9]+", item.name):
            continue
        fields = {key: _text(item / "statistics" / source)
                  for key, source in (("rx-bytes", "byte_rx"), ("tx-bytes", "byte_tx"),
                                      ("rx-errors", "err_rx"), ("tx-errors", "err_tx"))}
        rows.append(_row("iot/bluetooth/devices", item.name, name=item.name, type=_text(item / "type"),
                         **{"public-address": _text(item / "address"), **fields}))
    return rows


def _mqtt():
    handles = _processes("mosquitto").get("mosquitto", set())
    return [_row("iot/mqtt/brokers", (ip, port), name="mosquitto", address=ip, port=port, status="listening")
            for ip, port in _listeners(handles)]


def _radius():
    processes = _processes("freeradius", "radiusd")
    handles = {h for group in processes.values() for h in group}
    ports = {port for _, port in _listeners(handles, "udp")}
    return [_row("user-manager", "radius", enabled=bool(processes), provider="FreeRADIUS",
                 status="running" if processes else "stopped",
                 **{"authentication-port": 1812 if 1812 in ports else "",
                    "accounting-port": 1813 if 1813 in ports else ""})]


def _attributes():
    rows = []
    for path in sorted(Path("/usr/share/freeradius").glob("dictionary.rfc[0-9]*")):
        for line in _text(path).splitlines():
            record = line.split()
            if len(record) >= 4 and record[0] == "ATTRIBUTE" and record[2].isdecimal():
                _, name, code, typ = record[:4]
                rows.append(_row("user-manager/attribute", (path.name, name), name=name,
                                 **{"standard-name": name, "type-id": int(code), "value-type": typ}))
    return rows


def _radios():
    # Read existing interfaces only. No scan, monitor-mode or probe operations.
    rows = []
    if not any(Path("/sys/class/ieee80211").glob("phy*")):
        return rows
    for line in _run("iw", "dev").splitlines():
        value = line.strip()
        if value.startswith("Interface "):
            dev = network.name(value.split()[-1])
            directory = Path("/sys/class/net") / dev
            rows.append(_row("interface/wireless", dev, name=dev, state=_text(directory / "operstate"),
                             mtu=_text(directory / "mtu"), **{"mac-address": _text(directory / "address")}))
        elif rows and value.startswith("type "):
            rows[-1]["mode"] = _clean(value[5:])
        elif rows and value.startswith("channel "):
            freq = re.search(r"\(([0-9]+) MHz\)", value)
            width = re.search(r"width: ([0-9]+ MHz)", value)
            if freq:
                rows[-1]["frequency"] = int(freq[1])
            if width:
                rows[-1]["channel-width"] = width[1]
    return rows


def _stations():
    rows = []
    for radio in _radios():
        dev = radio["name"]
        current = None
        for line in _run("iw", "dev", dev, "station", "dump").splitlines():
            match = re.match(r"Station ([0-9a-fA-F:]{17}) ", line)
            if match:
                current = _row("interface/wireless/registration-table", (dev, match[1]),
                               interface=dev, **{"mac-address": match[1]})
                rows.append(current)
            elif current is not None:
                field, _, value = line.strip().partition(":")
                key = {"signal": "signal", "connected time": "uptime", "inactive time": "last-activity",
                       "tx bitrate": "tx-rate", "rx bitrate": "rx-rate", "tx bytes": "tx-bytes",
                       "rx bytes": "rx-bytes"}.get(field)
                if key:
                    current[key] = _clean(value.strip())
    return rows


def _btrfs():
    rows = []
    for fs in Path("/sys/fs/btrfs").glob("*"):
        if not re.fullmatch("[0-9a-f-]{36}", fs.name):
            continue
        space = _text(fs / "allocation/data/bytes_used")
        rows.append(_row("disk/btrfs", fs.name, uuid=fs.name, label=_clean(_text(fs / "label")),
                         devs=",".join(sorted(d.name for d in (fs / "devices").glob("*"))),
                         spaces=space, **{"balance-status": _text(fs / "balance_state"),
                                         "scrub-status": _text(fs / "scrub_state")}))
    return rows


def _subvolumes():
    rows = []
    for line in _text("/proc/self/mountinfo").splitlines():
        left, _, right = line.partition(" - btrfs ")
        if not right:
            continue
        mount = left.split()
        fs = right.split()
        options = dict(token.split("=", 1) for token in fs[1].split(",") if "=" in token)
        if "subvolid" in options:
            rows.append(_row("disk/btrfs/subvolume", (fs[0], mount[4]), fs=fs[0], mountpoint=mount[4],
                             name=options.get("subvol", mount[3]), subvolume=options["subvolid"],
                             **{"read-only": "ro" in mount[5].split(",")}))
    return rows


def _integer_attr(path, scale=1):
    value = _text(path)
    return int(value) * scale if re.fullmatch(r"[0-9]{1,24}", value) else ""


def _block_info(device):
    # sysfs "size" is always expressed in 512-byte sectors, including on 4Kn.
    return {"size": _integer_attr(device / "size", 512),
            "logical-block-size": _integer_attr(device / "queue/logical_block_size"),
            "read-only": {"0": False, "1": True}.get(_text(device / "ro"), "")}


def _mounts():
    # Resolve devices using kernel metadata only. No statvfs on mount targets,
    # automount traversal, source strings, filesystem labels or option values.
    local = {"ext2", "ext3", "ext4", "vfat", "exfat", "msdos", "xfs", "btrfs", "f2fs",
             "squashfs", "iso9660", "udf", "ntfs", "ntfs3", "erofs", "bcachefs", "jfs"}
    devices = {}
    for device in Path("/sys/class/block").glob("*"):
        number = _text(device / "dev")
        if re.fullmatch(r"[0-9]+:[0-9]+", number):
            devices[number] = device
    rows = []
    for line in _text("/proc/self/mountinfo").splitlines():
        before, _, after = line.partition(" - ")
        mount, info = before.split(), after.split()
        if len(mount) < 6 or len(info) < 3 or info[0] not in local:
            continue
        device = devices.get(mount[2])
        if device is None and info[0] == "btrfs":
            # Btrfs can use an anonymous major:minor for a subvolume. Use
            # the source only to match a known name, never as a path to open.
            device = next((d for d in devices.values() if info[1] == "/dev/" + d.name), None)
        if device is None:
            continue
        target = mount[4].replace(r"\040", " ").replace(r"\134", "\\")
        if not target.startswith("/") or not target.isprintable():
            continue
        rows.append(_row("disk/mounts", (mount[0], mount[2], mount[4]), device=_clean(device.name),
                         mountpoint=_clean(target, 512), filesystem=info[0],
                         **{"read-only": "ro" in mount[5].split(",") or "ro" in info[2].split(","),
                            "device-size": _integer_attr(device / "size", 512)}))
    return rows


def _raid():
    rows = []
    for device in sorted(Path("/sys/class/block").glob("md*")):
        md = device / "md"
        if not md.is_dir():
            continue
        members = {}
        for entry in sorted(md.glob("dev-*")):
            name = _clean(entry.name[4:])
            slot = _integer_attr(entry / "slot")
            state = _clean(_text(entry / "state"))
            members[name] = f"{name}[{slot}]={state}" if slot != "" else f"{name}={state}"
        # Inactive arrays may have a slaves link before a dev-* status node.
        for link in sorted((device / "slaves").glob("*")):
            members.setdefault(_clean(link.name), "")
        progress = re.fullmatch(r"([0-9]+)\s*/\s*([0-9]+)", _text(md / "sync_completed"))
        percent = ""
        if progress and int(progress[2]) > 0:
            percent = f"{int(progress[1]) * 100 / int(progress[2]):.2f}%"
        rows.append(_row("disk/raid", device.name, name=_clean(device.name),
                         level=_clean(_text(md / "level")), state=_clean(_text(md / "array_state")),
                         members=",".join(members), degraded=_integer_attr(md / "degraded"),
                         size=_integer_attr(device / "size", 512),
                         **{"member-state": "; ".join(s for s in members.values() if s),
                            "raid-disks": _integer_attr(md / "raid_disks"),
                            "sync-action": _clean(_text(md / "sync_action")), "sync-progress": percent,
                            "chunk-size": _integer_attr(md / "chunk_size")}))
    return rows


def _nvme():
    rows = []
    for controller in sorted(Path("/sys/class/nvme").glob("nvme*")):
        if not re.fullmatch(r"nvme[0-9]+", controller.name):
            continue
        transport = _text(controller / "transport")
        if transport not in ("pcie", "loop"):
            continue
        # Do not read addresses, NQNs, serials, security attributes or
        # identity pages. Only the currently bound namespaces are listed.
        attributes = {"controller": controller.name, "transport": transport,
                      "model": _clean(_text(controller / "model")),
                      "firmware": _clean(_text(controller / "firmware_rev")),
                      "state": _clean(_text(controller / "state"))}
        namespaces = [dev for dev in sorted(controller.glob("nvme*"))
                      if re.fullmatch(r"nvme[0-9]+(?:c[0-9]+)?n[0-9]+", dev.name)]
        if not namespaces:
            rows.append(_row("disk/nvme", controller.name, name=controller.name, **attributes))
        for device in namespaces:
            rows.append(_row("disk/nvme", (controller.name, device.name), name=device.name,
                             **{"namespace-id": _integer_attr(device / "nsid")},
                             **attributes, **_block_info(device)))
    return rows


def _addresses():
    rows = []
    for iface in json.loads(_run("ip", "-j", "address", "show")):
        for value in iface.get("addr_info", []):
            addr = ipaddress.ip_interface(f"{value['local']}/{value['prefixlen']}")
            rows.append({"address": str(addr), "network": str(addr.network), "interface": iface["ifname"]})
    return rows


def _resources():
    from openros_files import _cpus
    memory = {key: int(value.split()[0]) * 1024 for key, _, value in
              (line.partition(":") for line in _text("/proc/meminfo").splitlines())
              if key in ("MemTotal", "MemAvailable")}
    cpus = _cpus()
    disk = os.statvfs(storage.RW)
    return {"uptime": int(float(_text("/proc/uptime", "0").split()[0])),
            "total-memory": memory.get("MemTotal", 0), "free-memory": memory.get("MemAvailable", 0),
            "cpu-count": len(cpus), "cpu-load": round(sum(c["load"] for c in cpus) / max(1, len(cpus))),
            "free-hdd-space": disk.f_bavail * disk.f_frsize, "total-hdd-size": disk.f_blocks * disk.f_frsize}


def _dude(path):
    # Data is limited to this router. No remote agents, active probes, secret
    # SNMP communities, controller credentials or neighbor discovery requests.
    device = _clean(socket.gethostname())

    def local(ref, **fields):
        return _row(path, ref, device=device, **fields)

    if path == "dude/settings":
        return [_row(path, "local", enabled=True, status="local OpenROS telemetry only")]
    if path == "dude/devices/device":
        return [_row(path, "local", name=device, type="OpenROS",
                     addresses=",".join(a["address"] for a in _addresses() if a["interface"] != "lo"))]
    if path == "dude/networks":
        return [_row(path, subnet, name=subnet, subnets=subnet)
                for subnet in sorted({a["network"] for a in _addresses() if a["interface"] != "lo"})]
    if path == "dude/charts/data-source":
        values = _resources()
        units = {"cpu-load": "%", "free-memory": "bytes", "free-hdd-space": "bytes", "uptime": "seconds"}
        stamp = int(time.time())
        return [local(key, name=key, type="gauge", unit=unit,
                      **{"last-value-time": stamp, "last-value": values[key]}) for key, unit in units.items()]
    if path == "dude/versions":
        return [_row(path, m["name"], name=m["name"], version=m["version"], status=m["status"])
                for m in packages.rows() if m["installed"]]
    if path == "dude/mibs/mib-module":
        return [_row(path, p.name, name=p.stem) for p in sorted(Path("/usr/share/snmp/mibs").glob("*"))
                if p.is_file() and not p.is_symlink()]
    if path == "dude/services":
        known = _processes("dnsmasq", "sshd", "chronyd", "mosquitto", "snmpd", "freeradius", "upsd",
                           "zabbix_agentd", "gpsd", "ovs-vswitchd", "bgpd", "ospfd", "collectd")
        result = []
        for name, handles in sorted(known.items()):
            listeners = _listeners(handles) + _listeners(handles, "udp")
            ports = ",".join(str(p) for p in sorted({port for _, port in listeners}))
            result.append(local(name, probe=name, status="listening" if ports else "running",
                                **{"probe-port": ports}))
        return result
    if path.endswith("/resources"):
        return [local("local", **_resources())]
    if path.endswith("/health"):
        result = []
        for item in Path("/sys/class/thermal").glob("thermal_zone*"):
            temp = _text(item / "temp")
            if re.fullmatch("-?[0-9]+", temp):
                result.append(local(item.name, name=_text(item / "type", item.name), temperature=int(temp) / 1000))
        return result
    if path.endswith("/interfaces"):
        result = []
        for link in json.loads(_run("ip", "-j", "-s", "link", "show")):
            stats = link.get("stats64", link.get("stats", {}))
            result.append(local(link["ifname"], name=link["ifname"], state=link.get("operstate", ""),
                                disabled="UP" not in link["flags"], mtu=link["mtu"],
                                **{k + "-bytes": stats.get(k, {}).get("bytes", 0) for k in ("rx", "tx")}))
        return result
    if path.endswith("/addresses"):
        return [local((a["interface"], a["address"]), **a) for a in _addresses()]
    if path.endswith("/arps"):
        return [local((a["dev"], a["dst"]), interface=a["dev"], status=",".join(a.get("state", [])),
                      **{"ip-address": a["dst"], "mac-address": a.get("lladdr", "")})
                for a in json.loads(_run("ip", "-j", "-4", "neigh", "show")) if "dst" in a and "dev" in a]
    if path.endswith("/routes"):
        result = []
        for family in ("-4", "-6"):
            for r in json.loads(_run("ip", "-j", family, "route", "show")):
                dst = r.get("dst", "default")
                dev, gateway = r.get("dev", ""), r.get("gateway", "")
                metric = r.get("metric", 0)
                result.append(local((family, dst, dev, gateway, metric), gateway=gateway, interface=dev,
                                    type=r.get("protocol", ""), distance=metric, **{"dst-address": dst}))
        return result
    if path.endswith("/simple-queues"):
        return [local(dev, **{k: q.get(k, "") for k in ("name", "target", "max-limit")})
                for dev, q in network.load()["queues"].items()]
    if path.endswith("/dhcp-leases"):
        rows = network.dhcp(network.load(), "dhcp-server", "lease", ["print"], {})
        return [local(row["mac-address"], **{k: row.get(k, "") for k in
                                            ("address", "mac-address", "server", "status", "dynamic")})
                for row in rows]
    if path.endswith("/wireless-registrations"):
        packages.require("wireless")
        return [local(row[".id"], **{k: row.get(k, "") for k in
                                     ("interface", "mac-address", "signal", "tx-rate", "rx-rate")})
                for row in _stations()]
    raise ValueError("Unsupported telemetry view")


def _provider(path):
    if path not in SCHEMAS:
        raise ValueError("Unsupported optional package menu")
    if path in ("disk/raid", "disk/nvme", "disk/mounts"):
        packages.require("rose-storage")
        return
    if path == "system/ups" or path.startswith("disk/btrfs"):
        # These views also have built-in kernel providers in RouterOS.
        return
    prefix = path.split("/")[0]
    module = {"system": "gps", "interface": "wireless"}.get(prefix, prefix)
    packages.require(module)


def read(path):
    _provider(path)
    if path.startswith("openflow/"):
        return _ovs_state(path)
    if path.startswith("dude/"):
        return _dude(path)
    readers = {
        "container": _containers, "container/layers": _images, "system/gps": _gps, "system/ups": _ups,
        "iot/bluetooth/devices": _bluetooth, "iot/mqtt/brokers": _mqtt, "user-manager": _radius,
        "user-manager/attribute": _attributes, "interface/wireless": _radios,
        "interface/wireless/registration-table": _stations, "disk/btrfs": _btrfs,
        "disk/btrfs/subvolume": _subvolumes, "disk/raid": _raid, "disk/nvme": _nvme, "disk/mounts": _mounts,
    }
    return readers[path]()


def change(path, verb, attrs):
    _provider(path)
    if verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported optional package operation")
    with _locked():
        if path == "container":
            return _pause(verb, attrs)
        with packages._lock():
            return _flow_change(path, verb, attrs)


if __name__ == "__main__":
    if sys.argv[1:] != ["openflow-boot"]:
        sys.exit("usage: openros_extras.py openflow-boot")
    openflow_boot()
