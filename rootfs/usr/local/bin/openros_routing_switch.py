# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""LACP membership, MVRP applicants, reserved multicast forwarding and Spectrum pool sizes."""
import hashlib
import json
from pathlib import Path
import re
import time

import openros_mpls_vpls_lag as lag
import openros_network as net
import openros_provider as provider
import openros_storage as storage
import openros_switch_buffer as sb
import openros_switch_devlink as dl
from openros_switching import _value

BASE = "interface/ethernet/switch/"
TRUNK = BASE + "port/trunk"
LEAK = BASE + "port/port-leakage"
BUFFERS = BASE + "qos/settings"
MVRP = "interface/bridge/mvrp"
SYS = Path("/sys/class/net")
SCHEMAS = {
    TRUNK: (provider.EDIT, "*name *member-ports *member-macs #min-links ?disabled comment "
            "!mode !active-links !distributing !partner-system !status !aggregator !member-state !active-mbps "
            "!link-failures !rx-bytes !tx-bytes !rx-packets !tx-packets !rx-dropped !tx-dropped"),
    MVRP: ("set", "!bridge !interface !parent !parent-mac !vlan-id ?enabled ?persist "
           "!applicant-state !carrier !status !registrar-state !link-changes !last-event !last-event-time"),
    LEAK: ("set", "!switch !ports !type !traffic-type protocol-type !forwarding-type !?disabled "
           "!group-mask !bridge-group-mask !effective-protocols !identity pin ?apply ?restore !saved-protocol-type !?can-restore"),
    BUFFERS: ("set", dl.DEVICE + "!sb !pool !direction !mode #shared-buffers #shared-cells !cell-size "
              "!bound-ports !traffic-classes !binding-status ?restore !saved-shared-buffers !?can-restore " + dl.WRITE),
}
HINTS = {
    TRUNK: "Use a managed, up 802.3ad bond as name. Supply two to eight unused physical ports and matching "
           "permanent MACs in the same order. Configure addresses and VLANs on the aggregate. Enable last. "
           "Disable before changing members. A minimum link count can change live and may drop carrier.",
    MVRP: "Linux MVRP applicants for managed 802.1Q VLAN devices. Enable to advertise this VID to the uplink. "
          "Choose persist=yes to replay on this parent MAC, bridge and VID. Disabling also forgets the saved "
          "applicant. Last event records the latest local applicant change since boot. Remote registrar state is unavailable.",
    LEAK: "Set protocol-type=lldp,pae,off or a comma list of lldp and pae on the selected ingress bridge port. "
          "These reserved multicast frames may reach other ports. Copy identity to pin and set apply=yes. "
          "Use restore=yes with the current pin and apply=yes to return to the original mask this boot.",
    BUFFERS: "Spectrum shared buffer size in bytes or cells. Set one cell-aligned size, copy identity into pin and set "
             "apply=yes. This can cause packet loss. Threshold mode stays unchanged. Restore=yes with a fresh pin "
             "and apply=yes restores the original pool size for this boot.",
}
SINGLE = set()
# Only two protocol groups are writable. Never release STP, PAUSE or LACP frames.
MASKS = {"lldp": 1 << 14, "pae": 1 << 3}
DEFAULTS = {TRUNK: {"disabled": True, "min-links": 1}, MVRP: {}}
PINS = ("interface", "parent", "parent-mac", "bridge", "vlan-id")


def _service(row):
    return {**row, "attachment": row["name"], "lacp-all-active": True, "slaves": row["member-ports"],
            "slave-macs": row["member-macs"]}


def _validate(tables):
    seen = set()
    for row in tables[TRUNK]:
        svc = _service(row)
        ports = lag.members(svc)
        if not 2 <= len(ports) <= 8 or len(ports) != len(svc["slave-macs"].split(",")):
            raise ValueError("Supply 2–8 physical port names with matching permanent MACs")
        devices = {net.name(d) for d in [row["name"], *ports]}
        if (len(devices) != len(ports) + 1 or devices & {"all", "default", "lo"}
                or len(set(lag._pins(svc).values())) != len(ports)):
            raise ValueError("Choose distinct bond, ports and MACs")
        net.number(row["min-links"], 1, len(ports))
        if not row["disabled"]:
            if seen & devices:
                raise ValueError("A port can belong to only one trunk")
            seen.update(devices)
    saved = set()
    for row in tables[MVRP]:
        if "bridge" not in row:
            raise ValueError("Missing MVRP bridge binding")
        dev, parent = net.name(row["interface"]), net.name(row["parent"])
        mac = row["parent-mac"]
        if row["bridge"]:
            net.name(row["bridge"])
        net.number(row["vlan-id"], 1, 4094)
        if (dev == parent or dev in saved or "lo" in (dev, parent)
                or not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac)
                or int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00"):
            raise ValueError("Use a unique managed VLAN and unicast uplink MAC")
        saved.add(dev)
    if len(saved) > 128:
        raise ValueError("Limit of 128 persistent MVRP applicants")


class _SwitchDatabase(provider.Database):
    def validate_settings(self, data):
        # A trunk-only archive predates persistent MVRP. No VLAN is opted in.
        if (isinstance(data, dict) and isinstance(data.get("tables"), dict)
                and data["tables"].keys() == {TRUNK}):
            data["tables"][MVRP] = []
        super().validate_settings(data)


DB = _SwitchDatabase("routing-switch", {**SCHEMAS, MVRP: ("", "*interface *parent *parent-mac bridge *#vlan-id")},
                     DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _file(svc):
    return Path("/run") / ("openros-trunk-" + svc[".id"][1:] + ".json")


def _indexes(svc):
    return {d: lag._number(d, "ifindex") for d in [svc["attachment"], *lag.members(svc)]}


def _owned(svc):
    saved = json.loads(storage._read(_file(svc), 8192))
    bond, pins = svc["attachment"], lag._pins(svc)
    members = set(_value(bond, "bonding/slaves").split())
    if (saved["indexes"] != _indexes(svc) or saved["pins"] != pins or not lag._profile(svc)
            or not members <= pins.keys() or lag._master(bond) != saved["master"]):
        raise ValueError("Bond or member ownership changed")
    for dev, pin in pins.items():
        attr = "bonding_slave/perm_hwaddr" if dev in members else "address"
        if lag._master(dev) != (bond if dev in members else "") or _value(dev, attr).lower() != pin:
            raise ValueError("Port identity or master changed")
    return saved, members


def _release(svc):
    if not _file(svc).exists():
        return
    bond = svc["attachment"]
    saved, members = _owned(svc)
    if any(v not in (saved["before"][k], lag._options(svc)[k]) for k, v in lag._read_options(svc).items()):
        raise ValueError("Bond settings changed outside OpenROS")
    lag._link(bond, "down")
    for dev in reversed(lag.members(svc)):
        if dev in members:
            _owned(svc)
            lag._link(dev, "nomaster")
        if lag._up(dev) != saved["up"][dev]:
            lag._link(dev, "up" if saved["up"][dev] else "down")
    lag._set_options(svc, saved["before"])
    lag._link(bond, "up")
    _file(svc).unlink()


def _acquire(svc):
    bond = svc["attachment"]
    if _file(svc).exists():
        if _owned(svc)[1] == set(lag.members(svc)) and lag._read_options(svc) == lag._options(svc):
            return
        raise ValueError("Incomplete trunk assignment. Disable and inspect before retrying")
    cfg = net.load()
    link = cfg["links"].get(bond, {})
    if (link.get("kind") != "bonding" or link.get("mode", "802.3ad") != "802.3ad"
            or not lag._profile(svc) or not lag._up(bond) or _value(bond, "bonding/slaves")
            or lag._master(bond) != cfg["ports"].get(bond, "")):
        raise ValueError("An empty, up, managed LACP bond is required")
    pins = lag._pins(svc)
    from openros_pppoe import guard_interface
    for dev, mac in pins.items():
        root = SYS / dev
        if (dev in cfg["links"] or dev in cfg["ports"] or lag._master(dev) or any(root.glob("upper_*"))
                or not (root/"device").exists() or _value(dev, "type") != "1"
                or _value(dev, "addr_assign_type") != "0" or _value(dev, "address").lower() != mac
                or lag._number(dev, "mtu") != lag._number(bond, "mtu")
                or net.yes(str(cfg["settings"].get(dev, {}).get("disabled", "no")).lower())):
            raise ValueError("Use unused, enabled physical Ethernet ports matching their MACs and bond MTU")
        lag._standalone(dev, cfg)
        guard_interface(dev)
        if any(q.get("kind") in ("clsact", "ingress") for q in json.loads(
                net.command("tc", "-j", "qdisc", "show", "dev", dev))):
            raise ValueError("Remove port ingress policies before assigning the trunk")
    saved = {"indexes": _indexes(svc), "master": lag._master(bond), "pins": pins,
             "before": lag._read_options(svc), "up": {dev: lag._up(dev) for dev in pins}}
    if not all(saved["indexes"].values()):
        raise ValueError("Missing trunk device")
    storage._write(_file(svc), json.dumps(saved).encode())
    try:
        lag._link(bond, "down")
        lag._set_options(svc, lag._options(svc))
        for dev in pins:
            _owned(svc)
            if saved["up"][dev]:
                lag._link(dev, "down")
            lag._link(dev, "master", bond)
        lag._link(bond, "up")
        if _owned(svc)[1] != set(pins):
            raise ValueError("Incomplete LACP assignment")
    except Exception:
        _release(svc)
        raise


def _apply(tables, before):
    def live(data):
        return {r[".id"]: _service({k:v for k,v in r.items() if k != "comment"})
                for r in data[TRUNK] if not r["disabled"]}
    old, new = live(before), live(tables)
    changed = {k for k in new.keys() | old.keys() if old.get(k) != new.get(k)}
    for k in changed & old.keys() & new.keys():
        previous, current = old[k], new[k]
        if (len(changed) != 1 or {**previous, "min-links": current["min-links"]} != current):
            raise ValueError("Disable the trunk before editing its members")
        original, target = lag._options(previous), lag._options(current)
        if _owned(previous)[1] != set(lag.members(previous)) or lag._read_options(previous) != original:
            raise ValueError("Trunk changed outside OpenROS")
        try:
            lag._set_options(current, target)
            if _owned(current)[1] != set(lag.members(current)):
                raise ValueError("Trunk membership changed during update")
        except Exception:
            if _owned(previous)[1] == set(lag.members(previous)) and lag._read_options(previous) == target:
                lag._set_options(previous, original)
            raise
        return
    for k in changed:
        if k in old:
            _release(old[k])
    for k in changed:
        if k in new:
            _acquire(new[k])


def _status(row):
    out = {**row, "mode": "802.3ad", "status": "disabled" if row["disabled"] else "unavailable"}
    if not row["disabled"]:
        svc, bond = _service(row), row["name"]
        try:
            if _owned(svc)[1] != set(lag.members(svc)) or lag._read_options(svc) != lag._options(svc):
                return out
            group = lag._number(bond, "bonding/ad_aggregator")
            states, active, failures = [], [], []
            capacity = 0
            for dev in lag.members(svc):
                try:
                    current = lag._member(svc, dev, group)
                except (ValueError, OSError):
                    states.append(dev + "=unavailable")
                    continue
                failures.append(current["link-failures"])
                if current["selected"]:
                    capacity += current["speed"]
                    active.append(dev)
                state = "distributing" if current["selected"] else "standby" if current["link"] else "down"
                states.append(dev + "=" + state)
            if len(failures) == len(states):
                out["link-failures"] = sum(failures)
            for direction in ("rx", "tx"):
                for field in ("bytes", "packets", "dropped"):
                    value = _value(bond, f"statistics/{direction}_{field}")
                    if value.isdecimal():
                        out[direction + "-" + field] = int(value)
            out.update({"distributing": ",".join(active), "active-links": len(active),
                        "active-mbps": capacity, "member-state": ",".join(states), "aggregator": group,
                        "partner-system": _value(bond, "bonding/ad_partner_mac"),
                        "status": "running" if len(active) >= row["min-links"] else "negotiating"})
        except (OSError, ValueError):
            pass
    return out


def _id(*parts):
    return "*" + hashlib.sha256(repr(parts).encode()).hexdigest()[:8].upper()


def _event_path(ref):
    if not re.fullmatch(r"\*[0-9A-F]{8}", ref):
        raise ValueError("Invalid applicant reference")
    return Path("/run") / ("openros-mvrp-" + ref[1:] + ".json")


def _applicant_event(row, event=None):
    path = _event_path(row[".id"])
    binding = [row[k] for k in PINS]
    if event:
        data = {"binding": binding, "last-event": event, "last-event-time": int(time.time())}
        try:
            storage._write(path, json.dumps(data).encode())
        except OSError:
            return
    else:
        try:
            data = json.loads(storage._read(path, 4096))
        except (ValueError, OSError):
            return
    if isinstance(data, dict) and data.get("binding") == binding:
        row.update({k: data[k] for k in ("last-event", "last-event-time") if k in data})


def _applicants(saved=None):
    cfg = net.load()
    policies = {p["interface"]: p for p in (DB.load()[MVRP] if saved is None else saved)}
    rows = []
    for link in json.loads(net.command("ip", "-j", "-d", "link", "show", "type", "vlan")):
        dev = link["ifname"]
        spec = cfg["links"].get(dev, {})
        data = link.get("linkinfo", {}).get("info_data", {})
        parent = link.get("link", "")
        if (spec.get("kind") != "vlan" or spec.get("link") != parent or data.get("protocol") != "802.1Q"
                or int(spec["vlan-id"]) != data.get("id") or not isinstance(data.get("flags"), list)):
            continue
        enabled = "MVRP" in data["flags"]
        bridge = parent if cfg["links"].get(parent, {}).get("kind") == "bridge" else cfg["ports"].get(parent, "")
        pins = {"bridge": bridge, "interface": dev, "parent": parent, "vlan-id": data["id"],
                "parent-mac": _value(parent, "address").lower()}
        saved = policies.get(dev)
        match = saved is not None and all(saved[k] == pins[k] for k in PINS)
        if match:
            policies.pop(dev)
        rows.append({".id": _id(pins, link["ifindex"]), **pins, "enabled": enabled, "persist": match,
                     "link-changes": _value(dev, "carrier_changes"), "carrier": "LOWER_UP" in link["flags"],
                     "status": ("applied" if enabled else "inactive") if match else "runtime",
                     "registrar-state": "unavailable",
                     "applicant-state": "disabled" if not enabled else "enabled" if "UP" in link["flags"] else "down"})
        _applicant_event(rows[-1])
    for policy in policies.values():
        rows.append({**policy, "enabled": False, "persist": True, "status": "stale binding",
                     "registrar-state": "unavailable", "applicant-state": "unavailable"})
    return rows


def _applicant_edit(values, *, replay=False):
    if (set(values) - {".id", "enabled", "persist"} or type(values.get("enabled")) is not bool
            or "persist" in values and type(values["persist"]) is not bool):
        raise ValueError("Supply enabled=yes or no for a local VLAN applicant")
    tables = DB.load()
    policies = tables[MVRP]

    def current():
        matches = [r for r in _applicants(policies) if r[".id"] == values.get(".id")]
        if len(matches) != 1:
            raise ValueError("VLAN binding changed. Refresh before editing")
        return matches[0]

    row = current()
    dev, enable = row["interface"], values["enabled"]
    persist = enable and values.get("persist", row["persist"])
    stale = row["status"] == "stale binding"
    if stale and enable:
        raise ValueError("Disable the stale binding before saving a new policy")
    if replay and (stale or not row["persist"] or not enable):
        raise ValueError("Saved MVRP binding changed")
    changed = row["persist"] != persist
    if changed:
        if persist:
            policies.append({".id": _id("saved", dev), **{k: row[k] for k in PINS}})
        else:
            policies[:] = [r for r in policies if r["interface"] != dev]
        data = {"schema": 1, "tables": tables}
        DB.validate_settings(data)

    def set_enabled(flag):
        net.command("ip", "link", "set", "dev", net.name(dev), "type", "vlan", "mvrp", "on" if flag else "off")
        if current()["enabled"] != flag:
            raise ValueError("Cannot confirm the local MVRP state")

    touched = False
    try:
        if not stale and row["enabled"] != enable:
            if current()["enabled"] != row["enabled"]:
                raise ValueError("MVRP changed outside OpenROS")
            touched = True
            set_enabled(enable)
        after = {".id": row[".id"], "removed": True} if stale else current()
        if changed:
            storage._write(DB.path, (json.dumps(data, sort_keys=True) + "\n").encode())
        if not stale and (touched or changed):
            event = ("replayed" if replay else "disabled" if not enable else "enabled" if touched else
                     "saved" if persist else "forgotten")
            _applicant_event(after, event)
        return after
    except Exception:
        if touched and current()["enabled"] == enable:
            set_enabled(row["enabled"])
        raise


def _leakage():
    cfg = net.load()
    rows = []
    for link in json.loads(net.command("ip", "-j", "-d", "link", "show")):
        dev, bridge = link["ifname"], link.get("master")
        info = link.get("linkinfo", {}).get("info_slave_data", {})
        if not bridge or cfg["ports"].get(dev) != bridge or "group_fwd_mask" not in info:
            continue
        mask = int(str(info["group_fwd_mask"]), 0)
        bridge_mask = int(_value(bridge, "bridge/group_fwd_mask") or "0", 0)
        names = ",".join(key for key, bit in MASKS.items() if mask & bit)
        effective = ",".join(key for key, bit in MASKS.items() if (mask | bridge_mask) & bit)
        row = {".id": _id(link["ifindex"], bridge, dev), "ports": dev, "switch": bridge, "type": "link-local",
               "traffic-type": "multicast", "protocol-type": names or "off", "group-mask": mask,
               "bridge-group-mask": bridge_mask, "effective-protocols": effective or "off", "disabled": not names,
               "forwarding-type": "forward" if effective else "local"}
        rows.append({**row, "identity": dl._hash(row)})
    return rows


def _buffers(bindings=False):
    rows = []
    for row in sb._snapshot(sb.POOL):
        cells = row["cell-size"]
        current = {**row, "shared-buffers": row["size"], "identity": dl._hash(row),
                   "eligible": bool(cells and row["size"] and row["size"] % cells == 0)}
        if cells and row["size"] % cells == 0:
            current["shared-cells"] = row["size"] // cells
        rows.append(current)
    if rows and bindings:
        try:
            grouped = {}
            for entry in sb._snapshot(sb.CLASS):
                key = (entry["device"], entry["sb"], entry["pool"])
                grouped.setdefault(key, []).append((entry["interface"], entry["tc"]))
            for row in rows:
                linked = grouped.get((row["device"], row["sb"], row["pool"]), [])
                row["bound-ports"] = ",".join(sorted({dev for dev, _ in linked}))
                row["traffic-classes"] = ",".join(map(str, sorted({tc for _, tc in linked})))
                row["binding-status"] = "observed"
        except (OSError, KeyError, ValueError):
            for row in rows:
                row["binding-status"] = "unavailable"
    return rows


def _restore_file(path, row):
    return Path("/run") / ("openros-switch-original-" + dl._hash(path, row[".id"])[:32] + ".json")


def _original(path, row):
    try:
        data = json.loads(storage._read(_restore_file(path, row), 4096))
    except (ValueError, OSError):
        return None
    if not isinstance(data, dict) or data.get("identity") != row["identity"]:
        return None
    value = data.get("value")
    if path == BUFFERS:
        if type(value) is int and 0 < value < 2**32 and row["cell-size"] and value % row["cell-size"] == 0:
            return value
    elif isinstance(value, str) and (value == "off" or set(value.split(",")) <= MASKS.keys()):
        return value


def _restore_status(path, row):
    value = _original(path, row)
    result = {**row, "can-restore": value is not None}
    if value is not None:
        result["saved-" + ("shared-buffers" if path == BUFFERS else "protocol-type")] = value
    return result


def read(path):
    if path == MVRP:
        return _applicants()
    if path == LEAK:
        return [_restore_status(path, row) for row in _leakage()]
    if path == BUFFERS:
        with provider.locked("switch-devlink"):
            return [_restore_status(path, row) for row in _buffers(bindings=True)]
    if path == TRUNK:
        return [_status(row) for row in DB.read(path)]
    raise ValueError("Unknown switching menu")


def _runtime(path, values):
    def current():
        rows = _buffers() if path == BUFFERS else _leakage()
        row = next((r for r in rows if r[".id"] == values.get(".id")), None)
        if not row:
            raise ValueError("Hardware or interface no longer available")
        return row
    row = current()
    if path not in (LEAK, BUFFERS):
        raise ValueError("Unknown runtime switch operation")
    else:
        values = dict(values)
        restore = values.pop("restore", False)
        original = _original(path, row)
        setting = "protocol-type" if path == LEAK else "shared-buffers"
        if restore:
            if original is None or set(values) != {".id", "pin", "apply"}:
                raise ValueError("Select a previously changed, unchanged-since-write record with restore, pin and apply")
            values[setting] = original
        key = "protocol-type" if path == LEAK else "shared-cells" if "shared-cells" in values else "shared-buffers"
        if (set(values) != {".id", key, "pin", "apply"} or values["apply"] is not True
                or row["identity"] != values["pin"]):
            raise ValueError("Set the value, current identity as pin, and apply=yes")
        if path == LEAK:
            protocols = [] if values[key] == "off" else values[key].split(",")
            if len(protocols) != len(set(protocols)) or not set(protocols) <= MASKS.keys():
                raise ValueError("Use lldp, pae, lldp,pae or off")
            field = "group-mask"
            target = (row[field] & ~sum(MASKS.values())) | sum(MASKS[p] for p in protocols)
            def program(value):
                net.command("ip", "link", "set", "dev", net.name(row["ports"]), "type", "bridge_slave",
                            "group_fwd_mask", value)
            if current() != row:
                raise ValueError("Bridge forwarding masks changed. Refresh before modifying the port")
        else:
            field, target = "shared-buffers", values[key]
            if key == "shared-cells" and type(target) is int:
                target *= row["cell-size"]
            if (not row["eligible"] or type(target) is not int or not 0 < target < 2**32
                    or target % row["cell-size"]):
                raise ValueError("Use a positive, cell-aligned pool size in bytes")
            if current() != row:
                raise ValueError("Buffer pool changed. Refresh the inventory")
            def program(value):
                dl._run("sb", "pool", "set", row["device"], "sb", row["sb"], "pool", row["pool"],
                        "size", value, "thtype", row["mode"])
    if target == row[field]:
        return _restore_status(path, row)
    program(target)
    after = current()
    fixed = (("switch", "ports", "bridge-group-mask") if path == LEAK else
             ("device", "switch-id", "sb", "pool", "direction", "cell-size", "mode"))
    if after.get(field) != target or any(after.get(k) != row.get(k) for k in fixed):
        raise ValueError("The switch response changed unexpectedly. Inspect the port or pool before another edit")
    previous = row[setting] if original is None else original
    marker = _restore_file(path, row)
    try:
        if previous == after[setting]:
            marker.unlink(missing_ok=True)
        else:
            storage._write(marker, json.dumps({"identity": after["identity"], "value": previous}).encode())
    except OSError:
        if current() == after:
            program(row[field])
            if current() != row:
                raise ValueError("Switch rollback was not confirmed. Inspect the device") from None
        raise
    return _restore_status(path, after)


def change(path, verb, attrs):
    if path == TRUNK:
        with provider.locked("network"):
            return DB.change(path, verb, attrs, apply=_apply)
    if path not in (MVRP, LEAK, BUFFERS) or verb != "set":
        raise ValueError("Unsupported switching operation")
    if path == BUFFERS:
        with provider.locked("switch-devlink"):
            return _runtime(path, attrs)
    if path == MVRP:
        with provider.locked("network"), provider.locked(DB.name):
            return _applicant_edit(attrs)
    with provider.locked("network"):
        return _runtime(path, attrs)


def check_detach(devices, *, port_only=False):
    if DB.path.is_file():
        tables = DB.load()
        for row in tables[MVRP]:
            if set(devices).intersection({row["interface"], row["parent"], row["bridge"]}):
                raise ValueError("Disable the saved MVRP applicant before detaching the uplink")
        for row in tables[TRUNK]:
            if not row["disabled"] and set(devices).intersection({row["name"], *lag.members(_service(row))}):
                raise ValueError("Disable the switch trunk before detaching its ports")


def boot():
    if DB.path.is_file():
        with provider.locked("network"), provider.locked(DB.name):
            tables = DB.load()
            for row in tables[TRUNK]:
                if not row["disabled"]:
                    _acquire(_service(row))
            if tables[MVRP]:
                failed = []
                for row in _applicants(tables[MVRP]):
                    if row["persist"] and not row["enabled"]:
                        try:
                            _applicant_edit({".id": row[".id"], "enabled": True}, replay=True)
                        except (ValueError, OSError):
                            failed.append(row["interface"])
                if failed:
                    raise ValueError("Unapplied MVRP policies on " + ",".join(failed))
