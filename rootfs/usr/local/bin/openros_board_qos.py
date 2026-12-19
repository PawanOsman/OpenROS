# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""RouterOS ASIC QoS controls for the selected RouterBOARD peer only."""
from __future__ import annotations

import hashlib
import json
import re

import openros_routeros_rest as ros

BASE = "interface/ethernet/switch/qos/"
PORT, PROFILE, MAP, VLAN, IP, MANAGER, QUEUE = (
    BASE + key for key in ("port", "profile", "maps", "vlan-pcp-mapping",
                           "ip-dscp-mapping", "tx-manager", "tx-queue"))
# RouterOS menu labels and REST command paths differ on these tables.
PATHS = {PORT: PORT, PROFILE: PROFILE, MAP: BASE + "map", VLAN: BASE + "map/vlan",
         IP: BASE + "map/ip", MANAGER: MANAGER, QUEUE: BASE + "tx-manager/queue"}
META = "!board !serial-number !switch !authorized-port !last-refresh !?editable "
FLAGS = " !?disabled !?inactive !?hw-offloaded !?dynamic !?default"
SCHEMAS = {
    PORT: ("set", META + "!name profile map trust-l2 trust-l3 tx-manager !pfc !?running !?invalid"),
    PROFILE: ("set", META + "!name #pcp #dscp #traffic-class !?automap !hw-id" + FLAGS),
    MAP: ("", META + "!name !hw-id" + FLAGS),
    VLAN: ("set", META + "!map !pcp ?dei-only profile" + FLAGS),
    IP: ("set", META + "!map !dscp profile" + FLAGS),
    MANAGER: ("set", META + "!name queue-buffers !hw-id" + FLAGS),
    QUEUE: ("set", META + "!tx-manager !traffic-class schedule #weight ?wred ?ecn ?use-shared-buffers "
            "queue-buffers !?wred-actual !?ecn-actual" + FLAGS),
}
HINTS = {
    PORT: "Remote RouterBOARD only. Set the exact switch and physical port in the peer. Allow switch settings "
          "and QoS edits. Use ignore, trust or keep and existing profile, map and Tx manager names.",
    PROFILE: "PCP and traffic class are 0–7. DSCP is 0–63. Only profiles reached through the selected port are editable.",
    MAP: "Mapping table names on the physical peer. Assign these names on its authorized QoS port.",
    VLAN: "Assign a profile to an existing static PCP match in the selected map. DEI-only limits the match.",
    IP: "Assign a profile to an existing static DSCP match in the selected map.",
    MANAGER: "Buffer budget for the authorized port's Tx manager. Choose auto or an integer percentage from 1% to 100%.",
    QUEUE: "Change existing queues for this port's Tx manager. Weight 1–255 is for group scheduling. "
           "Buffer allocation accepts auto or 1% to 100%. Congestion settings depend on chip support.",
}
for _menu in (PROFILE, VLAN, IP, MANAGER, QUEUE):
    HINTS[_menu] += " Requires allow-shared-qos. Changes affect every port using the same object."

FIELDS = {path: [k.lstrip("!?#") for k in spec.removeprefix(META).split()] for path, (_, spec) in SCHEMAS.items()}
FLAGS_BOOL = {"dynamic", "default", "disabled", "invalid", "running", "hw-offloaded", "inactive", "automap",
              "dei-only", "wred", "ecn", "use-shared-buffers", "wred-actual", "ecn-actual"}
TRUST = ("ignore", "trust", "keep")
SCHEDULE = ("strict-priority", "low-priority-group", "high-priority-group")
NUMBERS = {"pcp": (0, 7), "traffic-class": (0, 7), "dscp": (0, 63), "weight": (1, 255)}
REFERENCES = {"profile": PROFILE, "map": MAP, "tx-manager": MANAGER}
KEYS = {PORT: ("name",), PROFILE: ("name",), MAP: ("name",), MANAGER: ("name",),
        QUEUE: ("tx-manager", "traffic-class"), VLAN: ("map", "pcp"), IP: ("map", "dscp")}


def _collect(client, row, path):
    from openros_board_peer import _scalar
    records = client.print(PATHS[path], [".id", *FIELDS[path]])
    if len(records) > 512:
        raise ValueError("QoS table exceeds 512 rows")
    items, seen = [], set()
    for record in records:
        selector = record.pop(".id", "")
        if not isinstance(selector, str) or not re.fullmatch(r"\*[0-9a-fA-F]{1,16}", selector) or selector in seen:
            raise ValueError("QoS row has no unique RouterOS selector")
        seen.add(selector)
        item = {"_selector": selector}
        for key, raw in record.items():
            if raw in ("", None):
                continue
            if key in ("pcp", "dscp") and isinstance(raw, list) and len(raw) <= 64:
                raw = ",".join(_scalar(v) for v in raw)
            value = _scalar(raw)
            if key in FLAGS_BOOL:
                if value not in ("true", "yes", "1", "false", "no", "0"):
                    raise ValueError("Invalid QoS flag")
                value = value in ("yes", "1", "true")
            elif key in NUMBERS and path in (PROFILE, QUEUE):
                if not re.fullmatch("[0-9]{1,5}", value):
                    continue
                value = int(value)
            item[key] = value
        if any(key not in item for key in KEYS[path]):
            raise ValueError("Incomplete QoS row identity")
        identity = [row[".id"], row["serial-number"], path, selector, *[item[k] for k in KEYS[path]]]
        item[".id"] = "*" + hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:12].upper()
        items.append(item)
    return items


def _one(records, name):
    matches = [r for r in records if r.get("name") == name]
    return matches[0] if len(matches) == 1 else {}


def _usable(record):
    return bool(record and not any(record.get(k) for k in ("invalid", "disabled", "inactive", "dynamic")))


def _inventory(client, row):
    import openros_board_peer as peer
    peer._identity(client, row)
    chips = peer._collect(client, row, peer.CHIP)
    chip = _one(chips, row["switch-chip"])
    port = _one(peer._collect(client, row, peer.PORT), row["switch-port"])
    if (not chip or port.get("switch") != row["switch-chip"] or "cpu" in row["switch-port"].lower()):
        raise ValueError("Select a physical port on the specified switch chip")
    tables = {}
    for path in PATHS:
        try:
            tables[path] = _collect(client, row, path)
        except ValueError:
            tables[path] = []
    authorized = _one(tables[PORT], row["switch-port"])
    if not _usable(authorized):
        raise ValueError("Authorized port absent from RouterOS QoS inventory")
    # RouterOS QoS tables without a switch key cannot be attributed to one
    # chip on a multi-chip board. Only the verified port is editable there.
    selected_map = authorized.get("map")
    selected_manager = authorized.get("tx-manager")
    profiles = {authorized.get("profile")}
    if selected_map and _usable(_one(tables[MAP], selected_map)):
        profiles.update(r.get("profile") for p in (VLAN, IP) for r in tables[p]
                        if r.get("map") == selected_map and not r.get("disabled"))
    else:
        selected_map = None
    if not _usable(_one(tables[MANAGER], selected_manager)):
        selected_manager = None
    for path, records in tables.items():
        for item in records:
            scoped = (path == PORT and item is authorized or len(chips) == 1 and (
                path == PROFILE and item["name"] in profiles and _one(records, item["name"]) is item
                or path in (VLAN, IP) and item["map"] == selected_map
                or path == MANAGER and item["name"] == selected_manager
                or path == QUEUE and item["tx-manager"] == selected_manager))
            item["_scoped"] = bool(scoped and _usable(item))
            item["switch"] = row["switch-chip"] if len(chips) == 1 or item is authorized else ""
            item["authorized-port"] = row["switch-port"]
    # Classification order matters for overlapping VLAN/DSCP matches. Include
    # map order and membership in the binding even for uneditable entries.
    bound = [client.peer_fingerprint, chip["_selector"], chip.get("type"), len(chips), port["_selector"],
             {p: items if p in (VLAN, IP) else sorted(items, key=lambda r: r[".id"]) for p, items in tables.items()}]
    tables["_qos-state"] = hashlib.sha256(json.dumps(bound, sort_keys=True).encode()).hexdigest()
    tables["_qos-leaf"] = client.peer_fingerprint
    return tables


def refresh(row, data, fingerprint):
    if not row.get("switch-chip") or not row.get("switch-port"):
        return
    if not fingerprint:
        data["unavailable"].append("switch-qos")
        return
    # A separate bounded session keeps the standard board inventory within
    # its request cap. Pin the same validated certificate across both reads.
    peer = {**row, "certificate-fingerprint": fingerprint}
    try:
        with ros.Client(peer, bind_leaf=True) as client:
            tables = _inventory(client, row)
        if len(json.dumps(tables).encode()) > 2 << 20:
            raise ValueError("QoS snapshot too large")
        data.update(tables)
    except ValueError:
        data["unavailable"].append("switch-qos")
        return
    data["unavailable"].extend("qos/" + path.removeprefix(BASE) for path in PATHS if not tables[path])


def editable(row, path, item):
    return bool(path in PATHS and not row["disabled"] and item.get("_scoped")
                and item.get("switch") == row.get("switch-chip") and item.get("authorized-port") == row.get("switch-port")
                and row.get("allow-switch-settings") and row.get("allow-qos")
                and (path == PORT or row.get("allow-shared-qos")))


def _payload(tables, path, old, attrs):
    from openros_board_peer import _scalar
    allowed = {token.lstrip("?#") for token in SCHEMAS[path][1].split() if not token.startswith("!")}
    if not attrs or set(attrs) - allowed or set(attrs) - old.keys():
        raise ValueError("Select only writable properties present in the refreshed QoS row")
    payload = {}
    for key, value in attrs.items():
        if key in REFERENCES:
            if not _usable(_one(tables[REFERENCES[key]], value)):
                raise ValueError("Choose a unique enabled QoS reference from this board")
        elif key in NUMBERS:
            low, high = NUMBERS[key]
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f"Use {low}..{high} for {key}")
        elif key in FLAGS_BOOL:
            if type(value) is not bool:
                raise ValueError("Use a boolean QoS flag")
        elif key in ("trust-l2", "trust-l3") and value in TRUST:
            pass
        elif key == "schedule" and value in SCHEDULE:
            pass
        elif key == "queue-buffers" and isinstance(value, str) and re.fullmatch(r"auto|(?:[1-9][0-9]?|100)%", value):
            pass
        else:
            raise ValueError("Unsupported QoS property value")
        if value != old[key]:
            payload[key] = _scalar(value)
    if not payload:
        raise ValueError("Specify a QoS setting that differs from the current value")
    if "weight" in payload and attrs.get("schedule", old.get("schedule")) not in SCHEDULE[1:]:
        raise ValueError("Weight requires high or low priority group scheduling")
    return payload


def edit(row, data, path, old, attrs):
    import openros_board_peer as peer
    if (not editable(row, path, old) or not data.get("_qos-state") or not data.get("_qos-leaf")
            or not peer._fresh(data)):
        raise ValueError("Authorize the port and any shared QoS effects, then refresh the board")
    with ros.Client({**row, "certificate-fingerprint": data["_qos-leaf"]}, bind_leaf=True) as client:
        current = _inventory(client, row)
        matches = [r for r in current[path] if r[".id"] == old[".id"]]
        if (current["_qos-state"] != data["_qos-state"] or len(matches) != 1
                or matches[0] != old or not editable(row, path, matches[0])):
            raise ValueError("QoS state or switch binding changed. Refresh before editing")
        payload = _payload(current, path, old, attrs)
        peer._file(row).unlink(missing_ok=True)
        client.request("PATCH", PATHS[path] + "/" + old["_selector"], payload)
        after = _collect(client, row, path)
        # Verify the complete affected table within this session's existing
        # request budget. Never retry a write based on a mismatched readback.
        volatile = {"_scoped", "switch", "authorized-port", "running", "hw-offloaded", "hw-id",
                    "wred-actual", "ecn-actual"}
        def comparable(records):
            result = [{k: v for k, v in record.items() if k not in volatile} for record in records]
            return result if path in (VLAN, IP) else sorted(result, key=lambda r: r[".id"])
        expected = [{**record, **{k: attrs[k] for k in payload}} if record[".id"] == old[".id"] else record
                    for record in current[path]]
        if comparable(after) != comparable(expected):
            raise ValueError("QoS change sent but readback differs. Refresh before any retry")
    return {".id": old[".id"], "board": row["name"], "status": "applied, refresh required"}
