# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bounded edits to existing physical RouterOS switch rules.

The switch owns its ACL and rule order. A write targets one existing remote
identifier, after re-reading the board, physical port and ordered ACL. No
rule is created, moved or removed. Only the board peer can initiate a refresh.
"""
from __future__ import annotations

import hashlib
import json
import re

import openros_routeros_rest as ros

BASE = "system/routerboard/peer/switch-rule"
REMOTE = "interface/ethernet/switch/rule"
PROFILE = "interface/ethernet/switch/qos/profile"
SCHEMAS = {
    BASE: ("set", "!board !serial-number !switch !ports !position !action !writable !?editable !last-refresh "
           "!comment !?dynamic !?invalid !?disabled !src-mac-address !dst-mac-address !mac-protocol "
           "!vlan-header !vlan-id !vlan-priority !src-address !dst-address !src-address6 !dst-address6 "
           "!protocol !src-port !dst-port !dscp !traffic-class !flow-label !packets !bytes !counter-status !internal-priority "
           "rate #new-vlan-priority new-qos-profile ?keep-qos-fields"),
}
HINTS = {
    BASE: "RouterOS ASIC rules for exactly the selected physical ingress port. Refresh the board first. "
          "Allow switch settings and switch rules. Only properties listed under Writable can change. "
          "Use bit/s or k, M or G for a positive rate. Profile changes also require Allow QoS.",
}
MATCH = ("switch ports src-mac-address dst-mac-address mac-protocol vlan-header vlan-id vlan-priority "
         "src-address dst-address protocol src-port dst-port dscp src-address6 dst-address6 traffic-class flow-label")
ACTIONS = ("copy-to-cpu redirect-to-cpu cpu-high-priority mirror mirror-ports set-new-dst-ports new-dst-ports "
           "new-qos-profile keep-qos-fields new-vlan-id new-vlan-priority new-vrf rate")
FIELDS = (".id " + MATCH + " " + ACTIONS + " disabled dynamic invalid comment internal-priority packets bytes").split()
UNSAFE = {"copy-to-cpu", "redirect-to-cpu", "cpu-high-priority", "mirror"}
FLAGS = UNSAFE | {"set-new-dst-ports", "keep-qos-fields", "disabled", "dynamic", "invalid"}
VISIBLE = {k.lstrip("!?#") for k in SCHEMAS[BASE][1].split()}
SELECTOR = re.compile(r"\*[a-fA-F0-9]{1,16}")
COUNTERS = {"packets", "bytes", "counter-status"}
WRITES = {"rate", "new-vlan-priority", "new-qos-profile", "keep-qos-fields"}


def _hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _one(records, name):
    matched = [item for item in records if item.get("name") == name]
    if len(matched) != 1:
        raise ValueError("Missing or ambiguous RouterOS hardware object")
    return matched[0]


def _bool(value):
    text = str(value).lower()
    if text not in ("yes", "true", "1", "no", "false", "0"):
        raise ValueError("Unexpected RouterOS switch rule flag")
    return text in ("yes", "true", "1")


def _normalized(raw):
    from openros_board_peer import _scalar, _rate
    target = {}
    for key, value in raw.items():
        if key in FLAGS:
            target[key] = _bool(value)
        elif key in ("packets", "bytes"):
            if re.fullmatch("[0-9]{1,20}", str(value)) and int(value) < 1 << 64:
                target[key] = str(int(value))
        elif key in ("ports", "new-dst-ports", "mirror-ports") and isinstance(value, list):
            if len(value) > 256:
                raise ValueError("Excessive switch port list")
            target[key] = ",".join(_scalar(part) for part in value)
        elif key == "rate":
            try:
                target[key] = _rate(value)
            except ValueError:
                target[key] = _scalar(value)
        elif key == "new-vlan-priority" and re.fullmatch("[0-7]", str(value)):
            target[key] = int(value)
        else:
            target[key] = _scalar(value)
    present = [field for field in ("packets", "bytes") if field in target]
    target["counter-status"] = "snapshot " + ",".join(present) if present else "not reported"
    return target


def _action(item):
    if any(item.get(k) for k in UNSAFE) or item.get("mirror-ports"):
        return "CPU or mirror"
    if item.get("new-vrf") or item.get("new-vlan-id"):
        return "VRF or VLAN rewrite"
    if "new-dst-ports" in item or item.get("set-new-dst-ports"):
        return "drop" if item.get("new-dst-ports") == "" else "destination override"
    parts = []
    if "rate" in item:
        parts.append("rate")
    if "new-vlan-priority" in item:
        parts.append("priority")
    if item.get("new-qos-profile"):
        parts.append("QoS")
    return " + ".join(parts) or "unchanged forwarding"


def _writable(item, row, single_chip):
    if (item.get("dynamic") is not False or item.get("disabled") is not False or item.get("invalid")
            or any(item.get(k) for k in UNSAFE) or item.get("mirror-ports")
            or item.get("new-vrf") or item.get("new-vlan-id")
            or item.get("set-new-dst-ports") or "new-dst-ports" in item):
        return []
    result = []
    if re.fullmatch("[1-9][0-9]{0,12}", item.get("rate", "")) and int(item["rate"]) <= 10**12:
        result.append("rate")
    if type(item.get("new-vlan-priority")) is int:
        result.append("new-vlan-priority")
    if (single_chip and row.get("allow-qos") and item.get("new-qos-profile")
            and item["new-qos-profile"] != "none"):
        result.append("new-qos-profile")
        if "keep-qos-fields" in item:
            result.append("keep-qos-fields")
    return result


def _hardware(client, row):
    import openros_board_peer as peer
    peer._identity(client, row)
    chips = peer._collect(client, row, peer.CHIP)
    chip = _one(chips, row["switch-chip"])
    name = row["switch-port"]
    if not name or "cpu" in name.lower() or name.lower() in ("all", "none"):
        raise ValueError("Select a physical Ethernet switch port")
    port = _one(peer._collect(client, row, peer.PORT), name)
    if port.get("switch") != chip["name"]:
        raise ValueError("The Ethernet port is not on the authorized switch")
    # The ASIC port list can also include hardware-offloaded bonds. Require
    # a separately identified Ethernet interface with a physical MAC.
    ethernet = _one(client.print("interface/ethernet", ".id,name,default-name,mac-address", ["name=" + name]), name)
    hardware = ethernet.get("mac-address")
    ref = ethernet.get(".id")
    if (not isinstance(ref, str) or not SELECTOR.fullmatch(ref) or not isinstance(hardware, str)
            or not re.fullmatch(r"(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}", hardware)
            or hardware == "00:00:00:00:00:00" or int(hardware[:2], 16) & 1):
        raise ValueError("The physical Ethernet identity is unavailable")
    return _hash([client.peer_fingerprint, row["serial-number"], len(chips), chip["name"],
                  chip["_selector"], chip.get("type"), port["_selector"], ethernet]), len(chips) == 1


def _inventory(client, row):
    hardware, single_chip = _hardware(client, row)
    rules = client.print(REMOTE, FIELDS)
    if len(rules) > 1024:
        raise ValueError("RouterOS switch ACL exceeds 1024 rows")
    ordered, shown, seen = [], [], set()
    for index, raw in enumerate(rules):
        selector = raw.get(".id")
        if not isinstance(selector, str) or not SELECTOR.fullmatch(selector) or selector in seen:
            raise ValueError("Missing or duplicate switch rule ID")
        seen.add(selector)
        # Preserve other ports' policy and the first-match order in the
        # comparison without exposing other ports' rules through this view.
        ordered.append(_hash({k: v for k, v in raw.items() if k not in COUNTERS}))
        if (raw.get("switch") != row["switch-chip"]
                or raw.get("ports") not in (row["switch-port"], [row["switch-port"]])):
            continue
        item = _normalized(raw)
        public = {key: value for key, value in item.items() if key in VISIBLE}
        public.update({".id": "*" + _hash([row[".id"], hardware, selector])[:12].upper(),
                       "_fixed": _hash({k: v for k, v in item.items() if k not in WRITES | COUNTERS}),
                       "_selector": selector, "position": index + 1, "action": _action(item),
                       "writable": ",".join(_writable(item, row, single_chip))})
        shown.append(public)
    return {BASE: shown, "_rule-hardware": hardware, "_rule-order": ordered,
            "_rule-leaf": client.peer_fingerprint}


def refresh(row, data, fingerprint):
    if not row.get("switch-chip") or not row.get("switch-port"):
        return
    if not fingerprint:
        data["unavailable"].append("switch-rule")
        return
    try:
        with ros.Client({**row, "certificate-fingerprint": fingerprint}, bind_leaf=True) as client:
            inventory = _inventory(client, row)
        if len(json.dumps(inventory).encode()) > 2 << 20:
            raise ValueError("The switch rule snapshot exceeds 2 MiB")
        data.update(inventory)
    except ValueError:
        data["unavailable"].append("switch-rule")


def editable(row, path, item):
    return bool(path == BASE and not row["disabled"] and row.get("allow-switch-settings")
                and row.get("allow-switch-rules") and item.get("writable")
                and row.get("switch-chip") == item.get("switch") and row.get("switch-port") == item.get("ports"))


def _profile(client, name):
    if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_. -]{0,62}", name) or name == "none":
        raise ValueError("Use an existing static QoS profile name")
    item = _one(client.print(PROFILE, ".id,name,disabled,inactive,dynamic", ["name=" + name]), name)
    if any(_bool(item.get(flag, False)) for flag in ("disabled", "inactive", "dynamic")):
        raise ValueError("Choose an active, static QoS profile on this switch")


def _changes(client, old, attrs):
    import openros_board_peer as peer
    updates = {}
    for key, value in attrs.items():
        if key not in WRITES:
            raise ValueError("Only the selected switch rule's existing actions can be changed")
        if key in old and type(value) == type(old[key]) and value == old[key]:
            continue
        if key == "rate":
            value = peer._rate(value)
            if int(value) <= 0:
                raise ValueError("An ingress rate must remain positive")
        if key == "new-vlan-priority" and (type(value) is not int or not 0 <= value <= 7):
            raise ValueError("VLAN priority must be 0–7")
        if key == "keep-qos-fields" and type(value) is not bool:
            raise ValueError("Use yes or no to preserve QoS fields")
        if value == old.get(key):
            continue
        if key not in old["writable"].split(","):
            raise ValueError("This switch rule does not permit an edit to " + key)
        updates[key] = value
    if not updates:
        raise ValueError("Choose a different setting on this switch rule")
    if set(updates) & {"new-qos-profile", "keep-qos-fields"}:
        _profile(client, updates.get("new-qos-profile", old["new-qos-profile"]))
    return updates


def edit(row, data, path, old, attrs):
    import openros_board_peer as peer
    if not editable(row, path, old) or not peer._fresh(data) or not data.get("_rule-leaf"):
        raise ValueError("Authorize this switch, port and switch rule operation, then refresh")
    with ros.Client({**row, "certificate-fingerprint": data["_rule-leaf"]}, bind_leaf=True) as client:
        current = _inventory(client, row)
        matches = [r for r in current[BASE] if r[".id"] == old[".id"]]
        if (len(matches) != 1 or not editable(row, path, matches[0])
                or current["_rule-hardware"] != data.get("_rule-hardware")
                or matches[0].get("_fixed") != old.get("_fixed")
                or current["_rule-order"] != data.get("_rule-order")):
            raise ValueError("Switch identity, ACL order or rule changed. Refresh and review the board")
        selected = matches[0]
        updates = _changes(client, selected, attrs)
        payload = {k: peer._scalar(v) for k, v in updates.items()}
        peer._file(row).unlink(missing_ok=True)
        client.request("PATCH", REMOTE + "/" + selected["_selector"], payload)
        after = _inventory(client, row)
        verified = [r for r in after[BASE] if r[".id"] == old[".id"]]
        index = selected["position"] - 1
        before_order, after_order = current["_rule-order"], after["_rule-order"]
        if (len(verified) != 1 or after["_rule-hardware"] != current["_rule-hardware"]
                or before_order[:index] != after_order[:index] or before_order[index+1:] != after_order[index+1:]
                or {k: v for k, v in verified[0].items() if k not in COUNTERS} !=
                   {k: updates.get(k, v) for k, v in selected.items() if k not in COUNTERS}):
            raise ValueError("Switch ACL write sent but readback differs. Inspect the switch before any retry")
    return {".id": old[".id"], "board": row["name"], "status": "applied, refresh required"}
