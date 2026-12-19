# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Manage an existing RouterOS v7 CAPsMAN over its published HTTPS REST API.

RouterOS continues to own its CAP connections and profiles. Refresh sends
fixed property lists only. Reprovisioning is an explicit, single-radio action.
No network requests occur on boot, configuration changes, or ordinary reads.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from pathlib import Path
import re
import time

import openros_provider as provider
import openros_routeros_rest as ros
from openros_dhcp import mac
from openros_network import atomic

BASE = "interface/wifi/capsman/routeros"
CAP, RADIO, RULE = (BASE + "/" + key for key in ("remote-cap", "radio", "provisioning"))
INTERFACE, STATION = BASE + "/interface", BASE + "/registration-table"
RUN = Path("/run/openros-capsman-routeros")
SINGLE = set()
SECRET_FIELDS = {BASE: {"password"}}
SCHEMAS = {
    BASE: (provider.EDIT + " refresh", "*name *identity family " + ros.FIELDS +
           " ?disabled ?allow-provision provision-radio-mac comment !status !last-refresh !caps !radios "
           "!rules !interfaces !stations !unavailable !dhcp-option-138"),
    CAP: ("", "!controller !identity !name !base-mac !state !address !board !serial !common-name !version "
          "!radios !uptime !connected-time !last-refresh !?stale"),
    RADIO: ("provision", "!controller !radio-mac !cap !interface !remote-cap-name !remote-cap-identity "
            "!remote-cap-serial !remote-cap-common-name !local !provisioned !eligible !last-refresh !?stale"),
    RULE: ("", "!controller !radio-mac !action !master-configuration !slave-configurations !supported-bands "
           "!identity-regexp !common-name-regexp !disabled !last-refresh !?stale"),
    INTERFACE: ("", "!controller !remote-cap-identity !radio-mac !name !mac-address !master-interface "
                "!configuration !ssid !?running !?bound !?dynamic !?disabled !station-count !last-refresh !?stale"),
    STATION: ("", "!controller !remote-cap-identity !radio-mac !interface !ssid !mac-address !uptime "
              "!last-activity !?authorized !signal !tx-signal !rx-signal !tx-rate !rx-rate !vlan-id !last-refresh !?stale"),
}
HINTS = {
    BASE: "Point to RouterOS v7 www-ssl. Choose wifi or wireless. Identity must match the target. "
          "Set a trusted CA certificate name or use system roots. A fingerprint adds a second check. "
          "Enable and refresh explicitly. DHCP option 138 is the controller IPv4 address in hex.",
    CAP: "Snapshot of CAPs managed by the configured RouterOS controller. Refresh on its controller row.",
    RADIO: "Provision recreates an interface on RouterOS and can disconnect clients. Select the permitted remote "
           "radio within five minutes of Refresh. Its controller must explicitly allow that radio MAC.",
    RULE: "Rules on the RouterOS controller. These rules are independent of OpenROS provisioning rules.",
    INTERFACE: "Managed master and slave interfaces linked to remote radios on this RouterOS controller.",
    STATION: "Controller-reported clients linked to managed interfaces. Refresh on the controller connection.",
}
DEFAULTS = {BASE: {**ros.DEFAULTS, "disabled": True, "family": "wifi", "allow-provision": False,
                   "provision-radio-mac": ""}}
PATHS = {
    "wifi": {CAP: "interface/wifi/capsman/remote-cap", RADIO: "interface/wifi/radio",
             RULE: "interface/wifi/provisioning", INTERFACE: "interface/wifi",
             STATION: "interface/wifi/registration-table"},
    "wireless": {CAP: "caps-man/remote-cap", RADIO: "caps-man/radio", RULE: "caps-man/provisioning",
                 INTERFACE: "caps-man/interface", STATION: "caps-man/registration-table"},
}
FIELDS = {
    CAP: ".id,identity,name,address,base-mac,board,serial,common-name,version,state,radios,uptime,connected-time",
    RADIO: ".id,radio-mac,local,interface,cap,remote-cap-name,remote-cap-identity,provisioned",
    RULE: ".id,radio-mac,action,master-configuration,slave-configurations,supported-bands,"
          "identity-regexp,common-name-regexp,disabled",
    INTERFACE: ".id,name,mac-address,radio-mac,master-interface,configuration,configuration.ssid,ssid,"
               "running,bound,dynamic,disabled",
    STATION: ".id,interface,ssid,mac-address,uptime,last-activity,authorized,signal,tx-signal,rx-signal,"
             "tx-rate,rx-rate,vlan-id",
}


def _validate(tables):
    if len(tables[BASE]) > 8:
        raise ValueError("Up to eight RouterOS controller connections are supported")
    for row in tables[BASE]:
        ros.validate(row)
        if row["family"] not in PATHS or not 1 <= len(row["identity"].encode()) <= 128:
            raise ValueError("Choose wifi or wireless and the expected RouterOS system identity")
        if row["provision-radio-mac"] or row["allow-provision"]:
            mac(row["provision-radio-mac"])


DB = provider.Database("capsman-routeros", SCHEMAS, DEFAULTS, SINGLE, _validate, secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def _cache(row):
    return RUN / (row[".id"][1:] + ".json")


def _snapshot(row):
    if row["disabled"]:
        return {}
    try:
        return json.loads(_cache(row).read_text())
    except FileNotFoundError:
        return {}


def _id(row, menu, ref):
    raw = "/".join((row[".id"], menu, ref)).encode()
    return "*" + hashlib.sha256(raw).hexdigest()[:12].upper()


def _identity(client, row):
    values = client.print("system/identity", "name")
    if len(values) != 1 or values[0].get("name") != row["identity"]:
        raise ValueError("Remote RouterOS system identity does not match the configured controller")


def _inventory(client, row, menu):
    response = client.print(PATHS[row["family"]][menu], FIELDS[menu])
    if len(response) > 512:
        raise ValueError("Remote CAPsMAN table exceeds 512 rows")
    records = []
    for item in response:
        remote = item.pop(".id", "")
        if not isinstance(remote, str) or remote and not re.fullmatch(r"\*[0-9A-Fa-f]{1,16}", remote):
            raise ValueError("RouterOS record has no usable ID")
        visible = {"controller": row["name"], "_remote": remote}
        for key, value in item.items():
            if isinstance(value, list) and all(isinstance(s, str) for s in value):
                value = ",".join(value)
            if not isinstance(value, (str, int, bool)) or len(str(value)) > 512 or not str(value).isprintable():
                raise ValueError("Unexpected value in RouterOS CAPsMAN data")
            if key in ("local", "disabled", "provisioned", "running", "bound", "dynamic", "authorized"):
                if str(value).lower() not in ("yes", "no", "true", "false", "0", "1"):
                    raise ValueError("Unexpected RouterOS boolean value")
                value = str(value).lower() in ("yes", "true", "1")
            visible[key] = value
        if menu == RADIO:
            visible["radio-mac"] = mac(str(visible.get("radio-mac", "")))
            visible["eligible"] = _allowed(row, visible)
        # Read-only registration rows can omit .id. A display identifier
        # derived here is never usable as a RouterOS command selector.
        ref = remote
        if menu == RADIO:
            ref = visible["radio-mac"]
        elif menu == STATION:
            visible["mac-address"] = mac(str(visible.get("mac-address", "")))
            ref = json.dumps([visible.get("interface"), visible["mac-address"]])
        elif menu == INTERFACE:
            ref = visible.get("name")
            if "configuration.ssid" in visible:
                visible["ssid"] = visible.pop("configuration.ssid")
        elif menu == CAP and not ref:
            ref = json.dumps([visible.get(k) for k in ("identity", "serial", "base-mac", "address")])
        if not isinstance(ref, str) or not ref:
            raise ValueError("Missing CAPsMAN record identity")
        visible[".id"] = _id(row, menu, ref)
        records.append(visible)
    if len({r[".id"] for r in records}) != len(records):
        raise ValueError("Duplicate remote CAPsMAN identifiers")
    return records


def _allowed(row, radio):
    return bool(row["allow-provision"] and radio.get("_remote") and radio.get("local") is False
                and radio["radio-mac"] == row["provision-radio-mac"].lower()
                and (radio.get("cap") or radio.get("remote-cap-name") or radio.get("remote-cap-identity")))


def linked_peer(peers, radio):
    """Resolve WiFi identity@address and legacy CAP names without prefix matching."""
    if not radio or radio.get("local") is not False:
        return {}
    reference = radio.get("cap") or radio.get("remote-cap-name")
    identity = radio.get("remote-cap-identity")
    if not reference and not identity:
        return {}
    found = []
    for peer in peers:
        name = peer.get("identity")
        if not name or identity and identity != name:
            continue
        aliases = {name, peer.get("name"), peer.get("_remote")}
        address = peer.get("address")
        if isinstance(address, str) and address:
            aliases.add(f"{name}@{address}")
            host, sep, port = address.rpartition("/")
            if sep and port.isdecimal() and host:
                aliases.add(f"{name}@{host}")
        if not reference or reference in aliases:
            found.append(peer)
    return found[0] if len(found) == 1 else {}


def _managed(client, row, data):
    """Join interface and station snapshots to controller-reported remote radios."""
    remote = []
    for radio in data[RADIO]:
        peer = linked_peer(data[CAP], radio)
        if not peer:
            continue
        radio["remote-cap-identity"] = peer["identity"]
        radio["remote-cap-serial"] = peer.get("serial", "")
        radio["remote-cap-common-name"] = peer.get("common-name", "")
        remote.append(radio)
    data["unavailable"] = []
    data[INTERFACE], data[STATION] = [], []
    try:
        interfaces = _inventory(client, row, INTERFACE)
    except ValueError:
        data["unavailable"].extend(["interface", "registration-table"])
        return
    by_name = {}

    def attach(item, radio):
        item.update({"remote-cap-identity": radio["remote-cap-identity"], "radio-mac": radio["radio-mac"]})
        data[INTERFACE].append(item)
        by_name[item["name"]] = item

    for item in interfaces:
        if item.get("master-interface") not in (None, "", "none"):
            continue
        matches = [r for r in remote if r.get("interface") == item["name"]]
        if len(matches) != 1:
            continue
        reported = str(item.get("radio-mac", "")).lower()
        if reported and reported != matches[0]["radio-mac"]:
            continue
        attach(item, matches[0])
    for item in interfaces:
        parent = by_name.get(item.get("master-interface"))
        if parent and parent.get("master-interface") in (None, "", "none"):
            attach(item, parent)
    if not by_name:
        if remote:
            data["unavailable"].append("interface-associations")
        return
    try:
        stations = _inventory(client, row, STATION)
    except ValueError:
        data["unavailable"].append("registration-table")
        return
    for item in data[INTERFACE]:
        item["station-count"] = 0
    for station in stations:
        interface = by_name.get(station.get("interface"))
        if not interface:
            continue
        interface["station-count"] += 1
        station.update({k: interface[k] for k in ("remote-cap-identity", "radio-mac")})
        data[STATION].append(station)


def _summary(row, data):
    record = DB.public(BASE, row)
    address = ipaddress.ip_address(row["address"])
    if address.version == 4:
        record["dhcp-option-138"] = "0x" + address.packed.hex().upper()
    age = time.monotonic() - data.get("time", -1000)
    record.update({"status": "disabled" if row["disabled"] else "not refreshed" if not data
                   else "stale" if age > 300 else "snapshot", "last-refresh": data.get("stamp", ""),
                   "caps": len(data.get(CAP, [])), "radios": len(data.get(RADIO, [])), "rules": len(data.get(RULE, [])),
                   "interfaces": len(data.get(INTERFACE, [])), "stations": len(data.get(STATION, [])),
                   "unavailable": ",".join(data.get("unavailable", []))})
    return record


def read(path):
    if path not in SCHEMAS:
        raise ValueError("Unknown RouterOS CAPsMAN menu")
    result = []
    with provider.locked(DB.name):
        for row in DB.load()[BASE]:
            data = _snapshot(row)
            if path == BASE:
                result.append(_summary(row, data))
            else:
                for item in data.get(path, []):
                    values = {k: v for k, v in item.items() if k != "_remote"}
                    values["stale"] = not 0 <= time.monotonic() - data["time"] <= 300
                    if path == RADIO and values["stale"]:
                        values["eligible"] = False
                    result.append({**values, "last-refresh": data["stamp"]})
    return result


def _refresh(row):
    if row["disabled"]:
        raise ValueError("Enable this RouterOS controller before refreshing")
    _cache(row).unlink(missing_ok=True)
    with ros.Client(row, bind_leaf=True) as client:
        _identity(client, row)
        data = {path: _inventory(client, row, path) for path in (CAP, RADIO, RULE)}
        _managed(client, row, data)
        data["leaf"] = client.peer_fingerprint
    data.update(time=time.monotonic(), stamp=time.strftime("%Y-%m-%d %H:%M:%S"))
    encoded = json.dumps(data, separators=(",", ":"))
    if len(encoded) > 2 << 20:
        raise ValueError("RouterOS CAPsMAN inventory exceeds 2 MiB")
    atomic(_cache(row), encoded)
    return _summary(row, data)


def _provision(rows, rid):
    selected = []
    for row in rows:
        snapshot = _snapshot(row)
        if 0 <= time.monotonic() - snapshot.get("time", -1000) <= 300 and snapshot.get("leaf"):
            selected.extend((row, radio, snapshot) for radio in snapshot[RADIO] if radio[".id"] == rid)
    if len(selected) != 1:
        raise ValueError("Refresh the selected controller and choose one remote radio")
    row, old, snapshot = selected[0]
    if not _allowed(row, old):
        raise ValueError("Permit this exact remote radio MAC in the RouterOS controller settings first")
    with ros.Client({**row, "certificate-fingerprint": snapshot["leaf"]}, bind_leaf=True) as client:
        _identity(client, row)
        fresh = next((r for r in _inventory(client, row, RADIO) if r[".id"] == rid), None)
        peer = linked_peer(_inventory(client, row, CAP), fresh)
        if peer:
            fresh["remote-cap-identity"] = peer["identity"]
            fresh["remote-cap-serial"] = peer.get("serial", "")
            fresh["remote-cap-common-name"] = peer.get("common-name", "")
        if not fresh or not _allowed(row, fresh) or any(
                old.get(k) != fresh.get(k) for k in ("_remote", "cap", "remote-cap-name", "remote-cap-identity",
                                                     "remote-cap-serial", "remote-cap-common-name", "interface")):
            raise ValueError("Remote radio assignment changed. Refresh before provisioning")
        # A timeout after the command is sent is ambiguous. Consume the
        # selection first so a second invocation needs a new inventory.
        _cache(row).unlink(missing_ok=True)
        client.request("POST", PATHS[row["family"]][RADIO] + "/provision", {"numbers": fresh["_remote"]})
    return {".id": rid, "controller": row["name"], "radio-mac": old["radio-mac"], "status": "requested"}


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported RouterOS CAPsMAN operation")
    if verb in ("refresh", "provision"):
        if set(attrs) != {".id"}:
            raise ValueError("Select one entry")
        with provider.locked(DB.name):
            rows = DB.load()[BASE]
            if path == RADIO:
                return _provision(rows, attrs[".id"])
            selected = next((r for r in rows if r[".id"] == attrs[".id"]), None)
            if not selected:
                raise ValueError("Unknown RouterOS controller")
            return _refresh(selected)

    def protect(updated, previous):
        if verb != "add":
            from openros_capsman_enrollment import protect_controller
            before = next((r for r in previous[BASE] if r[".id"] == attrs[".id"]), None)
            after = next((r for r in updated[BASE] if r[".id"] == attrs[".id"]), None)
            if verb == "set":
                ros.protect(before, after, attrs)
            if before:
                protect_controller(before, after)
            _cache(attrs).unlink(missing_ok=True)

    return DB.change(path, verb, attrs, apply=protect)


def boot():
    """Credentials persist, but external operations are always operator initiated."""
