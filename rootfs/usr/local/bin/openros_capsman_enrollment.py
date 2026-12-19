# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Operator-driven enrollment of an actual RouterOS CAP into RouterOS CAPsMAN.

Both ends run RouterOS. Only their documented HTTPS management endpoints
are used here. RouterOS negotiates its own control connection and certificates.
There is no discovery scan, CAP impersonation or enrollment replay on boot.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
from pathlib import Path
import re
import secrets
import time

import openros_capsman_routeros as managers
import openros_dhcp as dhcp
import openros_network as network
import openros_provider as provider
import openros_routeros_rest as ros
import openros_storage as storage

BASE = managers.BASE + "/cap"
RUN = Path("/run/openros-capsman-enrollment")
SINGLE = set()
SECRET_FIELDS = {BASE: {"password"}}
SCHEMAS = {
    BASE: (provider.EDIT + " refresh onboard resume cancel stage enroll withdraw provision lock-manager unlock-manager",
           "*name *controller *identity *interface *radio-mac *master-configuration *controller-common-name "
           "certificate discovery discovery-network ?allow-enrollment ?allow-manager-lock "
           "controller-certificate-fingerprint ?disabled comment " + ros.FIELDS +
           " !status !phase !last-refresh !manager-enabled !cap-enabled !current-caps-man-identity "
           "!current-caps-man-address !requested-certificate !rule !manager-radio !manager-cap-identity "
           "!manager-cap-state !manager-cap-serial !manager-cap-common-name !peer-observed !discovery-status "
           "!cap-common-name !cap-certificate-fingerprint !manager-common-name !manager-certificate-fingerprint "
           "!certificate-status !?lock-to-caps-man !locked-caps-man-common-name !?lock-owned "
           "!onboarding !step !detail !next-action !attempts !updated-at !controller-interface "
           "!observed-configuration !?controller-running"),
}
HINTS = {
    BASE: "Use a separate RouterOS v7 CAP with wired management and one disabled, unassigned radio. "
          "Choose an existing RouterOS controller and its CAPsMAN certificate common name. "
          "Onboard stages and enrolls in one action with a verified controller certificate fingerprint. "
          "Resume rechecks interrupted work. Cancel stops observation only. For manual steps, refresh first. "
          "Stage creates a disabled exact-MAC manager rule. Enroll activates the rule "
          "and hands the selected radio to RouterOS. Withdraw stops this assignment. "
          "Provision can disconnect clients. Lock Manager requires independent confirmation of the CAPsMAN "
          "certificate SHA-256 fingerprint. Unlock applies only to a confirmed lock made by this enrollment.",
}
DEFAULTS = {BASE: {**ros.DEFAULTS, "disabled": True, "allow-enrollment": False, "certificate": "request",
                   "discovery": "address", "discovery-network": "", "owner-token": "", "phase": "idle",
                   "controller-key": "", "interface-id": ""}}
PRIVATE = {"owner-token", "phase", "controller-key", "interface-id", "lock-binding", "workflow-binding"}
PHASES = {"idle", "staging", "staged", "enrolling", "requested", "withdrawing", "withdrawn"}
RID = re.compile(r"\*[0-9a-fA-F]{1,16}")
PATHS = {
    "wifi": ("interface/wifi", "interface/wifi/cap", "interface/wifi/capsman", "interface/wifi/configuration"),
    "wireless": ("interface/wireless", "interface/wireless/cap", "caps-man/manager", "caps-man/configuration"),
}
CAP_FIELDS = ("enabled,certificate,lock-to-caps-man,caps-man-addresses,caps-man-names,caps-man-certificate-common-names,"
              "discovery-interfaces,locked-caps-man-common-name,requested-certificate,"
              "current-caps-man-address,current-caps-man-identity")
INTERFACE_FIELDS = ".id,name,mac-address,disabled,dynamic,master-interface"
MANAGER_FIELDS = "enabled,certificate,ca-certificate,generated-certificate,require-peer-certificate,upgrade-policy"
RULE_FIELDS = (".id,radio-mac,master-configuration,action,disabled,comment,identity-regexp,common-name-regexp,"
               "slave-configurations,ip-address-ranges,address-ranges,supported-bands,hw-supported-modes,supported-hw-caps")


def _identifier(value):
    if not isinstance(value, str) or not 1 <= len(value.encode()) <= 128 or not value.isprintable() or "," in value:
        raise ValueError("Expected one printable RouterOS identity, certificate, interface or profile name")


def _fingerprint(value):
    if isinstance(value, str) and re.fullmatch(r"(?:[A-Fa-f0-9]{64}|(?:[A-Fa-f0-9]{2}:){31}[A-Fa-f0-9]{2})", value):
        return value.lower().replace(":", "")
    return ""


def _validate(tables):
    rows = tables[BASE]
    if len(rows) > 64:
        raise ValueError("At most 64 RouterOS CAPs can be enrolled")
    for row in rows:
        ros.validate(row)
        provider.label(row["controller"])
        for field in ("identity", "interface", "master-configuration", "controller-common-name", "certificate"):
            _identifier(row[field])
        if row["certificate"] in ("none", "auto") or row["controller-common-name"] in ("none", "auto"):
            raise ValueError("Specify the exact manager common name and a CAP certificate name or request")
        pin = row.get("controller-certificate-fingerprint")
        if (row.get("allow-manager-lock") or pin) and not _fingerprint(pin):
            raise ValueError("Supply the SHA-256 fingerprint of the active CAPsMAN certificate to authorize locking")
        for key in ("lock-binding", "workflow-binding"):
            if row.get(key) and not re.fullmatch("[0-9a-f]{64}", row[key]):
                raise ValueError("Invalid CAP enrollment binding")
        if dhcp.mac(row["radio-mac"]) != row["radio-mac"]:
            raise ValueError("Use a normalized radio MAC")
        if row["discovery"] in ("dhcp", "dns"):
            net = ipaddress.IPv4Network(row["discovery-network"])
            if ipaddress.ip_address(row["address"]) not in net:
                raise ValueError("The CAP address must belong to the selected DHCP network")
        elif row["discovery"] != "address" or row["discovery-network"]:
            raise ValueError("Use address or specify dhcp or dns with a discovery network")
        if (row["phase"] not in PHASES or not re.fullmatch("[0-9a-f]{32}", row["owner-token"])
                or row["controller-key"] and not re.fullmatch("[0-9a-f]{64}", row["controller-key"])
                or row["interface-id"] and not RID.fullmatch(row["interface-id"])
                or row["phase"] != "idle" and not (row["interface-id"] and row["controller-key"])):
            raise ValueError("Invalid RouterOS enrollment state")
    for field in ("name", "radio-mac", "owner-token"):
        if len({row[field] for row in rows}) != len(rows):
            raise ValueError("Duplicate RouterOS CAP " + field)
    if len({ipaddress.ip_address(r["address"]) for r in rows}) != len(rows):
        raise ValueError("Only one radio per RouterOS CAP endpoint is supported")


# Journal fields are internal. They are deliberately absent from the public
# form, API, and export schema. They never hold a password or a remote command.
_INTERNAL = (SCHEMAS[BASE][1].replace("!phase", "phase")
             + " owner-token controller-key interface-id lock-binding workflow-binding")
DB = provider.Database("capsman-enrollment", {BASE: (SCHEMAS[BASE][0], _INTERNAL)},
                       DEFAULTS, SINGLE, _validate, secrets_map={BASE: PRIVATE | {"password"}})
validate_settings = DB.validate_settings


def _manager_key(manager):
    keys = (".id", "address", "identity", "family", "port", "tls-name", "ca-certificate", "certificate-fingerprint")
    return hashlib.sha256(json.dumps([manager[k] for k in keys]).encode()).hexdigest()


def _record(tables, row, phase, **attrs):
    row.update(phase=phase, **attrs)
    data = {"schema": 1, "tables": tables}
    DB.validate_settings(data)
    storage._write(DB.path, (json.dumps(data, sort_keys=True) + "\n").encode())


def _cache(row):
    return RUN / (row[".id"][1:] + ".json")


def _tag(row):
    return "OpenROS-CAP-" + row["owner-token"]


def _one(rows, description):
    if len(rows) != 1:
        raise ValueError("Expected one " + description)
    return rows[0]


def _text(value):
    if isinstance(value, list) and all(isinstance(i, str) for i in value):
        value = ",".join(value)
    if not isinstance(value, str) or len(value.encode()) > 512 or not value.isprintable():
        raise ValueError("Unexpected RouterOS property")
    return value


def _bool(value):
    if str(value).lower() in ("true", "yes", "1"):
        return True
    if str(value).lower() in ("false", "no", "0"):
        return False
    raise ValueError("Required RouterOS state unavailable")


def _rid(row):
    key = row.get(".id", "")
    if not isinstance(key, str) or not RID.fullmatch(key):
        raise ValueError("Missing RouterOS record identifier")
    return key


def _identity(client, row):
    system = _one(client.print("system/identity", "name"), "RouterOS identity")
    if system.get("name") != row["identity"]:
        raise ValueError("RouterOS system identity mismatch")


def _read_cap(client, row, family):
    interfaces, settings, _, _ = PATHS[family]
    fields = INTERFACE_FIELDS
    if family == "wifi":
        fields += ",radio-mac,configuration.manager"
    radios = client.print(interfaces, fields)
    radio = _one([r for r in radios if r.get("name") == row["interface"]], "selected CAP interface")
    if (dhcp.mac(_text(radio.get("radio-mac") or radio.get("mac-address", ""))) != row["radio-mac"]
            or _bool(radio.get("dynamic", False)) or radio.get("master-interface") not in (None, "", "none")
            or row["interface-id"] and _rid(radio) != row["interface-id"]):
        raise ValueError("CAP radio identity changed or the interface is virtual")
    if family == "wifi" and any(r is not radio and r.get("configuration.manager") in
                                ("capsman", "capsman-or-local") for r in radios):
        raise ValueError("Another WiFi interface already uses CAPsMAN on this CAP")
    fields = CAP_FIELDS + (",interfaces" if family == "wireless" else "")
    cap = _one(client.print(settings, fields), "RouterOS CAP settings record")
    return cap, radio


def _rule(client, row, family):
    """Never modify an existing operator rule or insert ahead of one."""
    rules = client.print(managers.PATHS[family][managers.RULE], RULE_FIELDS)
    ours, conflict = None, False
    for rule in rules:
        match = _text(rule.get("radio-mac", "")).lower()
        if rule.get("comment") == _tag(row):
            if (ours or match != row["radio-mac"] or rule.get("master-configuration") != row["master-configuration"]
                    or rule.get("action") != "create-dynamic-enabled"
                    or any(rule.get(k) for k in ("identity-regexp", "common-name-regexp", "slave-configurations",
                                                 "ip-address-ranges", "address-ranges", "supported-bands",
                                                 "hw-supported-modes", "supported-hw-caps"))):
                raise ValueError("The managed provisioning rule changed. Review it on RouterOS")
            _rid(rule)
            _bool(rule.get("disabled"))
            ours = rule
        elif match == row["radio-mac"] or (not ours and match in ("", "00:00:00:00:00:00")
                                           and not _bool(rule.get("disabled"))):
            conflict = True
    return ours, conflict


def _dns_discovery(config, server, network_row, options, target, address, client):
    if not config["dns"].get("allow-remote-requests") or network_row.get("no-dns"):
        return "LAN DNS is disabled"
    domain = network_row.get("domain", "")
    if 15 in options and (not domain or options[15][0] != dhcp.encoded(domain.encode())):
        return "custom option 15"
    hostname = "_capsman._tcp." + (domain or "lan").lower().rstrip(".")
    records = [r for r in config["dns-static"].values() if not r.get("disabled") and r["name"] == hostname]
    if len(records) != 1 or records[0]["address"] != address or records[0]["type"] != "A":
        return "expected one matching A record for " + hostname
    local = {str(ipaddress.IPv4Interface(value).ip) for nic, value in config["addresses"]
             if nic == server["interface"] and ":" not in value and ipaddress.IPv4Interface(value).ip in target}
    if 6 in options and not set(options[6][0].split(",")) <= local:
        return "DHCP resolver mismatch"
    dns = _one(client.print("ip/dns", "servers,dynamic-servers,use-doh-server"), "CAP resolver")
    resolvers = {s.strip() for key in ("servers", "dynamic-servers")
                 for s in _text(dns.get(key, "")).split(",") if s.strip()}
    if dns.get("use-doh-server") or not resolvers or not resolvers <= local:
        return "CAP resolver mismatch"
    return "DNS configured " + hostname


def _discovery(row, manager, client):
    if row["discovery"] == "address":
        return "explicit address"
    if ipaddress.ip_address(manager["address"]).version != 4:
        return "IPv4 required"
    # Use the OpenROS DHCP provider's effective option 138 on the matching
    # network. Existing DHCP policies are never replaced from this adapter.
    config = network.load()
    target = ipaddress.IPv4Network(row["discovery-network"])
    network_row = config.get("networks", {}).get(str(target))
    if not network_row:
        return "missing network"
    leases = [lease for lease in dhcp.lease_rows(config).values()
              if lease.get("active-address") == row["address"] and lease.get("status") == "bound"
              and not lease.get("disabled") and not lease.get("blocked")]
    if len(leases) != 1:
        return "no bound OpenROS lease"
    lease = leases[0]
    servers = [s for s in dhcp.public(config, "server").values()
               if s["running"] and s["name"] == lease["active-server"]]
    if len(servers) != 1:
        return "no active DHCP server"
    server = servers[0]
    first, last, _ = dhcp.span(config, server["interface"], server["address-pool"])
    networks = sorted((ipaddress.IPv4Network(net) for net in config["networks"]),
                      key=lambda net: -net.prefixlen)
    if next((net for net in networks if first in net and last in net), None) != target:
        return "DHCP network mismatch"
    options, gateway = dhcp.network_options(config, server, network_row)
    address = manager["address"]
    allowed = (address, dhcp.encoded(ipaddress.IPv4Address(address).packed))
    # Do not assume which matcher won for a running lease. Reject ambiguity
    # instead of promising the selected manager is the one advertised.
    dns = row["discovery"] == "dns"
    if dns and manager["family"] != "wifi":
        return "DNS requires WiFi CAPsMAN"
    if dns and 138 in options:
        return "option 138 also configured"
    if not dns and options.get(138, ("",))[0] not in allowed:
        return "option 138 mismatch"
    for override in (lease, *config["dhcp-matchers"].values()):
        if override.get("disabled") or override.get("server") not in ("all", server["name"]):
            continue
        bindings = dhcp.bindings(config, override, gateway)
        if dns and set(bindings) & {6, 15, 138}:
            return "ambiguous DHCP discovery override"
        option = bindings.get(138)
        if option and option[0] not in allowed:
            return "conflicting option 138"
    clients = client.print("ip/dhcp-client", "status,address")
    if not any(r.get("status") == "bound" and _text(r.get("address", "")).partition("/")[0] == row["address"]
               for r in clients):
        return "no bound CAP lease"
    if dns:
        return _dns_discovery(config, server, network_row, options, target, address, client)
    return "option 138 configured"


def _assignment(row, manager):
    values = {"caps-man-addresses": manager["address"] if row["discovery"] == "address" else "",
              "discovery-interfaces": "", "caps-man-names": manager["identity"],
              "caps-man-certificate-common-names": row["controller-common-name"], "certificate": row["certificate"]}
    if manager["family"] == "wireless":
        values["interfaces"] = row["interface"]
    return values


def _owner_matches(cap, row, manager):
    # RouterOS can replace the request placeholder with an issued certificate.
    for key, expected in _assignment(row, manager).items():
        current = _text(cap.get(key, ""))
        if (key == "certificate" and expected == "request" and current not in ("", "none")
                and current == cap.get("requested-certificate")):
            continue
        if current != expected and not (expected == "" and current == "none"):
            return False
    return True


def _peer(controller, manager, remote):
    """Correlate the selected radio with the manager-side CAP inventory."""
    if not remote or remote.get("local") is not False:
        return {}
    try:
        peers = managers._inventory(controller, manager, managers.CAP)
    except ValueError:
        # Additional status is optional for recovery. Do not infer a join.
        return {}
    peer = managers.linked_peer(peers, remote)
    if not peer:
        return {}
    return {k: peer.get(k, "") for k in ("_remote", "identity", "name", "state", "base-mac", "serial", "common-name")}


def _certificate(client, name):
    """Read only the selected certificate's public, stable metadata."""
    if name in (None, "", "none", "request", "auto"):
        return {}
    try:
        _identifier(name)
        cert = _named(client, "certificate", name, "name,common-name,fingerprint,expired,revoked", "certificate")
        return {"name": name, "common-name": _text(cert.get("common-name", "")),
                "fingerprint": _fingerprint(cert.get("fingerprint")),
                "unusable": _bool(cert.get("expired", False)) or _bool(cert.get("revoked", False))}
    except ValueError:
        # Missing optional metadata must not block emergency withdrawal.
        return {}


def _cert_state(row, manager, live):
    manager_cert, cap_cert, peer = live["manager-cert"], live["cap-cert"], live["peer"]
    observed_name = peer.get("common-name") if manager["family"] == "wifi" else peer.get("name")
    if not manager_cert:
        return "manager certificate unavailable"
    if manager_cert["unusable"] or cap_cert.get("unusable"):
        return "expired or revoked"
    if manager_cert["common-name"] != row["controller-common-name"]:
        return "manager common name mismatch"
    pin = _fingerprint(row.get("controller-certificate-fingerprint"))
    if pin and manager_cert["fingerprint"] != pin:
        return "manager fingerprint mismatch"
    if not cap_cert:
        return "CAP certificate pending" if row["certificate"] == "request" else "CAP certificate unavailable"
    if not observed_name:
        return "CAP peer certificate unavailable"
    if cap_cert["common-name"] != observed_name:
        return "CAP common name mismatch"
    if not cap_cert["fingerprint"] or not manager_cert["fingerprint"]:
        return "fingerprint unavailable"
    return "names match"


def _lock_binding(row, live):
    if not live["manager-cert"].get("fingerprint") or not live["cap-cert"].get("fingerprint"):
        return ""
    keys = (row["owner-token"], row["controller-key"], row["interface-id"], row["radio-mac"],
            live["manager-cert"]["fingerprint"], live["cap-cert"]["fingerprint"],
            live["peer"].get("serial", ""), live["peer"].get("identity", ""))
    return hashlib.sha256(json.dumps(keys).encode()).hexdigest()


def _scan(row, manager, ap, controller):
    family = manager["family"]
    _identity(ap, row)
    _identity(controller, manager)
    cap, radio = _read_cap(ap, row, family)
    manager_path = PATHS[family][2]
    settings = _one(controller.print(manager_path, MANAGER_FIELDS), "CAPsMAN settings record")
    manager_name = settings.get("certificate")
    if manager_name == "auto":
        manager_name = settings.get("generated-certificate")
    manager_cert = _certificate(controller, manager_name)
    cap_name = cap.get("requested-certificate") if row["certificate"] == "request" else row["certificate"]
    cap_cert = _certificate(ap, cap_name)
    rule, conflict = _rule(controller, row, family)
    matches = [r for r in managers._inventory(controller, manager, managers.RADIO)
               if r["radio-mac"] == row["radio-mac"]]
    remote = _one(matches, "selected manager radio") if matches else None
    peer = _peer(controller, manager, remote)
    serial = ""
    if peer.get("serial"):
        try:
            board = _one(ap.print("system/routerboard", "serial-number"), "CAP board")
            serial = _text(board.get("serial-number", ""))
        except ValueError:
            pass
    try:
        discovery = _discovery(row, manager, ap)
    except (ValueError, OSError, KeyError):
        # A DHCP failure must never prevent withdrawal of an existing assignment.
        discovery = "unavailable"
    return {"cap": cap, "radio": radio, "settings": settings, "rule": rule, "conflict": conflict,
            "remote": remote, "peer": peer, "discovery": discovery, "serial": serial,
            "manager-cert": manager_cert, "cap-cert": cap_cert,
            "ap-https-leaf": ap.peer_fingerprint, "controller-https-leaf": controller.peer_fingerprint}


def _public_scan(row, manager, live):
    cap, remote, rule = live["cap"], live["remote"], live["rule"]
    identity = _text(cap.get("current-caps-man-identity", ""))
    enabled = _bool(cap.get("enabled"))
    peer_id = _text(live["peer"].get("identity", ""))
    peer_state = _text(live["peer"].get("state", ""))
    peer_serial = _text(live["peer"].get("serial", ""))
    serial_match = bool(peer_serial and peer_serial == live["serial"])
    cert_state = _cert_state(row, manager, live)
    # The legacy CAP settings menu lacks the current manager identity on
    # some releases. Correlate hardware serial and issued CAP name instead.
    observed = (enabled and peer_id == row["identity"] and _owner_matches(cap, row, manager)
                and (not live["serial"] or serial_match)
                and (identity == manager["identity"] if manager["family"] == "wifi"
                     else peer_state.lower() == "run" and identity in ("", manager["identity"])
                     and serial_match and cert_state == "names match"))
    if identity and identity != manager["identity"]:
        status = "different controller"
    elif observed:
        status = "both peers observed"
    elif peer_id and peer_id != row["identity"]:
        status = "different CAP on manager"
    elif enabled and remote and remote.get("local") is False and _owner_matches(cap, row, manager):
        status = "radio observed on manager"
    elif enabled:
        status = "CAP enabled"
    else:
        status = "CAP disabled"
    lock = _bool(cap.get("lock-to-caps-man", False))
    locked_name = _text(cap.get("locked-caps-man-common-name", ""))
    return {"status": status, "cap-enabled": enabled, "manager-enabled": _bool(live["settings"].get("enabled")),
            "current-caps-man-identity": identity,
            "current-caps-man-address": _text(cap.get("current-caps-man-address", "")),
            "requested-certificate": _text(cap.get("requested-certificate", "")),
            "rule": "conflict" if live["conflict"] else "absent" if not rule else
                    "staged" if _bool(rule["disabled"]) else "enabled",
            "manager-radio": bool(remote and remote.get("local") is False), "discovery-status": live["discovery"],
            "manager-cap-identity": peer_id, "manager-cap-state": peer_state, "peer-observed": observed,
            "manager-cap-serial": peer_serial,
            "manager-cap-common-name": live["peer"].get("common-name" if manager["family"] == "wifi" else "name", ""),
            "cap-common-name": live["cap-cert"].get("common-name", ""),
            "cap-certificate-fingerprint": live["cap-cert"].get("fingerprint", ""),
            "manager-common-name": live["manager-cert"].get("common-name", ""),
            "manager-certificate-fingerprint": live["manager-cert"].get("fingerprint", ""),
            "certificate-status": cert_state, "lock-to-caps-man": lock,
            "locked-caps-man-common-name": locked_name,
            "lock-owned": bool(lock and locked_name == row["controller-common-name"] and row.get("lock-binding")
                               and row["lock-binding"] == _lock_binding(row, live)),
            "last-refresh": time.strftime("%Y-%m-%d %H:%M:%S")}


def _named(client, path, name, fields, description):
    rows = client.print(path, fields, ["name=" + name])
    return _one([r for r in rows if r.get("name") == name], description)


def _policy(row, manager, live, ap, controller):
    """No manager service, global trust, software or profile changes."""
    config = live["settings"]
    if not _bool(config.get("enabled")) or config.get("upgrade-policy") != "none":
        raise ValueError("Use a running CAPsMAN with upgrade-policy=none")
    if live["conflict"]:
        raise ValueError("Resolve the conflicting or higher-priority provisioning rule on RouterOS")
    selected, cap_cert = live["manager-cert"], live["cap-cert"]
    pin = _fingerprint(row.get("controller-certificate-fingerprint"))
    if (not selected or selected["unusable"] or selected["common-name"] != row["controller-common-name"]
            or pin and selected["fingerprint"] != pin):
        raise ValueError("The manager certificate is unavailable or differs from the expected identity")
    if row["certificate"] == "request" and not cap_cert:
        if _bool(config.get("require-peer-certificate")) or config.get("ca-certificate") in ("none", "", None):
            raise ValueError("Select an existing CAP certificate. The manager cannot issue a first certificate")
    elif not cap_cert or cap_cert["unusable"]:
        raise ValueError("The CAP certificate is unavailable, expired or revoked")
    profile = _named(controller, PATHS[manager["family"]][3], row["master-configuration"],
                     "name,disabled", "existing CAPsMAN configuration")
    if _bool(profile.get("disabled", False)):
        raise ValueError("The selected configuration is disabled")


def _unassigned(row, manager, live):
    cap, radio = live["cap"], live["radio"]
    if (live["remote"] or _bool(cap.get("enabled")) or not _bool(radio.get("disabled"))
            or radio.get("configuration.manager") not in ("local", "", None)
            or cap.get("current-caps-man-identity") or cap.get("current-caps-man-address")):
        raise ValueError("Use a disabled, unassigned CAP and a dedicated disabled physical radio")
    if cap.get("locked-caps-man-common-name") not in ("", None, "none", row["controller-common-name"]):
        raise ValueError("The CAP is locked to another manager")
    for key, expected in _assignment(row, manager).items():
        current = _text(cap.get(key, ""))
        if (key == "certificate" and expected == "request" and current == cap.get("requested-certificate")
                and row["phase"] != "idle"):
            continue
        if current not in ("", "none", expected):
            raise ValueError("Existing CAP settings differ. Resolve " + key + " on RouterOS first")
    if (live["discovery"] not in ("explicit address", "option 138 configured")
            and not live["discovery"].startswith("DNS configured ")):
        raise ValueError("Resolve CAP discovery before proceeding. " + live["discovery"])
    if live["rule"] and not _bool(live["rule"]["disabled"]):
        raise ValueError("The managed rule is already enabled")


def _switch(controller, row, family, rule, disabled):
    if _bool(rule["disabled"]) != disabled:
        path = managers.PATHS[family][managers.RULE] + "/" + _rid(rule)
        controller.request("PATCH", path, {"disabled": "true" if disabled else "false"})
    fresh, conflict = _rule(controller, row, family)
    if (not fresh or _rid(fresh) != _rid(rule) or _bool(fresh["disabled"]) != disabled
            or conflict and not disabled):
        raise ValueError("The tagged provisioning rule did not reach the expected state")


def _stage(tables, row, manager, live, controller):
    family = manager["family"]
    _record(tables, row, "staging", **{"controller-key": _manager_key(manager), "interface-id": _rid(live["radio"])})
    if not live["rule"]:
        controller.request("PUT", managers.PATHS[family][managers.RULE], {
            "radio-mac": row["radio-mac"].upper(), "master-configuration": row["master-configuration"],
            "action": "create-dynamic-enabled", "disabled": "true", "comment": _tag(row)})
    rule, conflict = _rule(controller, row, family)
    if not rule or conflict or not _bool(rule["disabled"]):
        raise ValueError("Could not confirm the disabled provisioning rule")
    _record(tables, row, "staged")
    return rule


def _enroll(tables, row, manager, live, ap, controller):
    family = manager["family"]
    interfaces, settings, _, _ = PATHS[family]
    if not live["rule"]:
        raise ValueError("Stage an exact-MAC rule first")
    # Persist intent before the first side effect. Never assume that a lost
    # response means the command failed or automatically repeat a write.
    _record(tables, row, "enrolling")
    _switch(controller, row, family, live["rule"], False)
    cap, radio = _read_cap(ap, row, family)
    if cap != live["cap"] or radio != live["radio"]:
        raise ValueError("The CAP changed while activating its rule")
    ap.request("POST", settings + "/set", {**_assignment(row, manager), "enabled": "yes"})
    cap, radio = _read_cap(ap, row, family)
    if not _bool(cap.get("enabled")) or not _owner_matches(cap, row, manager):
        raise ValueError("CAP settings could not be confirmed")
    if family == "wifi":
        if not _bool(radio.get("disabled")) or radio.get("configuration.manager") not in ("local", "", None):
            raise ValueError("The selected WiFi interface changed before handoff")
        ap.request("PATCH", interfaces + "/" + _rid(radio),
                   {"configuration.manager": "capsman", "disabled": "false"})
    # RouterOS negotiates asynchronously. Only a later refresh can show
    # whether the CAP and the manager actually see one another.
    _record(tables, row, "requested")


def _controlled(cap, row, manager):
    return (_owner_matches(cap, row, manager)
            and cap.get("current-caps-man-identity") in (None, "", manager["identity"]))


def _withdraw(tables, row, manager, live, ap, controller):
    family = manager["family"]
    interfaces, settings, _, _ = PATHS[family]
    cap, radio = live["cap"], live["radio"]
    # A staged rule has no authority over the AP. A failed enrollment can
    # have changed the rule, the CAP service, or both, before connectivity
    # was lost. Only undo settings we can still attribute to this request.
    if row["phase"] not in ("staging", "staged"):
        enabled = _bool(cap.get("enabled"))
        delegated = family == "wifi" and radio.get("configuration.manager") == "capsman"
        if (enabled or delegated) and not _controlled(cap, row, manager):
            raise ValueError("CAP ownership changed. Review both devices directly")
        if family == "wifi" and radio.get("configuration.manager") not in ("local", "", None, "capsman"):
            raise ValueError("WiFi management mode changed")
        _record(tables, row, "withdrawing")
        if delegated and not _bool(radio.get("disabled")):
            ap.request("PATCH", interfaces + "/" + _rid(radio), {"disabled": "true"})
        if enabled:
            ap.request("POST", settings + "/set", {"enabled": "no"})
        if enabled or delegated:
            stopped, selected = _read_cap(ap, row, family)
            if _bool(stopped.get("enabled")):
                raise ValueError("The CAP service is still running")
            if delegated:
                if selected.get("configuration.manager") != "capsman" or not _bool(selected.get("disabled")):
                    raise ValueError("Cannot confirm that the selected delegated radio stopped")
                ap.request("PATCH", interfaces + "/" + _rid(selected),
                           {"configuration.manager": "local", "disabled": "true"})
    if live["rule"]:
        fresh, _ = _rule(controller, row, family)
        if not fresh or _rid(fresh) != _rid(live["rule"]):
            raise ValueError("The assignment rule changed during withdrawal")
        _switch(controller, row, family, fresh, True)
    elif live["conflict"] and row["phase"] != "staging":
        raise ValueError("A conflicting rule replaced the managed rule. Review the manager directly")
    row.pop("lock-binding", None)
    row.pop("workflow-binding", None)
    _record(tables, row, "withdrawn")


def _manager_lock(tables, row, manager, live, ap, enable):
    """Change only the native CAP lock. Never alter its explicit CN allowlist."""
    view = _public_scan(row, manager, live)
    if (not row.get("allow-manager-lock") or not row.get("controller-certificate-fingerprint")
            or not view["peer-observed"] or view["certificate-status"] != "names match"
            or view["rule"] != "enabled" or not managers._allowed(manager, live["remote"])
            or "lock-to-caps-man" not in live["cap"]):
        raise ValueError("Authorize manager locking and verify the active assignment, peers and certificate identities")
    if view["manager-cap-serial"] and view["manager-cap-serial"] != live["serial"]:
        raise ValueError("Confirm the CAP serial number from both endpoints")
    if manager["family"] == "wifi":
        if live["radio"].get("configuration.manager") != "capsman":
            raise ValueError("The selected WiFi radio is no longer delegated")
        try:
            current = ipaddress.ip_address(view["current-caps-man-address"])
        except ValueError:
            raise ValueError("The CAP must report a specific manager IP address") from None
        if current != ipaddress.ip_address(manager["address"]):
            raise ValueError("The CAP is connected to a different manager address")
    elif row["discovery"] != "address":
        raise ValueError("Legacy locking requires an explicit manager address")
    if enable:
        if view["lock-to-caps-man"] or view["locked-caps-man-common-name"] not in ("", "none"):
            raise ValueError("An existing lock cannot be adopted or replaced")
    elif not view["lock-owned"]:
        raise ValueError("An unlock requires the exact confirmed lock created by this enrollment")
    cap, radio = _read_cap(ap, row, manager["family"])
    if cap != live["cap"] or radio != live["radio"]:
        raise ValueError("CAP state changed before locking. Refresh and inspect it")
    ap.request("POST", PATHS[manager["family"]][1] + "/set", {"lock-to-caps-man": "yes" if enable else "no"})
    # A lost reply or incomplete readback never grants ownership. An operator
    # with wired access must reconcile an ambiguous lock on the CAP itself.
    after, _ = _read_cap(ap, row, manager["family"])
    if (not _controlled(after, row, manager) or _bool(after.get("lock-to-caps-man")) != enable
            or enable and after.get("locked-caps-man-common-name") != row["controller-common-name"]):
        raise ValueError("CAP lock change sent but not confirmed. Inspect the device directly")
    if enable:
        row["lock-binding"] = _lock_binding(row, live)
    else:
        row.pop("lock-binding", None)
    _record(tables, row, "requested")


def _provision(row, manager, live, controller):
    remote, cap, rule = live["remote"], live["cap"], live["rule"]
    if (not remote or not managers._allowed(manager, remote)
            or live["peer"].get("identity") != row["identity"]
            or not rule or _bool(rule["disabled"]) or not _bool(cap.get("enabled"))
            or not _controlled(cap, row, manager)
            or manager["family"] == "wifi" and live["radio"].get("configuration.manager") != "capsman"):
        raise ValueError("The enrolled radio and enabled rule must be visible on the selected controller")
    controller.request("POST", managers.PATHS[manager["family"]][managers.RADIO] + "/provision",
                       {"numbers": remote["_remote"]})


def _snapshot(row):
    if row["disabled"]:
        return {}
    try:
        return json.loads(_cache(row).read_text())
    except FileNotFoundError:
        return {}


def _fresh(data):
    return 0 <= time.monotonic() - data.get("time", -1000) <= 300


def _summary(row, data):
    import openros_capsman_onboard as onboard
    public = {**DB.public(BASE, row), "phase": row["phase"], **onboard.public(row)}
    if row["disabled"]:
        return {**public, "status": "disabled"}
    if not data:
        return {**public, "status": public.get("onboarding", "refresh required")}
    public.update(data["view"])
    if not _fresh(data):
        public["status"] = "stale"
    return public


def read(path):
    if path != BASE:
        raise ValueError("Unknown CAP enrollment menu")
    with provider.locked(DB.name):
        return [_summary(row, _snapshot(row)) for row in DB.load()[BASE]]


def _observe(row, manager, live):
    signature = hashlib.sha256(json.dumps(live, sort_keys=True).encode()).hexdigest()
    return {"time": time.monotonic(), "manager": _manager_key(manager), "phase": row["phase"],
            "signature": signature, "view": _public_scan(row, manager, live)}


def _operate(tables, row, manager, verb):
    import openros_capsman_onboard as onboard
    if verb in ("onboard", "resume", "stage", "enroll", "provision", "lock-manager", "unlock-manager"):
        from openros_capsman_ap import guard_cap
        guard_cap(row["address"])
    if row["disabled"] or manager["disabled"]:
        raise ValueError("Enable the CAP connection and the RouterOS controller connection first")
    if (ipaddress.ip_address(row["address"]) == ipaddress.ip_address(manager["address"])
            or row["identity"] == manager["identity"]):
        raise ValueError("Choose two distinct RouterOS devices with different identities")
    _identifier(manager["identity"])
    key = _manager_key(manager)
    if row["controller-key"] and key != row["controller-key"]:
        raise ValueError("The original controller connection is required")
    if verb in ("onboard", "resume"):
        return onboard.start(tables, row, manager, verb)
    old = _snapshot(row)
    if verb != "refresh":
        if (not row["allow-enrollment"] or not manager["allow-provision"]
                or manager["provision-radio-mac"].lower() != row["radio-mac"]):
            raise ValueError("Authorize enrollment and permit this exact radio MAC on the controller connection")
        if not _fresh(old) or old["manager"] != key or old["phase"] != row["phase"]:
            raise ValueError("Refresh this CAP enrollment within five minutes before an action")
        valid = {"stage": ("idle", "staging", "staged", "withdrawn"), "enroll": ("staged",),
                 "withdraw": ("staging", "staged", "enrolling", "requested", "withdrawing"),
                 "provision": ("requested",), "lock-manager": ("requested",), "unlock-manager": ("requested",)}
        if row["phase"] not in valid[verb]:
            raise ValueError("Cannot " + verb + " from phase " + row["phase"])
        onboard.invalidate(row)
    _cache(row).unlink(missing_ok=True)
    with ros.Client(row, bind_leaf=True) as ap, ros.Client(manager, bind_leaf=True) as controller:
        live = _scan(row, manager, ap, controller)
        observation = _observe(row, manager, live)
        if verb == "refresh":
            network.atomic(_cache(row), json.dumps(observation))
            return _summary(row, observation)
        if observation["signature"] != old["signature"]:
            raise ValueError("CAP or controller state changed. Refresh before continuing")
        if verb != "withdraw":
            _policy(row, manager, live, ap, controller)
        if verb in ("stage", "enroll"):
            _unassigned(row, manager, live)
        managers._cache(manager).unlink(missing_ok=True)
        if verb == "stage":
            _stage(tables, row, manager, live, controller)
        elif verb == "enroll":
            _enroll(tables, row, manager, live, ap, controller)
        elif verb == "withdraw":
            _withdraw(tables, row, manager, live, ap, controller)
        elif verb in ("lock-manager", "unlock-manager"):
            _manager_lock(tables, row, manager, live, ap, verb == "lock-manager")
        else:
            _provision(row, manager, live, controller)
    return {".id": row[".id"], "name": row["name"], "phase": row["phase"],
            "status": "provision requested" if verb == "provision" else "refresh required"}


def protect_controller(before, after):
    """Called with the controller lock held, always before our own lock."""
    import openros_capsman_onboard as onboard
    with provider.locked(DB.name):
        for row in DB.load()[BASE]:
            if row["controller"] != before["name"]:
                continue
            if row["phase"] not in ("idle", "withdrawn") and (
                    not after or after["name"] != before["name"] or _manager_key(after) != row["controller-key"]):
                raise ValueError("Withdraw the CAP enrollment before changing its controller endpoint")
            _cache(row).unlink(missing_ok=True)
            onboard.invalidate(row)


def change(path, verb, attrs):
    if path != BASE or verb not in SCHEMAS[BASE][0].split() or set(attrs) & PRIVATE:
        raise ValueError("Unsupported CAP enrollment change")
    if verb not in provider.EDIT.split():
        if set(attrs) != {".id"}:
            raise ValueError("Select a single CAP enrollment")
        with provider.locked(managers.DB.name), provider.locked(DB.name):
            tables = DB.load()
            row = _one([r for r in tables[BASE] if r[".id"] == attrs[".id"]], "configured RouterOS CAP")
            if verb == "cancel":
                from openros_capsman_onboard import cancel
                return cancel(row)
            manager = _one([r for r in managers.DB.load()[managers.BASE]
                            if r["name"] == row["controller"]], "matching RouterOS controller")
            return _operate(tables, row, manager, verb)

    def prepare(_path, values):
        if "radio-mac" in values:
            values["radio-mac"] = dhcp.mac(_text(values["radio-mac"]))
        if verb == "add":
            values["owner-token"] = secrets.token_hex(16)

    def protect(updated, previous):
        if verb == "add":
            return
        before = next((r for r in previous[BASE] if r[".id"] == attrs[".id"]), None)
        after = next((r for r in updated[BASE] if r[".id"] == attrs[".id"]), None)
        if before and after:
            ros.protect(before, after, attrs)
            locked = ("controller", "address", "port", "identity", "interface", "radio-mac",
                      "master-configuration", "controller-common-name", "certificate", "discovery", "discovery-network")
            if before["phase"] != "idle" and any(before[k] != after[k] for k in locked):
                raise ValueError("Withdraw and remove the old enrollment before repurposing it")
        if before and not after and before["phase"] not in ("idle", "withdrawn"):
            raise ValueError("Withdraw this assignment before removing its local record")
        from openros_capsman_onboard import invalidate
        invalidate(attrs)
        _cache(attrs).unlink(missing_ok=True)

    return DB.change(path, verb, attrs, prepare=prepare, apply=protect)


def boot():
    """Never contact either RouterOS endpoint during boot or restore."""
