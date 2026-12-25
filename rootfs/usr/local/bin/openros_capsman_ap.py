# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Direct, operator-initiated RouterOS AP registration over verified HTTPS.

An AP owner authorizes one physical interface by placing the record's random
registration comment on it. OpenROS binds the TLS leaf and the radio ID before
provisioning. There is no vendor CAPsMAN control traffic, discovery listener,
background job, certificate override or fallback to a different radio.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import re
import secrets
import time

import openros_capsman_enrollment as enrollment
import openros_provider as provider
import openros_routeros_rest as ros
import openros_storage as storage
import openros_wifi as wifi
from openros_capsman_enrollment import _bool, _identifier, _identity, _one, _rid, _text
from openros_dhcp import mac
from openros_network import atomic


BASE = "interface/wifi/capsman/routeros/ap"
STATIONS = BASE + "/registration-table"
RUN = Path("/run/openros-capsman-ap")
SINGLE = set()
SECRET_FIELDS = {BASE: {"password"}}
SCHEMAS = {
    BASE: (provider.EDIT + " refresh enroll stage provision withdraw discard",
           "*name *identity *interface *radio-mac *configuration family " + ros.FIELDS +
           " ?allow-provision ?allow-passphrase-transfer ?disabled comment "
           "!registration-comment !phase !status !last-refresh !board-name !version !country !running "
           "!radio-disabled !current-ssid !current-frequency !stations !assigned !peer-fingerprint "
           "!template-status !target-ssid !target-frequency !target-authentication !target-isolation "
           "!security-profile"),
    STATIONS: ("", "!ap !interface !mac-address !ssid !signal !uptime !last-activity !tx-rate !rx-rate "
               "!authorized !last-refresh !stale"),
}
HINTS = {
    BASE: "Direct HTTPS management of one dedicated RouterOS radio. Set the displayed registration comment "
          "on that disabled radio from the AP. Refresh before each action. Enroll binds the AP certificate "
          "and radio. Stage stops the AP and copies the template and key. Provision enables it. "
          "Withdraw stops it and replaces the transferred key. Discard forgets a disabled record only. "
          "Use wired access. CAP mode must be off.",
    STATIONS: "Associated stations on directly managed RouterOS access points. Refresh the corresponding AP.",
}
_INTERNAL = {"token": "", "integrity-key": "", "phase": "idle", "leaf": "", "interface-id": "",
             "security-id": "", "template-digest": "", "settings-digest": ""}
DEFAULTS = {BASE: {**ros.DEFAULTS, "family": "wifi", "disabled": True, "allow-provision": False,
                   "allow-passphrase-transfer": False, **_INTERNAL}}
PHASES = {"idle", "registered", "staging", "staged", "activating", "provisioned", "withdrawing", "withdrawn"}
PATHS = {"wifi": "interface/wifi", "wireless": "interface/wireless"}
LEGACY_SECURITY = "interface/wireless/security-profiles"
COMMON = ".id,name,comment,mac-address,dynamic,disabled,running,master-interface"
FIELDS = {
    "wifi": COMMON + ",radio-mac,configuration,configuration.manager,configuration.country,configuration.mode,"
            "configuration.ssid,configuration.hide-ssid,configuration.max-clients,configuration.dtim-period,"
            "channel,channel.frequency,channel.width,security,security.authentication-types,security.encryption,"
            "security.group-encryption,security.management-protection,security.disable-pmkid,security.wps,"
            "security.group-key-update,security.multi-passphrase-group,datapath.client-isolation",
    "wireless": COMMON + ",mode,ssid,hide-ssid,country,frequency,frequency-mode,channel-width,max-station-count,"
                "default-forwarding,security-profile,wps-mode",
}
SECURITY_FIELDS = (".id,name,mode,authentication-types,group-ciphers,unicast-ciphers,"
                   "management-protection,group-key-update")


def _validate(tables):
    rows = tables[BASE]
    if len(rows) > 64:
        raise ValueError("At most 64 directly registered RouterOS radios are supported")
    for row in rows:
        ros.validate(row)
        _identifier(row["identity"])
        _identifier(row["interface"])
        provider.label(row["configuration"])
        if row["family"] not in PATHS or mac(row["radio-mac"]) != row["radio-mac"]:
            raise ValueError("Choose wifi or wireless and the unicast physical radio MAC")
        if (row["phase"] not in PHASES or not re.fullmatch("[a-f0-9]{32}", row["token"])
                or not re.fullmatch("[a-f0-9]{64}", row["integrity-key"])
                or any(row[k] and not re.fullmatch("[a-f0-9]{64}", row[k])
                       for k in ("leaf", "template-digest", "settings-digest"))
                or any(row[k] and not enrollment.RID.fullmatch(row[k]) for k in ("interface-id", "security-id"))
                or row["phase"] not in ("idle", "withdrawn") and not (row["leaf"] and row["interface-id"])
                or row["phase"] in ("staged", "activating", "provisioned") and not
                   (row["template-digest"] and row["settings-digest"]
                    and (row["family"] == "wifi" or row["security-id"]))):
            raise ValueError("Invalid direct AP registration state")
        pin = row["certificate-fingerprint"].replace(":", "").lower()
        if row["leaf"] and pin and not hmac.compare_digest(pin, row["leaf"]):
            raise ValueError("Registered AP fingerprint differs from the configured pin")
    for field in ("token", "radio-mac"):
        if len({r[field] for r in rows}) != len(rows):
            raise ValueError("Duplicate direct AP " + field)
    if len({(ipaddress.ip_address(r["address"]), r["interface"]) for r in rows}) != len(rows):
        raise ValueError("Only one assignment per RouterOS interface is permitted")


DB = provider.Database("capsman-ap", {BASE: (SCHEMAS[BASE][0], SCHEMAS[BASE][1].replace("!phase", "phase")
                                            + " " + " ".join(_INTERNAL.keys() - {"phase"}))},
                       DEFAULTS, SINGLE, _validate, secrets_map={BASE: set(_INTERNAL) | {"password"}})
validate_settings = DB.validate_settings


def _save(tables, row, phase, **fields):
    row.update(phase=phase, **fields)
    data = {"schema": 1, "tables": tables}
    DB.validate_settings(data)
    storage._write(DB.path, (json.dumps(data, sort_keys=True) + "\n").encode())


def _active(row):
    return row["phase"] not in ("idle", "withdrawn")


def guard_cap(address):
    """Caller holds the CAP enrollment lock, then takes the direct AP lock."""
    with provider.locked(DB.name):
        if any(_active(r) and ipaddress.ip_address(r["address"]) == ipaddress.ip_address(address)
               for r in DB.load()[BASE]):
            raise ValueError("Withdraw the direct AP registration before enabling CAP mode")


def _marker(row):
    return "OpenROS-AP-" + row["token"]


def _security_name(row):
    # The name is independent of the public registration marker. Only this
    # interface may use the profile. Ownership also requires its original ID.
    tag = hmac.digest(bytes.fromhex(row["integrity-key"]), b"wireless profile", "sha256")
    return "OpenROS-" + tag.hex()[:20]


def _digest(row, value):
    # Never publish a reusable hash of a network passphrase.
    return hmac.new(bytes.fromhex(row["integrity-key"]), json.dumps(value, sort_keys=True).encode(),
                    hashlib.sha256).hexdigest()


def _yes(flag):
    return "yes" if flag else "no"


def _template(row):
    with wifi._locked() as data:
        config, channel, security, datapath = wifi._profiles(data, row)
        if config.get("mode") == "station":
            raise ValueError("Choose a configuration with mode=ap for an access point")
        wifi.ready(data, config, channel, security)
        if any(item.get("disabled") for item in (config, channel, security, datapath)):
            raise ValueError("Enable all referenced template profiles")
        if config.get("rate") or datapath.get("bridge") or "beacon-interval" in config:
            raise ValueError("Direct AP templates omit bridge, rates and custom beacon intervals")
        if (wifi._extra(data, config) or wifi.profiles.additional(data, security)
                or security.keys() & wifi.profiles.SECURITY_KEYS or config.get("multicast-enhance")):
            raise ValueError("An OpenROS-specific AP extension cannot be applied by the RouterOS AP template")
        if not security.get("passphrase") or config.keys() & {"tx-power", "antenna-gain", "load-balancing-group"} or "mtu" in datapath:
            raise ValueError("A direct AP template needs a passphrase, and cannot set transmit power, MTU or load balancing")
        _, protection = wifi._auth(security)
        frequency = str(channel["frequency"])
        auth = security.get("authentication-types", "wpa2-psk")
        isolate = datapath.get("client-isolation", False)
        interval = str(security.get("group-key-update", 3600)) + "s"
        radio = {"disabled": "true"}
        profile = {}
        if row["family"] == "wifi":
            if config.get("max-clients", 0) > 1000:
                raise ValueError("RouterOS WiFi supports up to 1000 clients")
            radio.update({
                "configuration.mode": "ap", "configuration.ssid": config["ssid"],
                "configuration.hide-ssid": _yes(config.get("hide-ssid", False)),
                "configuration.max-clients": str(config.get("max-clients", 1000)),
                "configuration.dtim-period": str(config.get("dtim-period", 2)),
                "channel.frequency": frequency, "channel.width": "20mhz",
                "datapath.client-isolation": _yes(isolate), "security.authentication-types": auth,
                "security.passphrase": security["passphrase"], "security.encryption": "ccmp",
                "security.group-encryption": "ccmp", "security.management-protection": protection,
                "security.group-key-update": interval, "security.wps": "disable",
                "security.disable-pmkid": _yes(security.get("disable-pmkid", False)),
            })
        else:
            if auth != "wpa2-psk" or protection != "disabled" or security.get("disable-pmkid") or "dtim-period" in config:
                raise ValueError("Legacy wireless supports WPA2-PSK without PMF, PMKID changes or custom DTIM")
            profile = {"mode": "dynamic-keys", "authentication-types": auth, "unicast-ciphers": "aes-ccm",
                       "group-ciphers": "aes-ccm", "management-protection": "disabled",
                       "group-key-update": interval, "wpa2-pre-shared-key": security["passphrase"]}
            radio.update({"mode": "ap-bridge", "ssid": config["ssid"], "frequency": frequency,
                          "hide-ssid": _yes(config.get("hide-ssid", False)), "channel-width": "20mhz",
                          "max-station-count": str(config.get("max-clients", 2007)),
                          "default-forwarding": _yes(not isolate), "wps-mode": "disabled",
                          "security-profile": _security_name(row)})
        return {"radio": radio, "profile": profile, "target-ssid": config["ssid"],
                "target-authentication": auth, "target-frequency": frequency, "target-isolation": isolate}


def _radio(client, row):
    family = row["family"]
    path = PATHS[family]
    radios = client.print(path, FIELDS[family])
    selected = _one([r for r in radios if r.get("name") == row["interface"]], "selected RouterOS interface")
    rid = _rid(selected)
    if (row["interface-id"] and row["interface-id"] != rid
            or mac(_text(selected.get("radio-mac") or selected.get("mac-address", ""))) != row["radio-mac"]
            or _bool(selected.get("dynamic", False)) or selected.get("master-interface") not in (None, "", "none")
            or any(r.get("master-interface") in (rid, row["interface"]) for r in radios)):
        raise ValueError("Select one dedicated physical radio without virtual children")
    if any(r is not selected and r.get("comment") == _marker(row) for r in radios):
        raise ValueError("The registration comment must identify one radio only")
    profile = {}
    if family == "wifi":
        if (selected.get("configuration.manager") not in ("", None, "local")
                or any(selected.get(k) not in (None, "", "none")
                       for k in ("configuration", "channel", "security", "security.multi-passphrase-group"))):
            raise ValueError("Select a locally controlled radio without inherited configuration, channel or security")
    else:
        name = _security_name(row)
        profiles = client.print(LEGACY_SECURITY, SECURITY_FIELDS, ["name=" + name])
        if profiles:
            profile = _one(profiles, "managed wireless security profile")
            if profile.get("name") != name or not row["security-id"] or _rid(profile) != row["security-id"]:
                raise ValueError("Unknown wireless profile ownership. Review the AP directly")
        elif row["security-id"]:
            raise ValueError("The dedicated wireless security profile disappeared")
        if any(r is not selected and r.get("security-profile") == name for r in radios):
            raise ValueError("A second radio references this dedicated security profile")
        if selected.get("security-profile") not in ("default", None, "", name):
            raise ValueError("The wireless interface has a separate operator security profile")
    return selected, profile


def _inspect(client, row):
    _identity(client, row)
    path = PATHS[row["family"]]
    cap = _one(client.print(path + "/cap", "enabled"), "CAP service")
    if _bool(cap.get("enabled")):
        raise ValueError("This AP is in CAP mode. Direct management requires independent local radios")
    radio, profile = _radio(client, row)
    resource = _one(client.print("system/resource", "version,board-name"), "RouterOS resource record")
    if not _text(resource.get("version", "")).startswith("7."):
        raise ValueError("Direct AP enrollment requires RouterOS v7")
    return {"radio": radio, "profile": profile, "resource": resource, "leaf": client.peer_fingerprint}


def _country(radio):
    return _text(radio.get("configuration.country") or radio.get("country", ""))


def _authorized(row, live):
    if live["radio"].get("comment") != _marker(row):
        raise ValueError("Set this registration comment on the selected AP radio before proceeding")


def _regulatory(radio):
    country = _country(radio)
    if (re.sub("[^a-z]", "", country.lower()) in ("", "none", "nocountryset", "superchannel", "unset")
            or radio.get("frequency-mode", "regulatory-domain") != "regulatory-domain"):
        raise ValueError("Configure the AP's correct country and regulatory domain locally first")


def _station_rows(client, row):
    response = client.print(PATHS[row["family"]] + "/registration-table",
                            "interface,mac-address,ssid,signal,signal-strength,uptime,last-activity,tx-rate,rx-rate,authorized",
                            ["interface=" + row["interface"]])
    stations = []
    for record in response:
        if record.get("interface") != row["interface"]:
            continue
        hardware = mac(_text(record.get("mac-address", "")))
        item = {".id": wifi._id(row[".id"], hardware), "ap": row["name"], "interface": row["interface"],
                "mac-address": hardware}
        if "signal-strength" in record:
            record["signal"] = record["signal-strength"]
        for key in ("ssid", "signal", "uptime", "last-activity", "tx-rate", "rx-rate"):
            if key in record:
                value = record[key]
                item[key] = _text(str(value) if isinstance(value, int) else value)[:128]
        if "authorized" in record:
            item["authorized"] = _bool(record["authorized"])
        stations.append(item)
        if len(stations) > 256:
            raise ValueError("Station inventory exceeds 256 records on this AP")
    return stations


def _setting(value):
    return _text(str(value) if isinstance(value, int) else value)


def _settings_digest(row, radio, profile):
    stable = {k: v for k, v in radio.items() if k not in ("running", "disabled")}
    return _digest(row, [stable, profile])


def _matches(received, desired):
    # Only public properties are requested from RouterOS. It can serialize
    # lists in either order, booleans as strings, and intervals in larger units.
    from openros_dhcp import interval
    for key, value in desired.items():
        if key in ("disabled", "security.passphrase", "wpa2-pre-shared-key"):
            continue
        actual = received.get(key)
        if actual is None:
            return False
        if key.endswith("authentication-types"):
            if sorted(_text(actual).split(",")) != sorted(value.split(",")):
                return False
        elif key.endswith("group-key-update"):
            if interval(_setting(actual)) != interval(value):
                return False
        elif key in ("configuration.hide-ssid", "hide-ssid", "datapath.client-isolation",
                     "default-forwarding", "security.disable-pmkid"):
            if _bool(actual) != _bool(value):
                return False
        elif _setting(actual) != value:
            return False
    return True


def _confirm(client, row, template, disabled):
    radio, profile = _radio(client, row)
    _authorized(row, {"radio": radio})
    if (_bool(radio.get("disabled")) != disabled or not _matches(radio, template["radio"])
            or not _matches(profile, template["profile"])):
        raise ValueError("RouterOS did not confirm the intended radio settings. Inspect the AP before withdrawal")
    return _settings_digest(row, radio, profile)


def _patch(client, row, payload):
    client.request("PATCH", PATHS[row["family"]] + "/" + row["interface-id"], payload)


def _legacy_profile(client, tables, row, payload):
    if row["security-id"]:
        client.request("PATCH", LEGACY_SECURITY + "/" + row["security-id"], payload)
        return
    name = _security_name(row)
    response = client.request("PUT", LEGACY_SECURITY, {"name": name, **payload})
    if not isinstance(response, dict) or response.get("name") != name:
        raise ValueError("The RouterOS security profile creation could not be confirmed")
    _save(tables, row, "staging", **{"security-id": _rid(response)})


def _stage(client, tables, row, live, template):
    radio, profile = live["radio"], live["profile"]
    _regulatory(radio)
    if row["settings-digest"] and row["settings-digest"] != _settings_digest(row, radio, profile):
        raise ValueError("AP configuration changed outside this assignment. Review and withdraw it first")
    enabled = not _bool(radio.get("disabled"))
    if enabled and row["phase"] != "provisioned":
        raise ValueError("Disable the dedicated radio before staging")
    _save(tables, row, "staging")
    if enabled:
        _patch(client, row, {"disabled": "true"})
        radio, profile = _radio(client, row)
        if not _bool(radio.get("disabled")) or _settings_digest(row, radio, profile) != row["settings-digest"]:
            raise ValueError("The radio did not stop with the expected assignment")
    if row["family"] == "wireless":
        _legacy_profile(client, tables, row, template["profile"])
    _patch(client, row, template["radio"])
    digest = _confirm(client, row, template, True)
    _save(tables, row, "staged", **{"template-digest": _digest(row, template), "settings-digest": digest})


def _activate(client, tables, row, live, template):
    radio, profile = live["radio"], live["profile"]
    _regulatory(radio)
    if (not _bool(radio.get("disabled")) or _digest(row, template) != row["template-digest"]
            or _settings_digest(row, radio, profile) != row["settings-digest"]
            or not _matches(radio, template["radio"]) or not _matches(profile, template["profile"])):
        raise ValueError("The staged template or radio settings changed. Inspect the AP before proceeding")
    _save(tables, row, "activating")
    # Secret settings are never read. Bind the selected PSK again just
    # before activation, so a separately edited password cannot be used.
    activate = {"disabled": "false"}
    if row["family"] == "wireless":
        _legacy_profile(client, tables, row, {"wpa2-pre-shared-key": template["profile"]["wpa2-pre-shared-key"]})
    else:
        activate["security.passphrase"] = template["radio"]["security.passphrase"]
    _patch(client, row, activate)
    digest = _confirm(client, row, template, False)
    _save(tables, row, "provisioned", **{"settings-digest": digest})


def _withdraw(client, tables, row, live):
    if row["phase"] != "registered":
        _save(tables, row, "withdrawing")
        if not _bool(live["radio"].get("disabled")):
            _patch(client, row, {"disabled": "true"})
        radio, _ = _radio(client, row)
        _authorized(row, {"radio": radio})
        if not _bool(radio.get("disabled")):
            raise ValueError("The remote radio is still enabled")
        # Leave the AP disabled. Replace the transferred PSK with a random
        # discarded one instead of exposing an open network on a later enable.
        replacement = secrets.token_urlsafe(32)
        if row["family"] == "wifi":
            _patch(client, row, {"security.passphrase": replacement})
        elif row["security-id"]:
            client.request("PATCH", LEGACY_SECURITY + "/" + row["security-id"],
                           {"wpa2-pre-shared-key": replacement})
    _save(tables, row, "withdrawn", **{"token": secrets.token_hex(16), "leaf": "", "interface-id": "",
                                       "template-digest": "", "settings-digest": ""})


def _cache(row):
    return RUN / (row[".id"][1:] + ".json")


def _snapshot(row):
    if row["disabled"]:
        return {}
    try:
        return json.loads(_cache(row).read_text())
    except FileNotFoundError:
        return {}


def _fresh(snapshot):
    return 0 <= time.monotonic() - snapshot.get("time", -1000) <= 300


def _summary(row, snapshot):
    result = DB.public(BASE, row)
    result.update({"phase": row["phase"], "registration-comment": _marker(row),
                   "peer-fingerprint": row["leaf"], "security-profile": _security_name(row) if row["security-id"] else "",
                   "status": "disabled" if row["disabled"] else "refresh required"})
    if snapshot:
        result.update(snapshot["view"])
        if not _fresh(snapshot):
            result["status"] = "stale"
    return result


def _refresh(client, row, live):
    radio = live["radio"]
    assigned = radio.get("comment") == _marker(row)
    disabled = _bool(radio.get("disabled"))
    running = _bool(radio.get("running", False))
    status = ("registration comment required" if not assigned else "ready for enrollment" if not _active(row)
              else "disabled radio" if disabled else "running" if running else "enabled")
    if assigned and row["settings-digest"] and row["settings-digest"] != _settings_digest(row, radio, live["profile"]):
        status = "radio settings changed"
    view = {"status": status, "country": _country(radio), "running": running, "radio-disabled": disabled,
            "assigned": assigned, "peer-fingerprint": live["leaf"], "version": _text(live["resource"]["version"]),
            "board-name": _text(live["resource"].get("board-name", "")),
            "current-ssid": _text(radio.get("configuration.ssid", radio.get("ssid", ""))),
            "current-frequency": _setting(radio.get("channel.frequency", radio.get("frequency", ""))),
            "last-refresh": time.strftime("%Y-%m-%d %H:%M:%S")}
    template_digest = ""
    try:
        template = _template(row)
        template_digest = _digest(row, template)
        view.update({k: v for k, v in template.items() if k.startswith("target-")})
        view["template-status"] = ("ready" if not row["template-digest"] else
                                   "same" if template_digest == row["template-digest"] else "changed")
    except (OSError, ValueError):
        view["template-status"] = "missing, disabled or incompatible"
    stations = []
    if assigned and _active(row) and not disabled:
        try:
            stations = _station_rows(client, row)
            view["stations"] = len(stations)
        except ValueError:
            view["stations"] = "unavailable"
    snapshot = {"view": view, "stations": stations, "phase": row["phase"], "time": time.monotonic(),
                "observed": _digest(row, live), "template": template_digest}
    atomic(_cache(row), json.dumps(snapshot, separators=(",", ":")))
    return _summary(row, snapshot)


def read(path):
    if path not in SCHEMAS:
        raise ValueError("Unknown direct AP menu")
    result = []
    with provider.locked(DB.name):
        for row in DB.load()[BASE]:
            snapshot = _snapshot(row)
            if path == BASE:
                result.append(_summary(row, snapshot))
            elif snapshot:
                result.extend({**item, "last-refresh": snapshot["view"]["last-refresh"], "stale": not _fresh(snapshot)}
                              for item in snapshot["stations"])
    return result


def _operate(tables, row, verb):
    if row["disabled"]:
        raise ValueError("Enable the direct AP connection first")
    snapshot = _snapshot(row)
    if verb != "refresh":
        if not _fresh(snapshot) or snapshot["phase"] != row["phase"]:
            raise ValueError("Refresh the direct AP within five minutes before each action")
        phases = {"enroll": ("idle", "withdrawn"), "stage": ("registered", "staged", "provisioned"),
                  "provision": ("staged",), "withdraw": ("registered", "staging", "staged", "activating",
                                                        "provisioned", "withdrawing")}
        if row["phase"] not in phases[verb]:
            raise ValueError("Cannot " + verb + " from phase " + row["phase"])
        if verb not in ("enroll", "withdraw") and not row["allow-passphrase-transfer"]:
            raise ValueError("Explicitly permit transfer of the selected WiFi passphrase")
        remote_write = verb in ("stage", "provision") or verb == "withdraw" and row["phase"] != "registered"
        if remote_write and not row["allow-provision"]:
            raise ValueError("Permit changes to this selected radio first")
        for other in enrollment.DB.load()[enrollment.BASE]:
            if (other["phase"] not in ("idle", "withdrawn")
                    and ipaddress.ip_address(other["address"]) == ipaddress.ip_address(row["address"])):
                raise ValueError("This device is assigned through a RouterOS manager")
    _cache(row).unlink(missing_ok=True)
    target = dict(row)
    if row["leaf"]:
        target["certificate-fingerprint"] = row["leaf"]
    with ros.Client(target, bind_leaf=True) as client:
        live = _inspect(client, row)
        if verb == "refresh":
            return _refresh(client, row, live)
        _authorized(row, live)
        if _digest(row, live) != snapshot["observed"]:
            raise ValueError("The selected radio changed. Refresh before continuing")
        if verb == "enroll":
            if not _bool(live["radio"].get("disabled")) or _bool(live["radio"].get("running", False)):
                raise ValueError("Authorize a disabled and stopped physical radio")
            _save(tables, row, "registered", **{"interface-id": _rid(live["radio"]), "leaf": live["leaf"]})
        elif verb == "withdraw":
            _withdraw(client, tables, row, live)
        else:
            template = _template(row)
            if snapshot["template"] != _digest(row, template):
                raise ValueError("The local WiFi template changed. Refresh this AP before applying it")
            if verb == "stage":
                _stage(client, tables, row, live, template)
            else:
                _activate(client, tables, row, live, template)
    return {".id": row[".id"], "name": row["name"], "phase": row["phase"], "status": "refresh required"}


def change(path, verb, attrs):
    if path != BASE or verb not in SCHEMAS[BASE][0].split() or set(attrs) & _INTERNAL.keys():
        raise ValueError("Unsupported direct AP action")
    if verb != "discard" and verb not in provider.EDIT.split():
        if set(attrs) != {".id"}:
            raise ValueError("Select a single direct AP")
        with provider.locked(enrollment.DB.name), provider.locked(DB.name):
            tables = DB.load()
            row = _one([r for r in tables[BASE] if r[".id"] == attrs[".id"]], "direct AP registration")
            return _operate(tables, row, verb)

    def prepare(_path, values):
        if "radio-mac" in values:
            values["radio-mac"] = mac(_text(values["radio-mac"]))
        if verb == "add":
            values.update({"token": secrets.token_hex(16), "integrity-key": secrets.token_hex(32)})

    def protect(updated, previous):
        if verb == "add":
            return
        before = next((r for r in previous[BASE] if r[".id"] == attrs[".id"]), None)
        after = next((r for r in updated[BASE] if r[".id"] == attrs[".id"]), None)
        if before and after:
            ros.protect(before, after, attrs)
            locked = ("address", "port", "identity", "family", "interface", "radio-mac",
                      "tls-name", "ca-certificate", "certificate-fingerprint")
            if _active(before) and any(before[k] != after[k] for k in locked):
                raise ValueError("Withdraw the direct AP before changing its identity or trust settings")
            if before["security-id"] and any(before[k] != after[k] for k in locked[:6]):
                raise ValueError("Create a new record for a different wireless interface")
        if before and not after:
            if verb == "discard":
                if not before["disabled"] or before["allow-provision"] or before["allow-passphrase-transfer"]:
                    raise ValueError("Disable this AP connection and revoke both authorizations before discarding")
            elif _active(before):
                raise ValueError("Withdraw this direct AP before deleting it")
        _cache(attrs).unlink(missing_ok=True)

    return DB.change(path, "remove" if verb == "discard" else verb, attrs, prepare=prepare, apply=protect)


def boot():
    """AP registration has no boot-time network side effects."""
