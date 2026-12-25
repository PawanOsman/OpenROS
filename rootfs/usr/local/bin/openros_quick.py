# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Apply an owned radio and optional LAN/WAN preset in a single transaction.

Never adopt pre-existing profiles, bridge ports or CAP assignments. The saved
ownership record points to normal WiFi objects, so boot needs no special replay.
"""
from contextlib import nullcontext
from copy import deepcopy
import fcntl
import hashlib
import ipaddress as ip
from pathlib import Path
import re
import secrets
import socket

import openros_capsman as cm
import openros_lte as lte
import openros_provider as provider
import openros_quick_network as gateway
import openros_switching as switching
import openros_wifi as wifi
import openros_wifi_ports as ports

HOME = "quick-set/home-ap"
ROOT = gateway.ROOT
DUAL = "quick-set/home-ap-dual"
LTE_AP = "quick-set/lte-ap"
LTE_DUAL = "quick-set/lte-ap-dual"
MESH = "quick-set/home-mesh"
LTE_MESH = "quick-set/lte-mesh"
WIGIG = "quick-set/w60g"
MESHES = {MESH, LTE_MESH}
CELLULAR = {LTE_AP, LTE_DUAL, LTE_MESH}
DUALS = {DUAL, LTE_DUAL}
GUESTS = {HOME, DUAL, LTE_AP, LTE_DUAL}
WISP = "quick-set/wisp-ap"
PTP_AP = "quick-set/ptp-bridge-ap"
PTP_CPE = "quick-set/ptp-bridge-cpe"
CPE = "quick-set/cpe"
CAP = "quick-set/cap"
CLIENTS = {CPE, PTP_CPE, WIGIG, *MESHES}
APS = {HOME, DUAL, WISP, PTP_AP, LTE_AP, LTE_DUAL}
COMMON = "?enabled interface network-name passphrase !mac-address !status !running"
CLIENT = COMMON + " security"
AP = (CLIENT + " bridge #bridge-cost #frequency band channel-width #extension-frequency country "
      "?hide-ssid ?multicast-enhance #beacon-interval #dtim-period rate steering interworking " + wifi.INLINE)
SECONDARY = (" secondary-interface #secondary-frequency secondary-band secondary-channel-width "
             "#secondary-extension-frequency !secondary-mac-address")
AP_OPTIONS = ("beacon-interval", "dtim-period", "rate", "steering", "interworking")
SEC_OPTIONS = tuple(k.lstrip("?#") for k in wifi.INLINE.split())
MODEM = (" lte-interface apn ?add-default-route #default-route-distance "
        "?accept-charges ?reconnect !wifi-running !lte-running !lte-status !current-operator !ip-address "
        "!access-technology !data-class !rssi !rsrp !rsrq !sinr !rscp !ec-no !ec-io !nr-rsrp !nr-rsrq "
        "!nr-sinr !signal-age !session-uptime")
CELL = " ?client-isolation #max-clients" + MODEM
MESH_FIELDS = COMMON + " #frequency country !mode band !wireless-protocol !security"
SCHEMAS = {
    ROOT: ("set", "?enabled mode bridge name servers !interfaces !default-route !uptime !mac-address"),
    HOME: ("set", AP + " ?client-isolation #max-clients"),
    DUAL: ("set", AP + SECONDARY + " ?client-isolation #max-clients"),
    LTE_AP: ("set", AP + CELL),
    LTE_DUAL: ("set", AP + SECONDARY + CELL),
    MESH: ("set", MESH_FIELDS),
    LTE_MESH: ("set", MESH_FIELDS + MODEM),
    WIGIG: ("set", "?enabled interface mode #frequency #mtu country ssid passphrase remote-mac !mac-address !status "
            "!connected-to !running !security !wireless-protocol"),
    WISP: ("set", AP + " #max-clients !client-isolation mode"),
    PTP_AP: ("set", AP + " remote-mac !wireless-protocol"),
    PTP_CPE: ("set", CLIENT + " bridge remote-mac #frequency country !wireless-protocol"),
    CPE: ("set", CLIENT + " remote-mac #frequency country mode"),
    CAP: ("set", "?enabled interfaces capsman-addresses #port router-identity !cap-identity peer-certificate certificate "
          "?allow-provision bridge !mac-address !public-certificate !fingerprint !status !running-radios"),
}
for _path in SCHEMAS:
    _verb, _spec = SCHEMAS[_path]
    if _path in APS | CLIENTS:
        _spec += " chains tx-chains"
    if _path in DUALS:
        _spec += " secondary-chains secondary-tx-chains"
    if _path in (CPE, MESH, LTE_MESH, WIGIG):
        _spec += " bridge"
    if _path in APS:
        _spec += " !wireless-protocol !encryption" if _path != PTP_AP else " !encryption"
        if _path != PTP_AP:
            _spec += " #vlan-id"
        _spec += " ?use-access-list-acl allowed-stations" if _path != PTP_AP else " !use-access-list-acl"
    if _path in GUESTS:
        _spec += (" guest-network guest-bridge guest-passphrase #guest-max-clients "
                  "!guest-interfaces !guest-running")
    SCHEMAS[_path] = (_verb, _spec + " " + gateway.fields(_path))
SINGLE = set(SCHEMAS)
SECRET_FIELDS = {path: {"passphrase"} for path in APS | CLIENTS}
for _path in GUESTS:
    SECRET_FIELDS[_path].add("guest-passphrase")
_HOW = ("Set enabled=yes with a dedicated radio, network name and a fresh passphrase. "
        "Choose security wpa2-psk or wpa3-psk. "
        "Set enabled=no alone to stop the preset and remove its generated profiles. ")
_METERED = ("Choose a dedicated MBIM modem under LTE Settings first. Supply LTE Interface and a literal APN. "
            "Set enabled=yes and accept-charges=yes to start a billable session. After reboot WiFi stays active. "
            "Set reconnect=yes with fresh consent and APN to reconnect LTE. Disable removes only this preset.")
HINTS = {
    ROOT: "Edit Name or Servers directly. To configure a new gateway, use enabled=yes, mode=router, a LAN "
          "address, dedicated LAN ports and WAN port. Choose wan-mode=existing, dhcp or static. "
          "Set enabled=no alone to remove the preset. Existing administration policy is preserved.",
    MESH: "Dedicated 802.11s mesh point with SAE. Supply interface, network-name, passphrase and a legal "
          "2.4 or 5 GHz frequency in MHz. Disable with enabled=no.",
    LTE_MESH: "Dedicated SAE mesh point. Set interface, frequency, network-name and passphrase. " + _METERED,
    WIGIG: "Dedicated 802.11ad radio. Choose mode ap or station, ssid, passphrase and a supported frequency "
           "of 58320, 60480 or 62640 MHz. Station mode can pin one remote-mac. Uses WPA2-PSK with GCMP.",
    HOME: _HOW + "Select a managed bridge and a supported frequency in MHz.",
    DUAL: _HOW + "Choose separate 2.4 GHz and 5 GHz radios in that order. Both join the same bridge.",
    LTE_AP: "One AP on a managed bridge. " + _METERED,
    LTE_DUAL: "Select separate 2.4 and 5 GHz radios in that order on a managed bridge. " + _METERED,
    WISP: _HOW + "One isolated AP. Choose mode router and a WAN port for routed access or mode bridge for layer 2.",
    PTP_AP: _HOW + "Use a managed bridge, frequency and one peer MAC. Requires Linux 4-address support.",
    PTP_CPE: _HOW + "Supply a managed bridge and pin the partner AP BSSID. Requires Linux 4-address support.",
    CPE: _HOW + "Station uplink with optional BSSID pin. Router mode uses WiFi as WAN. "
         "Bridge mode needs a pinned four-address peer.",
    CAP: "Select up to four dedicated radios. Set certificate=auto while disabled, exchange public pins, "
         "then enable against an OpenROS manager. Allow Provision requires explicit consent. "
         "To attach wired LAN ports, choose an existing managed bridge matching the controller datapath.",
}
for _path in SCHEMAS:
    if _path != ROOT:
        HINTS[_path] += " Specify LAN ports as a comma-separated list of unused physical Ethernet devices."
    if _path not in gateway.BRIDGED:
        HINTS[_path] += " DHCP, NAT and WAN filtering are explicit options. A new LAN bridge gets a generated name."
    if _path in APS and _path != PTP_AP:
        HINTS[_path] += " Use Access List ACL requires permitted station MACs separated by commas."
        HINTS[_path] += " VLAN ID needs an existing filtering bridge whose default PVID is zero or that same VLAN."
    if _path in APS:
        HINTS[_path] += (" Set a primary frequency in MHz and choose 20mhz, 40mhz or 80mhz. "
                         "Wider channels require a supported 5 GHz block. Select 5ghz-ac for VHT. "
                         "Extension Frequency pins the adjacent channel in the same pair.")
    if _path in DUALS:
        HINTS[_path] += " Secondary Frequency, Secondary Channel Width and Secondary Chains apply to the second radio."
    if _path in APS | CLIENTS:
        HINTS[_path] += ports.CHAIN_HINT
    if _path in GUESTS:
        HINTS[_path] += (" Guest Network needs an independent WPA2 passphrase and a dedicated managed guest bridge. "
                         "Configure guest routing, firewall and DHCP on that bridge first. "
                         "Each radio must support multiple AP interfaces.")
    if _path in gateway.UPNP:
        HINTS[_path] += (" UPnP permits trusted LAN devices to request inbound TCP/UDP ports 49152–65535. "
                         "Use a new private /24 to /30 bridge, NAT and an appropriate custom firewall.")


def _find(data, path):
    record = data["quick"][path]
    if (not isinstance(record, dict) or record.keys() - {"guest"} != {"token", "interfaces"}
            or not isinstance(record["token"], str) or not re.fullmatch(r"[0-9a-f]{16}", record["token"])
            or not isinstance(record["interfaces"], list)
            or len(record["interfaces"]) != (2 if path in DUALS else 1)):
        raise ValueError("Invalid Quick Set record")
    if "guest" in record and path not in GUESTS:
        raise ValueError("Guest networks require a Home AP or LTE AP preset")
    names = [ports._device(dev) for dev in record["interfaces"]]
    prefix = "qs-" + record["token"]
    sec = wifi._profile(data, "security", prefix)
    if sec.get("disabled") or sec.get("authentication-types") not in _methods(path):
        raise ValueError("Quick Set requires its generated security profile")
    found = {"security": [sec]}
    if path in CLIENTS:
        candidates = [r for r in data.get("ports", {}).get(ports.CONNECT, [])
                      if r["interface"] == names[0] and r["security-profile"] == prefix and not r["disabled"]]
        if (len(candidates) != 1 or path == PTP_CPE and not candidates[0].get("bridge")
                or path == WIGIG and candidates[0].get("mode") == "w60g-station" and candidates[0].get("bridge")):
            raise ValueError("Stop the Quick Set station before changing this assignment")
        modes = ports.WIGIG if path == WIGIG else (ports.MESH,) if path in MESHES else ("station",)
        if candidates[0].get("mode", "station") not in modes:
            raise ValueError("Quick Set radio assignment has a conflicting mode")
        return dict(found, station=candidates)
    datapath = wifi._profile(data, "datapath", prefix)
    if (not datapath.get("bridge") or (path == PTP_AP) != bool(datapath.get("wds-peer"))
            or path == WISP and not datapath.get("client-isolation")):
        raise ValueError("Missing required Quick Set datapath")
    found.update(datapath=[datapath], channel=[], configuration=[], interfaces=[])
    for index, dev in enumerate(names):
        label = f"{prefix}-{index}"
        channel = wifi._profile(data, "channel", label)
        config = wifi._profile(data, "configuration", label)
        assignments = [r for r in data["interfaces"] if r["name"] == dev and r["configuration"] == label]
        if (len(assignments) != 1 or assignments[0]["disabled"] or config.get("security") != prefix
                or config.get("datapath") != prefix or config.get("channel") != label
                or path in DUALS and (channel["frequency"] >= 5000) != bool(index)):
            raise ValueError("Stop the Quick Set AP before changing its assignments")
        found["channel"].append(channel)
        found["configuration"].append(config)
        found["interfaces"].append(assignments[0])
    if "guest" in record:
        guest = record["guest"]
        if (not isinstance(guest, dict) or guest.keys() != {"ssid", "limit"}
                or not isinstance(guest["ssid"], str) or not guest["ssid"].isprintable()
                or not 1 <= len(guest["ssid"].encode()) <= 32
                or any(c["ssid"] == guest["ssid"] for c in found["configuration"])
                or type(guest["limit"]) is not int or not 1 <= guest["limit"] <= 2007):
            raise ValueError("Use a separate printable guest SSID and a guest limit from 1 to 2007")
        profile = prefix + "-guest"
        key = wifi._profile(data, "security", profile)
        dp = wifi._profile(data, "datapath", profile)
        if (key.keys() != {".id", "name", "authentication-types", "passphrase", "disabled"}
                or key["authentication-types"] != "wpa2-psk" or key["disabled"]
                or key["passphrase"] == sec["passphrase"] or wifi.profiles.additional(data, key)
                or dp.keys() != {".id", "name", "disabled", "bridge", "client-isolation"}
                or dp["disabled"] or not dp["client-isolation"] or not dp["bridge"]
                or dp["bridge"] == datapath["bridge"]
                or any(dp["bridge"] in (p.get("bridge"), p.get("wan", {}).get("dev"))
                       for p in data.get("gateways", {}).values() if isinstance(p, dict))):
            raise ValueError("Use separate guest credentials and a dedicated isolated guest bridge")
        found["security"].append(key)
        found["datapath"].append(dp)
    return found


def guest_assignment(data, binding):
    for path, owner in data.get("quick", {}).items():
        if "guest" not in owner or binding["name"] not in owner["interfaces"]:
            continue
        index = owner["interfaces"].index(binding["name"])
        found = _find(data, path)
        if any(binding.get(k) != v for k, v in found["interfaces"][index].items()):
            raise ValueError("Guest BSS binding changed")
        name = "qg" + owner["token"][:10] + str(index)
        return {**owner["guest"], "name": name, "bridge": found["datapath"][1]["bridge"],
                "key": found["security"][1]["passphrase"]}


def guest_config(data, binding, guest):
    bridge, name = guest["bridge"], guest["name"]
    saved = wifi.network()
    link = saved["links"].get(bridge, {})
    if ((wifi.NET / name).exists() or name in saved["links"] or name in saved["ports"]
            or name in saved["servers"] or saved["dhcp"].get(name)
            or any(dev == name for dev, _ in saved["addresses"])
            or link.get("kind") != "bridge" or link.get("disabled")
            or (wifi.NET / bridge / "master").exists()
            or gateway._text(bridge, "bridge/vlan_filtering") != "0"):
        raise ValueError("The guest network needs a free BSS name and an existing managed guest bridge")
    ssid = guest["ssid"].encode()
    key = hashlib.pbkdf2_hmac("sha1", guest["key"].encode(), ssid, 4096, 32)
    lines = ["bss=" + name, "bridge=" + bridge, "ssid2=" + ssid.hex(), "auth_algs=1",
             "wpa=2", "wpa_key_mgmt=WPA-PSK", "rsn_pairwise=CCMP", "ieee80211w=1",
             "wpa_psk=" + key.hex(), "max_num_sta=" + str(guest["limit"]), "ap_isolate=1"]
    default, exceptions = wifi._rules(data, name)
    if default == "reject" or exceptions:
        acl = wifi.RUN / (wifi._identity(binding)[1:] + ".guest-acl")
        wifi.atomic(acl, "".join(mac + "\n" for mac in exceptions))
        if default == "reject":
            lines += ["macaddr_acl=1", "accept_mac_file=" + str(acl)]
        else:
            lines += ["macaddr_acl=0", "deny_mac_file=" + str(acl)]
    return "\n".join(lines) + "\n"


def guest_active(guest):
    dev = wifi.NET / guest["name"]
    return ((dev / "master").resolve() == (wifi.NET / guest["bridge"]).resolve()
            and wifi._text(dev / "brport/isolated") == "1")


def _methods(path):
    if path in MESHES:
        return ("wpa3-psk",)
    if path == WIGIG:
        return ("wpa2-psk",)
    return ("wpa2-psk", "wpa3-psk", "wpa2-psk,wpa3-psk") if path in APS else ("wpa2-psk", "wpa3-psk")


def validate_owners(data):
    owners = data["quick"]
    if not isinstance(owners, dict) or owners.keys() - (APS | CLIENTS):
        raise ValueError("Invalid Quick Set ownership table")
    seen = set()
    for path in owners:
        _find(data, path)
        token = owners[path]["token"]
        if token in seen:
            raise ValueError("Overlapping Quick Set profiles")
        seen.add(token)


def _cap_row():
    current = cm.read(cm.CAP)[0]
    keys = {field.lstrip("!?*#") for field in SCHEMAS[CAP][1].split()}
    row = {".id": "*1", "router-identity": socket.gethostname(), "cap-identity": current["identity"],
           "mac-address": current["radio-mac"],
           **{key: value for key, value in current.items() if key in keys}}
    with wifi._locked() as data:
        return gateway.display(data, CAP, row)


def _cap_ports(values, ports_requested):
    """Hold the CAP lock over its validation, network journal and CAP settings write."""
    with provider.locked("capsman"):
        previous = cm.DB.load()
        current = previous[cm.CAP][0]
        with wifi._locked() as data:
            plan = data.get("gateways", {}).get(CAP)
        if not plan and not ports_requested and "identity" not in values:
            return False
        if plan:
            if values != {"enabled": False}:
                raise ValueError("Disable the CAP preset before changing wired ports")
            if current["bridge"] != plan["bridge"] and current["enabled"]:
                raise ValueError("Disable the separately configured CAP before releasing Quick Set ports")
        elif ports_requested and (current["enabled"] or values.get("enabled") is not True
                                  or values.get("certificate") == "auto"):
            raise ValueError("Prepare the CAP certificate while disabled. Add LAN ports when enabling the CAP")
        attrs = {k: values.pop(k) for k in ("lan-ports", "bridge-all-lan-ports") if k in values}
        attrs["bridge"] = values.get("bridge", current["bridge"])
        if "identity" in values:
            attrs["router-identity"] = gateway._hostname(values["identity"])
        cm.RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
        tables = deepcopy(previous)
        cm._prepare(cm.CAP, values)
        tables[cm.CAP][0].update(values)
        image = {"schema": 1, "tables": tables}
        cm.DB.validate_settings(image)
        cm._apply(tables, previous)
        if plan:
            wifi.cap_release()
            (cm.RUN / "client").unlink(missing_ok=True)
        with wifi._locked() as data, Path("/run/openros-network.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with gateway.transaction(data, deepcopy(data), CAP, not plan, attrs, network=bool(plan or ports_requested),
                                     token=secrets.token_hex(8), cap=image):
                pass
        if not plan and not tables[cm.CAP][0]["enabled"]:
            wifi.cap_release()
            (cm.RUN / "client").unlink(missing_ok=True)
    cm.boot()
    return True


def _cap_change(values):
    # Bind each selected interface to its observed hardware address. cm.change
    # checks the binding again under its own lock when enabling provisioning.
    if "interfaces" in values:
        names = cm._items(values["interfaces"], 4)
        radios = {row["interface"]: row["radio-mac"] for row in wifi._radios().values()}
        if any(dev not in radios for dev in names):
            raise ValueError("Choose local WiFi interfaces")
        values["radio-mac"] = ",".join(radios[n] for n in names)
        values["interfaces"] = ",".join(names)
    if "router-identity" in values:
        values["identity"] = values.pop("router-identity")
    if not _cap_ports(values, bool({"bridge-all-lan-ports", "lan-ports"} & values.keys())):
        cm.change(cm.CAP, "set", values)
    return _cap_row()


def _view(data, path):
    if path not in data.get("quick", {}):
        return {".id": "*1", "enabled": False, "running": False, "status": "inactive"}
    found = _find(data, path)
    security = found["security"][0]
    result = {".id": "*1", "enabled": True, "security": security["authentication-types"]}
    if path in CLIENTS:
        row = found["station"][0]
        running, status, _ = ports._status(row, ports.CONNECT)
        result.update({"interface": row["interface"], "network-name": row["ssid"], "mac-address": row["local-mac"],
                       "remote-mac": row.get("mac-address", ""), "running": running, "status": status})
        for key in ("frequency", "country", "mtu", *ports.CHAIN_KEYS):
            if key in row:
                result[key] = row[key]
        if path in MESHES or path == WIGIG:
            result["frequency"] = row["frequency"]
            if path in MESHES:
                result.pop("remote-mac")
                result.update({"security": "sae", "wireless-protocol": "802.11s", "mode": "mesh",
                               "country": row.get("country", ""),
                               "band": "2ghz" if row["frequency"] < 5000 else "5ghz"})
            else:
                result.update({"wireless-protocol": "802.11ad", "mode": row["mode"].removeprefix("w60g-"),
                               "security": "wpa2-psk/gcmp", "ssid": result.pop("network-name")})
                if status == "authorized" and result["mode"] == "station":
                    try:
                        directory = ports.RUN / row[".id"][1:]
                        fields = ports._fields(ports._control(directory, row["interface"], "STATUS"))
                        if ports.MAC.fullmatch(fields.get("bssid", "")):
                            result["connected-to"] = fields["bssid"]
                    except OSError:
                        pass
            if running and row["mode"] in (ports.MESH, "w60g-ap"):
                try:
                    result["running"] = bool(ports._radio_ready(row["interface"], row))
                except ports.ERRORS:
                    result["running"] = False
                if not result["running"]:
                    result["status"] = "radio inactive"
        elif path == PTP_CPE:
            result.update({"bridge": row["bridge"], "wireless-protocol": "802.11-4addr"})
        else:
            result["mode"] = "bridge" if row.get("bridge") else "station"
        if row.get("bridge"):
            result["bridge"] = row["bridge"]
    else:
        config, link, dp = found["configuration"][0], found["interfaces"][0], found["datapath"][0]
        frequency = found["channel"][0]["frequency"]
        running = [wifi._running(wifi._identity(entry)) for entry in found["interfaces"]]
        result.update({"interface": link["name"], "mac-address": link["mac-address"], "network-name": config["ssid"],
                       "wireless-protocol": "802.11", "encryption": "aes-ccm",
                       "country": found["channel"][0].get("country", ""),
                       "use-access-list-acl": bool(dp.get("wds-peer") or dp.get("allowed-stations")),
                       "bridge": dp["bridge"], "frequency": frequency,
                       "hide-ssid": config.get("hide-ssid", False),
                       "multicast-enhance": config.get("multicast-enhance", False),
                       "ft-enabled": security.get("ft-enabled", False),
                       "ft-mobility-domain": security.get("ft-mobility-domain", ""),
                       "running": all(running),
                       "status": "running" if all(running) else "degraded" if any(running) else "stopped"})
        for index, entry in enumerate(found["channel"]):
            info = wifi._public(wifi.CHANNEL, entry)
            prefix = "secondary-" if index else ""
            result[prefix + "band"] = info["band"]
            result[prefix + "channel-width"] = info["channel-width"]
            result.update({prefix + field: info[field] for field in ports.CHAIN_KEYS if field in info})
            if "secondary-frequency" in info:
                result[prefix + "extension-frequency"] = info["secondary-frequency"]
        for source, keys in ((config, AP_OPTIONS), (dp, ("bridge-cost", "vlan-id")),
                             (wifi._public(wifi.SECURITY, security), SEC_OPTIONS)):
            result.update({k: source[k] for k in keys if k in source})
        if path == PTP_AP:
            result.update({"remote-mac": dp["wds-peer"], "wireless-protocol": "802.11-4addr"})
        else:
            result.update({"client-isolation": dp["client-isolation"], "max-clients": config["max-clients"],
                           "allowed-stations": dp.get("allowed-stations", "")})
        if path in DUALS:
            secondary = found["interfaces"][1]
            result.update({"secondary-interface": secondary["name"], "secondary-mac-address": secondary["mac-address"],
                           "secondary-frequency": found["channel"][1]["frequency"]})
        if "guest" in data["quick"][path]:
            guests = [guest_assignment(data, entry) for entry in found["interfaces"]]
            result.update({"guest-network": guests[0]["ssid"], "guest-bridge": guests[0]["bridge"],
                           "guest-max-clients": guests[0]["limit"],
                           "guest-interfaces": ",".join(g["name"] for g in guests),
                           "guest-running": all(running) and all(guest_active(g) for g in guests)})
            if not result["guest-running"] and any(running):
                result.update({"status": "guest network degraded", "running": False})
    return result


def _combined(data, path):
    if path == ROOT:
        from openros_runtime import _quick
        row = {".id": "*1", **_quick(), "enabled": path in data.get("gateways", {})}
        gateway.display(data, path, row)
        if row.get("port"):
            row["mac-address"] = gateway._text(row["port"], "address")
        return row
    row = gateway.display(data, path, _view(data, path))
    if path not in CELLULAR:
        return row
    state = lte._load(lte.ACTIVE)
    record = data.get("quick", {}).get(path)
    ours = bool(record and state.get("quick-owner") == record["token"])
    cellular = lte._read(lte.QUICK)[0]
    row.update({"lte-interface": cellular["interface"], "wifi-running": row["running"],
                "lte-running": bool(ours and cellular.get("running")),
                "lte-status": "in use elsewhere" if state and not ours else "idle"})
    if ours:
        row["lte-status"] = cellular.get("status") or "missing modem"
        for key in ("apn", "add-default-route", "default-route-distance", "current-operator",
                    "ip-address", "access-technology", "rssi", "rsrp", "rsrq", "sinr", "rscp",
                    "ec-no", "ec-io", "nr-rsrp", "nr-rsrq", "nr-sinr", "signal-age", "session-uptime", "data-class"):
            row[key] = cellular.get(key, "")
    row["running"] = row["wifi-running"] and row["lte-running"]
    if record and not row["running"]:
        row["status"] = "WiFi " + row["status"] + ", LTE " + row["lte-status"]
    return row


def read(path):
    if path == CAP:
        return [_cap_row()]
    lock = provider.locked("lte-session") if path in CELLULAR else nullcontext()
    with lock, wifi._locked() as data:
        return [_combined(data, path)]


def _new(**attrs):
    return {".id": "*" + secrets.token_hex(4).upper(), "disabled": False, **attrs}


def _prepare(data, path, attrs, reserved, token):
    names = [ports._device(attrs.get("interface"))]
    if path in DUALS:
        names.append(ports._device(attrs.get("secondary-interface")))
    radios = {r["interface"]: r for r in wifi._radios().values()}
    if (any(dev not in radios for dev in names)
            or len({radios[dev]["radio"] for dev in names}) != len(names)):
        raise ValueError("Select one interface per distinct physical WiFi radio")
    for dev in names:
        radio = radios[dev]
        if (dev in reserved or wifi._cap_owner(radio[".id"]) or wifi._running(radio[".id"])
                or ports.station_assigned(data, dev) or any(r["name"] == dev for r in data["interfaces"])):
            raise ValueError("Select unassigned radios outside CAP management")
    prefix = "qs-" + token
    data.setdefault("quick", {})[path] = {"interfaces": names, "token": token}
    methods = _methods(path)
    auth = attrs.get("security", methods[0])
    if auth not in methods:
        raise ValueError("Choose a supported Quick Set security mode")
    extra = {k: attrs[k] for k in SEC_OPTIONS if k in attrs}
    country = {"country": wifi._country(attrs["country"])} if "country" in attrs else {}
    data["security"].append(_new(name=prefix, passphrase=attrs.get("passphrase"),
                                 **{"authentication-types": auth, **extra}))
    if path in CLIENTS:
        row = _new(interface=names[0], ssid=attrs.get("ssid" if path == WIGIG else "network-name"),
                   **{"security-profile": prefix, "local-mac": radios[names[0]]["radio-mac"]})
        row.update(country)
        row.update({key: attrs[key] for key in ports.CHAIN_KEYS if attrs.get(key) not in (None, "", "default")})
        if "frequency" in attrs:
            row["frequency"] = attrs["frequency"]
        if path in MESHES:
            mode, _ = wifi._channel(row.get("frequency"))
            if "band" in attrs and attrs["band"] != ("2ghz" if mode == "g" else "5ghz"):
                raise ValueError("Choose the 2ghz or 5ghz mesh band matching the fixed frequency")
            row["mode"] = ports.MESH
        if path == WIGIG:
            if attrs.get("mode") not in ("station", "ap"):
                raise ValueError("Choose mode ap or station")
            row.update(mode="w60g-" + attrs["mode"], frequency=attrs.get("frequency"))
            if "mtu" in attrs:
                row["mtu"] = attrs["mtu"]
        if (path == PTP_CPE or path == CPE and attrs.get("mode") == "bridge"
                or (path in MESHES or path == WIGIG and attrs["mode"] == "ap") and attrs.get("bridge")):
            row["bridge"] = ports._device(attrs.get("bridge"))
        if attrs.get("remote-mac"):
            row["mac-address"] = attrs["remote-mac"]
        data.setdefault("ports", {}).setdefault(ports.CONNECT, []).append(row)
        return
    dp = _new(name=prefix, bridge=ports._device(attrs.get("bridge")),
              **{"client-isolation": path == WISP or attrs.get("client-isolation", False)})
    if "bridge-cost" in attrs:
        dp["bridge-cost"] = attrs["bridge-cost"]
    if attrs.get("vlan-id"):
        dp["vlan-id"] = attrs["vlan-id"]
    if path == PTP_AP:
        dp["wds-peer"] = wifi.profiles._station(attrs.get("remote-mac"))
    elif attrs.get("use-access-list-acl"):
        dp["allowed-stations"] = ",".join(wifi._station_list(attrs.get("allowed-stations")))
    elif attrs.get("allowed-stations"):
        raise ValueError("Set use-access-list-acl=yes to restrict access to the specified stations")
    data["datapath"].append(dp)
    if path in GUESTS and any(k.startswith("guest-") for k in attrs):
        network = attrs.get("guest-network")
        if not network or not attrs.get("guest-passphrase") or not attrs.get("guest-bridge"):
            raise ValueError("Supply guest-network, guest-passphrase and guest-bridge together")
        data["quick"][path]["guest"] = {"ssid": network, "limit": attrs.get("guest-max-clients", 32)}
        label = prefix + "-guest"
        data["security"].append(_new(name=label, passphrase=attrs["guest-passphrase"],
                                     **{"authentication-types": "wpa2-psk"}))
        data["datapath"].append(_new(name=label, bridge=ports._device(attrs["guest-bridge"]),
                                     **{"client-isolation": True}))
    for index, dev in enumerate(names):
        label = f"{prefix}-{index}"
        scope = "secondary-" if index else ""
        channel = _new(name=label, frequency=attrs.get(scope + "frequency"), **country)
        channel.update({key: attrs[scope + key] for key in ports.CHAIN_KEYS
                        if attrs.get(scope + key) not in (None, "", "default")})
        for key in ("band", "channel-width", "extension-frequency"):
            if scope + key in attrs:
                channel["secondary-frequency" if key == "extension-frequency" else key] = attrs[scope + key]
        wifi._channel_settings(channel)
        data["channel"].append(channel)
        data["configuration"].append(_new(name=label, ssid=attrs.get("network-name"), security=prefix, channel=label,
                                          **{k: attrs[k] for k in AP_OPTIONS if k in attrs},
                                          datapath=prefix, **{"max-clients": 1 if path == PTP_AP
                                                               else attrs.get("max-clients", 64),
                                                              "hide-ssid": attrs.get("hide-ssid", False),
                                                              "multicast-enhance": attrs.get("multicast-enhance", False)}))
        data["interfaces"].append({"name": dev, "mac-address": radios[dev]["radio-mac"],
                                   "disabled": False, "configuration": label})


def _remove(data, path):
    for key, rows in _find(data, path).items():
        collection = data["ports"][ports.CONNECT] if key == "station" else data[key]
        for row in rows:
            collection.remove(row)
    del data["quick"][path]


def _cell_parameters(values):
    if values.pop("accept-charges", None) is not True:
        raise ValueError("A new billable LTE connection requires accept-charges=yes")
    settings = lte.DB.load()[lte.SETTINGS][0]
    modem = values.pop("lte-interface", settings["interface"])
    if settings["mode"] != "mbim" or modem != settings["interface"]:
        raise ValueError("Select the dedicated modem in LTE Settings first")
    device = lte._devices().get(modem)
    if not device or lte.ACTIVE.exists():
        raise ValueError("Choose an available modem and disconnect any previous LTE session")
    profile = dict(lte.DEFAULTS[lte.APN])
    for field in ("apn", "add-default-route", "default-route-distance"):
        if field in values:
            profile[field] = values.pop(field)
    lte._profile(profile)
    return device, profile


def _release_cell(owner):
    state = lte._load(lte.ACTIVE)
    if state.get("quick-owner") != owner:
        return False
    device = lte._devices().get(state["interface"])
    if not device or device["token"] != state["token"]:
        raise ValueError("Inspect the missing modem and release its record in LTE Settings before removal")
    lte._disconnect(device, state)
    return True


def _connect_cell(data, path, cell):
    plan = data.get("gateways", {}).get(path)
    if plan and plan["wan"]["dev"] != cell[0]["name"]:
        raise ValueError("Reconnect with the original gateway interface")
    owner = plan["token"] if plan else data["quick"][path]["token"]
    if path != lte.QUICK and not _view(data, path)["running"]:
        raise ValueError("Both the WiFi assignment and its radios must be running before LTE activation")
    lte._connect(*cell, owner=owner)
    try:
        if plan and plan["address"]:
            address = ip.IPv4Interface(lte._load(lte.ACTIVE)["address"])
            if address.network.overlaps(ip.IPv4Interface(plan["address"]).network):
                raise ValueError("The cellular network overlaps the requested LAN")
        if path != lte.QUICK and not _view(data, path)["running"]:
            raise ValueError("An access point stopped during LTE activation")
    except Exception:
        try:
            _release_cell(owner)
        except Exception:
            raise ValueError("Gateway activation failed. Check LTE for a pending disconnect") from None
        raise


def _commit(data, proposed, path, enable, attrs, network, token, cell=None):
    selected = proposed if enable else data
    found = _find(selected, path) if path in APS | CLIENTS else {}
    disconnected = False
    with Path("/run/openros-network.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            with gateway.transaction(data, proposed, path, enable, attrs, network=network, token=token,
                                     mobile=cell[0]["name"] if cell else "") as undo:
                if path in gateway.MOBILE and not enable:
                    disconnected = _release_cell(token)
                if path in CLIENTS:
                    row = found["station"][0]
                    running = ports._running(ports.RUN / row[".id"][1:], ports.CONNECT)
                    ports._operate(selected, ports.CONNECT, row, enable)
                    if enable or running:
                        undo.append((ports._operate, (selected, ports.CONNECT, row, not enable)))
                for binding in found.get("interfaces", []):
                    ident = wifi._identity(binding)
                    if enable:
                        wifi._start_locked(selected, binding)
                        undo.append((wifi._stop, (ident,)))
                    else:
                        was_running = wifi._running(ident)
                        wifi._stop(ident)
                        if was_running:
                            undo.append((wifi._start_locked, (selected, binding)))
                if found.get("interfaces"):
                    undo.insert(0, (_sync_neighbors, (data,)))
                    _sync_neighbors(proposed)
                if cell:
                    # Connect last so a radio failure cannot start billing.
                    _connect_cell(selected, path, cell)
                    undo.append((_release_cell, (token,)))
        except Exception as exc:
            if disconnected:
                raise ValueError("LTE disconnected. Check the gateway before retrying. " + str(exc)) from exc
            raise


def _sync_neighbors(data):
    wifi._neighbors(data, apply=True)


def change(path, verb, attrs):
    """A bridge that is made here gets the policy of every new bridge, after the locks are free. It goes with the bridge."""
    def made():
        plan = (gateway._json(gateway.WIFI) or {}).get("gateways", {}).get(path)
        return plan["bridge"] if plan and plan["created"] else None
    old = made()
    kept = switching.release(old) if old and attrs.get("enabled") is False else None
    try:
        result = _change(path, verb, attrs)
    except Exception:
        if kept:
            switching.begin(old, **kept)
        raise
    new = made()
    if new and new != old:
        switching.begin(new)
    return result


def _change(path, verb, attrs):
    attrs = attrs.copy()
    if path not in SCHEMAS or verb != "set" or attrs.pop(".id", "*1") != "*1":
        raise ValueError("Select a Quick Set preset")
    allowed = {field.lstrip("?#") for field in SCHEMAS[path][1].split() if not field.startswith("!")}
    if not attrs or attrs.keys() - allowed:
        raise ValueError("Specify supported Quick Set parameters")
    if path == CAP:
        return _cap_change(attrs)
    if path == ROOT and "name" in attrs:
        if "router-identity" in attrs:
            raise ValueError("Specify only one router identity")
        attrs["router-identity"] = attrs.pop("name")
    enable = attrs.pop("enabled", None)
    reconnect = attrs.pop("reconnect", False)
    if path == ROOT and enable is None and attrs.keys() <= {"router-identity", "servers"}:
        with wifi._locked() as data:
            _commit(data, deepcopy(data), ROOT, True, attrs, False, "")
            return _combined(data, ROOT)
    if reconnect and (path not in CELLULAR or enable is False):
        raise ValueError("Choose either reconnect or disable")
    if not reconnect and (type(enable) is not bool or not enable and attrs):
        raise ValueError("Specify enabled=yes and all settings, or enabled=no alone to remove the preset")
    # Lock order matches the cellular, CAP and WiFi providers. Their network
    # operations can only take the network lock after the owning service lock.
    lock = provider.locked("lte-session") if path in CELLULAR else nullcontext()
    with lock, provider.locked("capsman"):
        cap = cm.DB.load()[cm.CAP][0]
        reserved = {r["interfaces"] for r in cm.local_radios(cap)} if cap["enabled"] else set()
        with wifi._locked() as data:
            cell = None
            if path in CELLULAR and (enable or reconnect):
                if attrs.get("nat") or reconnect and data.get("gateways", {}).get(path, {}).get("nat"):
                    attrs.setdefault("add-default-route", True)
                cell = _cell_parameters(attrs)
            if reconnect:
                if attrs or not _view(data, path)["running"]:
                    raise ValueError("Reconnect only a running WiFi preset, with LTE settings alone")
                with Path("/run/openros-network.lock").open("a") as network_lock:
                    fcntl.flock(network_lock, fcntl.LOCK_EX)
                    _connect_cell(data, path, cell)
                return _combined(data, path)
            owners = data.get("gateways" if path == ROOT else "quick", {})
            if enable == (path in owners):
                raise ValueError("Disable the existing preset before editing it, or enable an inactive preset")
            proposed = deepcopy(data)
            token = secrets.token_hex(8) if enable else owners[path]["token"]
            network = gateway.prepare(path, attrs, token) if enable else path in data.get("gateways", {})
            if path != ROOT:
                if enable:
                    _prepare(proposed, path, attrs, reserved, token)
                else:
                    _remove(proposed, path)
            _commit(data, proposed, path, enable, attrs, network, token, cell)
            return _combined(proposed, path)
