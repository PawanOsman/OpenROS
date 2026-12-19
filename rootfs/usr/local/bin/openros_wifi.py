# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WiFi profiles and opt-in hostapd access points on local Linux radios."""
from contextlib import contextmanager, suppress
from copy import deepcopy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import signal
import socket
import subprocess
import sys
import time

from openros_network import atomic, load as network
import openros_wifi_profiles as profiles
import openros_wifi_reports as reports
import openros_wifi_ports as ports


BASE = "interface/wifi"
RADIO = BASE + "/radio"
STATIONS = BASE + "/registration-table"
CHANNEL = BASE + "/channel"
SECURITY = BASE + "/security"
CONFIG = BASE + "/configuration"
DATAPATH = BASE + "/datapath"
RATES = "caps-man/rates"
ACL = BASE + "/access-list"
WIRELESS = "interface/wireless"
LEGACY_ACL = WIRELESS + "/access-list"
LEGACY_STATIONS = WIRELESS + "/registration-table"
LEGACY_SECURITY = WIRELESS + "/security-profiles"
LEGACY_CHANNEL = WIRELESS + "/channels"
NETWORK = BASE + "/network"
NETWORK_RADIO = NETWORK + "/radio"
NEIGHBORS = BASE + "/neighbor-group"
RADIO_SETTINGS = RADIO + "/settings"
USAGE = BASE + "/freq-usage"
LEGACY_USAGE = WIRELESS + "/freq-usage"
W60 = WIRELESS + "/w60g"
W60_STATION = WIRELESS + "/w60g-station"
REGULATORY = "system/regulatory"
ALIGN = WIRELESS + "/alignment"
ALIGN_SETTINGS = WIRELESS + "/wireless-alignment-settings"
ALIASES = {LEGACY_SECURITY: SECURITY, LEGACY_CHANNEL: CHANNEL, NETWORK: CONFIG, NETWORK_RADIO: CHANNEL,
           WIRELESS + "/interworking-profiles": profiles.INTERWORK}
EDIT = "add set remove enable disable"
SCHEMAS = {
    **ports.SCHEMAS,
    **profiles.SCHEMAS,
    BASE: ("set enable disable", "!name !mac-address !radio !actual-mode !current-frequency "
           "configuration ?disabled !running !status !cap !current-capsman-identity "
           "!current-rate-set !current-basic-rate-set !state !current-channel !tx-power #mtu !current-mtu "
           "!chains !tx-chains !current-tx-chains !current-rx-chains "
           "!ssid !master !channel !band !country !frequency !channel-width !secondary-frequency !security !datapath "
           "!bridge !vlan-id !current-vlan-id !client-isolation !hide-ssid !max-clients !beacon-interval !dtim-period !steering "
           "!interworking !aaa !management-protection !group-key-update"),
    RADIO: ("", "!interface !radio-mac !phy-id !radio !driver !mode !frequency !hw-caps "
            "!supported-rates-2ghz !supported-rates-5ghz !tx-chains !rx-chains !available-tx-chains !available-rx-chains !bands !ciphers "
            "!current-country !current-channels !current-max-reg-power !max-interfaces "
            "!max-station-interfaces !max-peers !tx-power"),
    STATIONS: ("", "!interface !ssid !mac-address !signal !uptime !last-activity !rx-bytes !tx-bytes "
               "!rx-packets !tx-packets !tx-retries !tx-failed !rx-rate !tx-rate !authorized !band !mfp "
               "!bytes !packets !tx-bps !rx-bps !auth-type !vlan-id !access-vlan-id !key-id !transition-status !transition-requests"),
    CHANNEL: (EDIT, "*name *#frequency country band channel-width #secondary-frequency chains tx-chains !skip-dfs-channels ?disabled comment"),
    SECURITY: (EDIT, "*name authentication-types passphrase management-protection #group-key-update "
               "supplicant-identity anonymous-identity tls-certificate ca-certificate server-name eap-methods "
               "eap-password !eap-password-set !tls-mode "
               "?disable-pmkid " + profiles.SECURITY_FIELDS + " !encryption !group-encryption !has-passphrase ?disabled comment"),
    CONFIG: (EDIT, "*name *ssid *channel *security datapath rate aaa interworking steering !mode ?hide-ssid #max-clients "
             "#beacon-interval #dtim-period ?multicast-enhance ?disabled comment"),
    RATES: ("add set remove", "*name *basic-rates *supported-rates comment"),
    DATAPATH: (EDIT, "*name bridge #bridge-cost #vlan-id ?client-isolation wds-peer allowed-stations ?disabled comment"),
    ACL: (EDIT + " reset-counters", "*interface mac-address mac-address-mask *action ?client-isolation "
          "?disabled comment !last-logged-in !last-logged-out !times-matched !last-key-id"),
    WIRELESS: ("set enable disable", "!name !mac-address !mode !frequency !channel-width !state !mtu "
               "!ssid configuration ?disabled !running !status !current-rate-set !current-basic-rate-set"),
    LEGACY_ACL: (EDIT, "*interface mac-address mac-address-mask *?authentication ?forwarding ?disabled comment"),
    LEGACY_STATIONS: ("reset reset-counters", "!interface !mac-address !uptime !last-activity !signal !tx-rate !rx-rate "
                      "!tx-bytes !rx-bytes !tx-rx-bytes !tx-rx-packets !authorized !mfp !tx-retries !tx-failed "
                      "!wmm-enabled !authentication-type !encryption !group-encryption !wds !interval-ms "
                      "!signal-strengths !tx-rx-signal-strength !tx-rx-signal-strength-ch0 !tx-rx-signal-strength-ch1 "
                      "!tx-rx-signal-strength-ch2 !tx-rx-signal-strength-ch3 !signal-to-noise !p-throughput"),
    NEIGHBORS: ("add set remove refresh", "name bssids comment !ssid !interfaces !steering !advertised !expected "
                "!status !active-bssids !dynamic"),
    RADIO_SETTINGS: ("set", "wifi-band allowed-frequencies !radios !eligible !antenna-chains !available-chains !countries"),
    USAGE: ("reset-counters", "!interface !channel !frequency !networks !load !nf !active-ms !busy-ms !in-use "
            "!rx-ms !tx-ms !min-signal !max-signal !stations !interval-ms !scan-ms !extension-busy-ms !rx-bss-ms !snr"),
    LEGACY_USAGE: ("reset-counters", "!interface !frequency !networks !usage !noise-floor !active-ms !busy-ms !in-use "
                   "!rx-ms !tx-ms !min-signal !max-signal !stations !interval-ms !scan-ms !extension-busy-ms !rx-bss-ms !snr"),
    W60: ("set enable disable", "!name #mtu !current-mtu !mac-address mode #frequency ssid security-profile peer-mac "
          "region put-stations-in-bridge scan-list ?isolate-stations arp #arp-timeout !current-arp !current-arp-timeout ?disabled "
          "!connected !remote-mac !signal !mcs !phy-rate !rssi !status !running !assigned"),
    W60_STATION: ("reset-counters", "!interface !mac-address !connected !remote-mac !signal !mcs !tx-rate !rx-rate "
                  "!mtu !arp !arp-timeout !put-in-bridge !rx-bytes !tx-bytes !rx-packets !tx-packets !tx-retries !tx-failed !uptime !interval-ms"),
    REGULATORY: ("", "!radio !country !dfs !fcc !rules !rule-count !self-managed !interfaces !active-channels !radar-channels !no-ir-channels"),
    ALIGN_SETTINGS: ("set", "filter-mac-address ssid ?ssid-all interface !active-mode ?receive-all minimum-rssi maximum-rssi"),
    ALIGN: ("reset-counters", "!interface !address !ssid !rx-quality !avg-rx-quality !last-rx !correct !tx-rate "
            "!rx-rate !tx-quality !avg-tx-quality !tx-packets !tx-retries !tx-failed !interval-ms "
            "!signal-to-noise !rx-packets-per-second !tx-packets-per-second !last-tx !sample-ms "
            "!rx-frame-size !tx-frame-size"),
}
HINTS = {
    **ports.HINTS,
    **profiles.HINTS,
    BASE: "Assign an AP configuration to a dedicated, disconnected WiFi interface, then enable it. "
          "Disable before changing profiles. Set configuration to none to detach. Requires an AP-capable Linux radio. "
          "Use MTU 1280 to 2304 on a dedicated AP or 0 to clear the override.",
    CHANNEL: "Choose 2412–2472 in steps of 5, or 5180–5240 or 5745–5805 in steps of 20 MHz. "
             "Use 2ghz-n, 5ghz-n or 5ghz-ac for HT/VHT. For 2.4 GHz HT40 set the adjacent center 20 MHz "
             "above or below the primary explicitly. 80 MHz requires a supported 5 GHz block. "
             "Optional country must match the active kernel regulatory domain. "
             "The AP advertises the matching two-letter code. Radio and regulatory restrictions still apply.",
    SECURITY: "Use wpa2-psk, wpa3-psk (SAE), or wpa2-psk,wpa3-psk with a unique 12–63 character "
              "ASCII passphrase. WPA3 requires protected management frames. For wpa2-eap omit the passphrase "
              "and select an AAA profile in Configuration. Group key update is in seconds. "
              "Fast transition requires WPA2 personal with a four-hex-digit mobility domain. "
              "Use the same SSID, key and domain on each AP and leave NAS identifier blank for per-radio IDs. "
              "For a WPA2 Enterprise station provide a supplicant identity, CA certificate and exact EAP "
              "server DNS name. Pin the AP MAC in Connect List. Select eap-tls with a client certificate "
              "or eap-peap or eap-ttls with an EAP password.",
    CONFIG: "Access point mode only. Supply a network name (SSID) and the names of existing channel "
            "and security profiles. Datapath and rate profiles are optional. Beacon interval uses time units (TU). "
            "Multicast Enhance enables per-station unicast conversion with driver support.",
    RATES: "Enter comma-separated legacy rates, for example 6Mbps,12Mbps,24Mbps. "
           "Include every basic rate in supported rates. The 1, 2, 5.5 and 11 Mbps rates are 2.4 GHz only. "
           "Leave Rate unset on the AP configuration for hostapd defaults.",
    DATAPATH: "Select an existing OpenROS bridge for AP traffic, or leave bridge blank. "
              "Client isolation prevents direct forwarding between stations on the same AP. "
              "WDS Peer limits the AP to one 4-address station MAC and requires a bridge. "
              "Allowed Stations restricts access to specified MACs also permitted by the regular ACL. "
              "VLAN ID 1–4094 selects one untagged access VLAN on an existing filtering bridge. "
              "Its default PVID must be zero or the selected VLAN. Clear with zero. No WDS or remote override.",
    ACL: "Rules apply in order to one interface or all. Use accept or reject. Omit the MAC for a "
         "catch-all rule. Set client isolation on that rule for the entire BSS. "
         "Unmatched devices are accepted. A MAC mask can leave up to eight bits unspecified. "
         "Login counters cover observed authorizations on local APs during this boot. "
         "Disable affected APs before editing rules.",
    WIRELESS: "These local radios share assignments and activation with WiFi. Configure profiles under WiFi.",
    LEGACY_ACL: "Shared with WiFi access rules. Authentication=yes accepts and no rejects. "
                "Omit the MAC to match all remaining stations. A catch-all forwarding=no on an interface "
                "limits direct station-to-station forwarding for that entire AP.",
    RADIO: "Local radios and legacy bitrates advertised by each driver. No channel or network scan.",
    STATIONS: "Associated stations reported by the local driver. Byte and packet pairs list TX first. "
              "Throughput is calculated across consecutive reads 0.25 to 60 seconds apart.",
    NEIGHBORS: "Set the same neighbor group on compatible local RRM profiles. Add a named list of 2–16 approved "
               "local BSSIDs to limit exchanged reports. Dynamic groups can be refreshed. Only locally active "
               "OpenROS APs contribute their own hostapd reports.",
    RADIO_SETTINGS: "Limit AP activation to any, 2ghz or 5ghz and optionally exact comma-separated centers "
                    "in MHz. Set allowed-frequencies=any to remove the extra limit. Includes OpenROS CAP assignments. "
                    "Antenna masks are reported by the radio and do not indicate external antenna selection.",
    USAGE: "Local driver survey counters. Reset Counters marks an interval start for this frequency. "
           "Networks counts distinct local APs and authorized station uplinks on the measured frequency. "
           "Signal range is for authorized peers on the current channel only.",
    W60: "Assign an idle 802.11ad radio using mode ap or station, ssid, frequency, and a WPA2-PSK security "
         "profile. Station mode can pin peer-mac. APs can join a managed bridge. Region must match the driver. "
         "MTU applies while assigned and enabled. Disable then set mode=none to detach.",
    W60_STATION: "Authorized local 60 GHz peers. Reset Counters starts a per-peer interval in this view.",
    REGULATORY: "Effective Linux wireless regulatory domain and rules. FCC reflects the reported DFS region.",
    ALIGN: "RX and ACK signal for authorized peers. Last TX is elapsed time since an observed TX counter change. "
           "Frame sizes are byte deltas divided by packet deltas between reads. Reset Counters starts a local interval.",
    ALIGN_SETTINGS: "Restrict alignment results to one authorized station MAC and optionally one SSID. "
                    "Receive All includes all authorized peers matching the interface and SSID. "
                    "Optionally restrict the observed RSSI range in dBm, using none to remove either bound.",
}
HINTS[LEGACY_USAGE] = HINTS[USAGE]
for alias, original in ALIASES.items():
    SCHEMAS[alias] = SCHEMAS[original]
    HINTS[alias] = "Shared WiFi profile. " + HINTS[original]
SCHEMAS[LEGACY_SECURITY] = (EDIT, SCHEMAS[SECURITY][1] + " !mode !unicast-ciphers !group-ciphers")
SCHEMAS[LEGACY_CHANNEL] = (EDIT, SCHEMAS[CHANNEL][1].replace("channel-width", "width") + " extension-channel")
INLINE = "management-protection #group-key-update ?disable-pmkid " + profiles.SECURITY_FIELDS
SECURITY_SETTINGS = {k.lstrip("?#") for k in INLINE.split()}
BRIDGE_SETTINGS = {"bridge", "bridge-cost", "client-isolation", "vlan-id"}
CHANNEL_OVERRIDES = {"frequency", "band", "channel-width", "secondary-frequency", "country", *ports.CHAIN_KEYS}
SCHEMAS[CONFIG] = (EDIT, SCHEMAS[CONFIG][1] + " !interfaces bridge #bridge-cost #vlan-id ?client-isolation "
                   "!group-encryption !eap-accounting #frequency band channel-width #secondary-frequency country "
                   "chains tx-chains ?inherit-channel " + INLINE)
SCHEMAS[NETWORK] = SCHEMAS[CONFIG]
HINTS[NETWORK] = ("AP configuration with optional security and LAN overrides for this network only. "
                  "Choose a named datapath or specify a bridge here. Set the bridge cost from 1 to 65535. "
                  "Security settings inherit the named profile. Channel settings override the selected channel "
                  "for this configuration. Set inherit-channel=yes to remove all local channel overrides.")
HINTS[CONFIG] += " " + HINTS[NETWORK]
for _page in (CONFIG, NETWORK, CHANNEL, LEGACY_CHANNEL, NETWORK_RADIO):
    HINTS[_page] = HINTS.get(_page, HINTS[CHANNEL]) + ports.CHAIN_HINT
SCHEMAS[NETWORK_RADIO] = (EDIT, SCHEMAS[CHANNEL][1] + " !networks !interfaces")
SINGLE = {profiles.CAP_AAA, RADIO_SETTINGS, ALIGN_SETTINGS}
SECRET_FIELDS = {SECURITY: {"passphrase", "eap-password"}, LEGACY_SECURITY: {"passphrase", "eap-password"},
                 ports.CLIENT: {"password"}, **profiles.SECRET_FIELDS}
STATE = Path("/etc/openros/wifi.json")
RUN = Path("/run/openros-wifi")
NET = Path("/sys/class/net")
IFNAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
PROFILES = {
    **profiles.PROFILES,
    CHANNEL: ("channel", {"frequency", "country", "band", "channel-width", "secondary-frequency", "disabled", *ports.CHAIN_KEYS}),
    SECURITY: ("security", {"authentication-types", "passphrase", "management-protection", "group-key-update",
                         "disable-pmkid", "disabled", *profiles.SECURITY_KEYS, *ports.STATION_TLS}),
    DATAPATH: ("datapath", {*BRIDGE_SETTINGS, "disabled", "wds-peer", "allowed-stations"}),
    RATES: ("rates", {"basic-rates", "supported-rates"}),
    CONFIG: ("configuration", {"ssid", "channel", "security", "hide-ssid", "datapath", "max-clients",
                               "beacon-interval", "dtim-period", "multicast-enhance", "disabled", "rate",
                             *profiles.REFERENCES, *SECURITY_SETTINGS, *BRIDGE_SETTINGS, *CHANNEL_OVERRIDES}),
}

# The 7.24.8 wireless package uses bits 0–3 and 8–15 in its rate selectors.
# Store printable values. hostapd accepts integers in tenths of a megabit.
RATE_UNITS = {"1": 10, "2": 20, "5.5": 55, "11": 110, "6": 60, "9": 90,
              "12": 120, "18": 180, "24": 240, "36": 360, "48": 480, "54": 540}
CCK = {10, 20, 55, 110}


def _parse_rates(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 160 or not value.isprintable():
        raise ValueError("Enter a comma-separated rate list")
    units = set()
    for item in value.split(","):
        key = item.strip().lower().removesuffix("mbps")
        if key not in RATE_UNITS or RATE_UNITS[key] in units:
            raise ValueError("Invalid or duplicate WiFi legacy rate")
        units.add(RATE_UNITS[key])
    return units


def _format_rates(units):
    return ",".join(key + "Mbps" for key, n in RATE_UNITS.items() if n in units)


def _rate_sets(row, frequency=None):
    basic = _parse_rates(row.get("basic-rates"))
    supported = _parse_rates(row.get("supported-rates"))
    if not basic <= supported:
        raise ValueError("All basic rates must also be in supported rates")
    if frequency and frequency >= 5000 and supported & CCK:
        raise ValueError("A 5 GHz AP cannot use 1, 2, 5.5 or 11 Mbps")
    return basic, supported


def _rate_profile(data, config):
    return _profile(data, "rates", config["rate"]) if config.get("rate") else {}


def rate_report(basic, supported, frequency=None):
    if basic == supported == "":
        return {}
    first, second = _rate_sets({"basic-rates": basic, "supported-rates": supported}, frequency)
    return {"current-basic-rate-set": _format_rates(first), "current-rate-set": _format_rates(second)}


def _current_rates(data, config):
    rate = _rate_profile(data, config)
    return rate_report(rate.get("basic-rates", ""), rate.get("supported-rates", ""))


def _channel(freq):
    if type(freq) is int:
        if freq in range(2412, 2473, 5):
            return "g", (freq - 2407) // 5
        if freq in range(5180, 5241, 20) or freq in range(5745, 5806, 20):
            return "a", (freq - 5000) // 5
    raise ValueError("Unsupported WiFi center frequency")


def _channel_settings(row):
    """Return the fixed block and hostapd directives for one non-DFS channel."""
    ports.chain_limits(row)
    center = row.get("frequency")
    mode, channel = _channel(center)
    band = row.get("band", "2ghz" if mode == "g" else "5ghz")
    allowed = ("2ghz", "2ghz-g", "2ghz-n") if mode == "g" else ("5ghz", "5ghz-a", "5ghz-n", "5ghz-ac")
    if band not in allowed:
        raise ValueError("Choose a band matching the channel frequency")
    width = row.get("channel-width", "20mhz")
    if width not in ("20mhz", "40mhz", "80mhz"):
        raise ValueError("Expected 20mhz, 40mhz or 80mhz")
    if width != "20mhz" and (band in ("2ghz-g", "5ghz-a") or width == "80mhz" and
                             (mode != "a" or band == "5ghz-n")):
        raise ValueError("Wide channels require HT or VHT. 80 MHz requires 5 GHz VHT")
    first = 5745 if center >= 5745 else 5180
    above = (center-first) % 40 == 0
    if mode == "g" and width == "40mhz":
        secondary = row.get("secondary-frequency")
        if (type(secondary) is not int or secondary not in range(2412, 2473, 5)
                or abs(secondary - center) != 20):
            raise ValueError("HT40 on 2.4 GHz requires a valid secondary center exactly 20 MHz away")
        above = secondary > center
    second = None if width == "20mhz" else center + (20 if above else -20)
    if "secondary-frequency" in row and (type(row["secondary-frequency"]) is not int or second != row["secondary-frequency"]):
        raise ValueError("Secondary frequency must be the adjacent 20 MHz center in the same 40 MHz pair")
    block = [center] if second is None else [center, second]
    directives = []
    if second or band in ("2ghz-n", "5ghz-n", "5ghz-ac"):
        directives.extend(["ieee80211n=1", "wmm_enabled=1"])
    if second:
        directives.append("ht_capab=[HT40+]" if above else "ht_capab=[HT40-]")
    if width == "80mhz" or band == "5ghz-ac":
        directives.append("ieee80211ac=1")
        if width == "80mhz":
            block = list(range(first, first+61, 20))
            directives.extend(["vht_oper_chwidth=1", "vht_oper_centr_freq_seg0_idx=" + ("155" if first == 5745 else "42")])
        else:
            directives.extend(["vht_oper_chwidth=0", "vht_oper_centr_freq_seg0_idx="
                               + str(channel if not second else channel + (2 if above else -2))])
    return block, second, directives


def _profile(data, key, name):
    rows = data.get(key, [])
    if not isinstance(rows, list):
        raise ValueError("Invalid WiFi profile table")
    for row in rows:
        if not isinstance(row, dict) or "name" not in row:
            raise ValueError("Invalid WiFi profile entry")
        if row["name"] == name:
            return row
    raise ValueError("Unknown WiFi " + key + " profile")


def _effective_channel(data, config):
    channel = _profile(data, "channel", config["channel"])
    if not CHANNEL_OVERRIDES & config.keys():
        return channel
    result = dict(channel)
    if "frequency" in config or "channel-width" in config:
        result.pop("secondary-frequency", None)
    result.update({key: config[key] for key in CHANNEL_OVERRIDES & config.keys()})
    return result


def _profiles(data, interface):
    config = _profile(data, "configuration", interface["configuration"])
    datapath = _profile(data, "datapath", config["datapath"]) if config.get("datapath") else {}
    security = _profile(data, "security", config["security"])
    if SECURITY_SETTINGS & config.keys():
        security = {**security, **{k: config[k] for k in SECURITY_SETTINGS & config.keys()}}
    if BRIDGE_SETTINGS & config.keys():
        datapath = {k: config[k] for k in BRIDGE_SETTINGS & config.keys()}
    return config, _effective_channel(data, config), security, datapath


def _auth(row):
    auth = row.get("authentication-types", "wpa2-psk")
    choices = {"wpa2-psk": ("WPA-PSK", "disabled"), "wpa3-psk": ("SAE", "required"),
               "wpa2-eap": ("WPA-EAP", "allowed"),
               "wpa2-psk,wpa3-psk": ("WPA-PSK SAE", "allowed"),
               "wpa3-psk,wpa2-psk": ("WPA-PSK SAE", "allowed")}
    if not isinstance(auth, str) or auth not in choices:
        raise ValueError("Choose wpa2-psk, wpa3-psk, wpa2-psk,wpa3-psk or wpa2-eap")
    method, default = choices[auth]
    policy = row.get("management-protection", default)
    if (policy not in ("disabled", "allowed", "required") or method == "SAE" and policy != "required"
            or "SAE" in method and policy == "disabled"):
        raise ValueError("Invalid management protection for this authentication type")
    if "SAE" in method and ("|" in row["passphrase"] or row["passphrase"].strip() != row["passphrase"]):
        raise ValueError("SAE passwords cannot contain | or leading or trailing spaces")
    return method, policy


def _addresses_for(rule):
    address = rule["mac-address"].lower()
    if "mac-address-mask" not in rule:
        return (address,)
    mask = rule["mac-address-mask"]
    if not isinstance(mask, str) or not MAC.fullmatch(mask.lower()):
        raise ValueError("Use six hexadecimal MAC mask octets")
    bits = int(mask.replace(":", ""), 16)
    if not bits & (1 << 40) or bits.bit_count() < 40:
        raise ValueError("Keep the unicast bit fixed and at most eight MAC address bits variable")
    base = int(address.replace(":", ""), 16) & bits
    values = [base]
    for position in range(48):
        bit = 1 << position
        if not bits & bit:
            values.extend([v | bit for v in values])
    return tuple(v.to_bytes(6, "big").hex(":") for v in values if v)


def _lookup(data, interface):
    entries = {}
    for rule in data.get("access-list", []):
        if rule.get("disabled") or rule["interface"] not in ("all", interface):
            continue
        if not rule.get("mac-address"):
            return entries, rule
        for address in _addresses_for(rule):
            entries.setdefault(address, rule)
    return entries, None


def _rules(data, interface):
    entries, catchall = _lookup(data, interface)
    default = catchall["action"] if catchall else "accept"
    return default, sorted(mac for mac, rule in entries.items() if rule["action"] != default)


def _isolated(data, interface):
    for rule in data.get("access-list", []):
        if rule.get("disabled") or rule["interface"] not in ("all", interface):
            continue
        if not rule.get("mac-address"):
            return rule.get("forwarding", True) is False
    return False


def _station_list(value):
    if not isinstance(value, str) or len(value) > 18 * 128:
        raise ValueError("Supply up to 128 permitted station MAC addresses")
    names = [profiles._station(item.strip()) for item in value.split(",")]
    if len(names) != len(set(names)) or len(names) > 128:
        raise ValueError("Supply up to 128 unique permitted station MAC addresses")
    return names


def _country(value, dev=None):
    if not isinstance(value, str) or not re.fullmatch("[A-Za-z]{2}", value):
        raise ValueError("Use a two-letter country code")
    if dev:
        phy = _text(NET / ports._device(dev) / "phy80211" / "index")
        domains = {r["radio"]: r["country"] for r in reports.regulatory(_id)}
        if not phy.isdecimal() or domains.get("phy#" + phy, domains.get("global")) != value.upper():
            raise ValueError("The selected country must match the current radio regulatory domain")
    return value.upper()


def _extra(data, config):
    return {key: _profile(data, key, config[key]) for key in profiles.REFERENCES if config.get(key)}


def _band(data, frequency):
    selected = data.get("wifi-band", "any")
    allowed = data.get("allowed-frequencies", "any")
    return (selected in ("any", "2ghz" if frequency < 5000 else "5ghz")
            and (allowed == "any" or str(frequency) in allowed.split(",")))


def _validate_options(data):
    if data.get("wifi-band", "any") not in ("any", "2ghz", "5ghz"):
        raise ValueError("Choose any, 2ghz or 5ghz")
    allowed = data.get("allowed-frequencies", "any")
    if allowed != "any":
        if not isinstance(allowed, str) or not re.fullmatch(r"[0-9]{4}(?:,[0-9]{4}){0,16}", allowed):
            raise ValueError("Use any or comma-separated AP frequencies in MHz")
        if len(set(allowed.split(","))) != len(allowed.split(",")):
            raise ValueError("Duplicate AP frequency")
        for freq in map(int, allowed.split(",")):
            _channel(freq)
            if not _band(data, freq):
                raise ValueError("Choose AP frequencies within the selected band")
    row = data.get("alignment", {})
    if (not isinstance(row, dict) or row.keys() - {"filter-mac-address", "ssid-all", "ssid", "interface", "receive-all",
                                                   "minimum-rssi", "maximum-rssi"}
            or type(row.get("receive-all", True)) is not bool
            or not row.get("receive-all", True) and not row.get("filter-mac-address")
            or type(row.get("ssid-all", True)) is not bool):
        raise ValueError("Invalid alignment filter")
    if "filter-mac-address" in row:
        profiles._station(row["filter-mac-address"])
    for field in ("minimum-rssi", "maximum-rssi"):
        if field in row and (not isinstance(row[field], str) or not re.fullmatch(r"0|-[1-9][0-9]{0,2}", row[field])
                             or int(row[field]) < -127):
            raise ValueError("Use RSSI values in -127..0 dBm")
    if int(row.get("minimum-rssi", "-127")) > int(row.get("maximum-rssi", "0")):
        raise ValueError("Set minimum RSSI no higher than maximum RSSI")
    if "interface" in row:
        ports._device(row["interface"])
    ssid = row.get("ssid", "")
    if (not isinstance(ssid, str) or not ssid.isprintable() or len(ssid.encode()) > 32
            or not row.get("ssid-all", True) and not ssid):
        raise ValueError("Select an SSID or enable SSID All")


def validate_settings(data):
    if (not isinstance(data, dict) or set(data) - {"datapath", "access-list", "rates", "wifi-band", "alignment",
                                                 "multi-passphrase", "ports", "quick", "gateways", "allowed-frequencies",
                                                 "neighbor-groups",
                                                 *profiles.REFERENCES} !=
            {"schema", "interfaces", "channel", "security", "configuration"}
            or type(data["schema"]) is not int or data["schema"] != 1):
        raise ValueError("Invalid WiFi settings")
    _validate_options(data)
    ids = set()
    _validate_groups(data, ids)
    for path, (key, fields) in PROFILES.items():
        rows = data.get(key, [])
        if not isinstance(rows, list) or len(rows) > 256:
            raise ValueError("Invalid WiFi profile list")
        used = set()
        for row in rows:
            if (not isinstance(row, dict) or row.keys() - fields - {".id", "name", "comment"}
                    or not isinstance(row.get(".id"), str) or not re.fullmatch(r"\*[0-9A-F]{8}", row[".id"])
                    or row[".id"] in ids):
                raise ValueError("Invalid WiFi profile")
            ids.add(row[".id"])
            name, comment = row.get("name"), row.get("comment", "")
            if (not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", name)
                    or name in used or name == "none" or not isinstance(comment, str)
                    or not comment.isprintable() or len(comment) > 256):
                raise ValueError("Invalid or duplicate WiFi profile name or comment")
            used.add(name)
            for flag in ("disabled", "client-isolation", "disable-pmkid", "multicast-enhance"):
                if flag in row and type(row[flag]) is not bool:
                    raise ValueError("Expected a boolean for " + flag)
            for field, low, high in (("group-key-update", 30, 86400), ("max-clients", 1, 2007), ("vlan-id", 1, 4094),
                                     ("beacon-interval", 15, 65535), ("dtim-period", 1, 255)):
                if field in row and (type(row[field]) is not int or not low <= row[field] <= high):
                    raise ValueError(f"Expected {field} in {low}..{high}")
            if path in (CONFIG, DATAPATH) and "vlan-id" in row and (not row.get("bridge") or row.get("wds-peer")):
                raise ValueError("An AP access VLAN requires a local bridge without four-address WDS")
            if path in profiles.PROFILES:
                profiles.validate(path, row, lambda kind, ref: _profile(data, kind, ref))
            elif path == CHANNEL:
                _channel_settings(row)
                if "country" in row:
                    _country(row["country"])
            elif path == SECURITY:
                password = row.get("passphrase")
                if ports.STATION_TLS & row.keys():
                    if row.get("authentication-types") != "wpa2-eap":
                        raise ValueError("Station TLS options require WPA2 Enterprise")
                    ports._validate_tls(ports._tls_values(row))
                if row.get("authentication-types") == "wpa2-eap":
                    if "passphrase" in row:
                        raise ValueError("Enterprise security profiles cannot store a personal passphrase")
                elif not isinstance(password, str) or not re.fullmatch(r"[ -~]{12,63}", password):
                    raise ValueError("A passphrase of 12–63 printable ASCII characters is required")
                profiles.security(row, *_auth(row))
            elif path == DATAPATH:
                bridge = row.get("bridge", "")
                if "bridge-cost" in row and (not bridge or type(row["bridge-cost"]) is not int
                                               or not 1 <= row["bridge-cost"] <= 65535):
                    raise ValueError("Bridge cost requires a bridge and a cost from 1 to 65535")
                if not isinstance(bridge, str) or bridge and (not IFNAME.fullmatch(bridge) or bridge == "lo"):
                    raise ValueError("Expected an existing bridge name")
                if "wds-peer" in row:
                    profiles._station(row["wds-peer"])
                    if not bridge or row.get("client-isolation"):
                        raise ValueError("4-address operation requires a bridge and no isolation")
                if "allowed-stations" in row:
                    _station_list(row["allowed-stations"])
                    if row.get("wds-peer"):
                        raise ValueError("WDS Peer already limits the AP to one station")
            elif path == RATES:
                _rate_sets(row)
            else:
                ssid = row.get("ssid")
                if (not isinstance(ssid, str) or not ssid.isprintable() or not 1 <= len(ssid.encode()) <= 32
                        or type(row.get("hide-ssid", False)) is not bool):
                    raise ValueError("Expected a printable SSID of 1–32 bytes and a boolean hide-ssid")
                for kind in ("channel", "security"):
                    _profile(data, kind, row.get(kind))
                if any(not isinstance(row.get(key, ""), str) for key in profiles.REFERENCES):
                    raise ValueError("Expected a WiFi profile name")
                extras = _extra(data, row)
                _, channel, sec, dp = _profiles(data, {"configuration": name})
                _channel_settings(channel)
                if "country" in channel:
                    _country(channel["country"])
                if ports.STATION_TLS & sec.keys():
                    raise ValueError("Choose an AP security profile without station credentials")
                if BRIDGE_SETTINGS & row.keys():
                    if row.get("datapath"):
                        raise ValueError("Use a named datapath or inline bridge settings")
                    if dp.get("bridge"):
                        ports._device(dp["bridge"])
                    if "bridge-cost" in dp and (not dp.get("bridge") or type(dp["bridge-cost"]) is not int
                                                  or not 1 <= dp["bridge-cost"] <= 65535):
                        raise ValueError("Bridge cost requires a bridge and a cost from 1 to 65535")
                profiles.security(sec, *_auth(sec))
                if sec.get("ft-enabled") and profiles.additional(data, sec):
                    raise ValueError("FT cannot be combined with additional credentials")
                enterprise = sec.get("authentication-types") == "wpa2-eap"
                if enterprise != ("aaa" in extras):
                    raise ValueError("Select an AAA profile exactly when using WPA2 Enterprise")
                hs = extras.get("interworking", {})
                if hs.get("hotspot-2-0"):
                    if not enterprise or _auth(sec)[1] == "disabled":
                        raise ValueError("Hotspot 2.0 requires enterprise security with management protection")
                    if hs.get("dgaf") is False and row.get("multicast-enhance"):
                        raise ValueError("Do not combine disabled DGAF with multicast conversion")
                if row.get("datapath"):
                    _profile(data, "datapath", row["datapath"])
                elif not isinstance(row.get("datapath", ""), str):
                    raise ValueError("Expected a datapath name")
                if not isinstance(row.get("rate", ""), str):
                    raise ValueError("Expected a WiFi rate profile name")
                if row.get("rate"):
                    _rate_sets(_rate_profile(data, row), channel["frequency"])
    credentials = set()
    for key in data.get("multi-passphrase", []):
        if key.get("disabled"):
            continue
        pair = key["security"], key["passphrase"]
        if pair in credentials and any("expires" in r and (r["security"], r["passphrase"]) == pair
                                       and not r.get("disabled") for r in data["multi-passphrase"]):
            raise ValueError("Timed credentials require a unique passphrase within the security profile")
        credentials.add(pair)
    rules = data.get("access-list", [])
    if not isinstance(rules, list) or len(rules) > 512:
        raise ValueError("Excessive WiFi access rules")
    address_count = 0
    for row in rules:
        if (not isinstance(row, dict) or row.keys() - {".id", "interface", "mac-address", "action", "disabled", "comment",
                                                      "forwarding", "mac-address-mask"}
                or type(row.get("forwarding", True)) is not bool
                or "forwarding" in row and row.get("mac-address")
                or not isinstance(row.get(".id"), str) or not re.fullmatch(r"\*[0-9A-F]{8}", row[".id"])
                or row[".id"] in ids or type(row.get("disabled", False)) is not bool
                or not isinstance(row.get("interface"), str) or not IFNAME.fullmatch(row["interface"])
                or row["interface"] == "lo" or row.get("action") not in ("accept", "reject")
                or not isinstance(row.get("comment", ""), str) or len(row.get("comment", "")) > 256
                or not row.get("comment", "").isprintable()):
            raise ValueError("Invalid WiFi access rule")
        ids.add(row[".id"])
        mac = row.get("mac-address", "")
        if not isinstance(mac, str) or mac and (not MAC.fullmatch(mac.lower()) or int(mac[:2], 16) & 1
                                                or mac == "00:00:00:00:00:00"):
            raise ValueError("Use a unicast MAC address or omit it for a catch-all rule")
        if "mac-address-mask" in row and not mac:
            raise ValueError("A MAC address mask requires a station address")
        if mac:
            address_count += len(_addresses_for(row))
        if address_count > 4096:
            raise ValueError("The expanded access list exceeds 4096 station addresses")
    if not isinstance(data["interfaces"], list) or len(data["interfaces"]) > 128:
        raise ValueError("Invalid WiFi interface list")
    seen = set()
    nas_ids = set()
    for row in data["interfaces"]:
        if (not isinstance(row, dict) or set(row) - {"mtu"} != {"name", "mac-address", "configuration", "disabled"}
                or "mtu" in row and (type(row["mtu"]) is not int or not 1280 <= row["mtu"] <= 2304)
                or not isinstance(row["name"], str) or not IFNAME.fullmatch(row["name"])
                or not isinstance(row["mac-address"], str) or not MAC.fullmatch(row["mac-address"])
                or type(row["disabled"]) is not bool or row["name"] in seen):
            raise ValueError("Invalid WiFi interface assignment")
        seen.add(row["name"])
        selected = _profiles(data, row)
        if not row["disabled"]:
            nas = selected[2].get("ft-nas-identifier")
            if nas:
                if nas in nas_ids:
                    raise ValueError("Use a unique FT NAS identifier per active AP or omit it")
                nas_ids.add(nas)
            if any(p.get("disabled") for p in (*selected, *_extra(data, selected[0]).values())):
                raise ValueError("An active AP cannot reference a disabled profile")
            if not all(_band(data, frequency) for frequency in _channel_settings(selected[1])[0]):
                raise ValueError("The local radio band policy excludes this AP")
    ports.validate(data, ids)
    if "quick" in data:
        from openros_quick import validate_owners
        validate_owners(data)
    if "gateways" in data:
        from openros_quick_network import validate
        validate(data)


@contextmanager
def _mutex():
    RUN.mkdir(mode=0o700, exist_ok=True)
    with (RUN / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


@contextmanager
def _locked():
    with _mutex():
        data = (json.loads(STATE.read_text()) if STATE.exists() else
                {"schema": 1, "interfaces": [], "channel": [], "security": [], "configuration": []})
        validate_settings(data)
        for key, _ in PROFILES.values():
            data.setdefault(key, [])
        data.setdefault("access-list", [])
        if sys.argv[1:] != ["--worker"]:
            ensure_policy()
        yield data


def _public(path, row):
    result = {k: v for k, v in row.items() if k not in ("passphrase", "secret", "eap-password")}
    if path != RATES:
        result.setdefault("disabled", False)
    if path == CHANNEL:
        result.setdefault("band", "2ghz" if row["frequency"] < 5000 else "5ghz")
        result.setdefault("channel-width", "20mhz")
        result["skip-dfs-channels"] = "all"
        secondary = _channel_settings(row)[1]
        if secondary:
            result["secondary-frequency"] = secondary
    elif path == SECURITY:
        result.setdefault("authentication-types", "wpa2-psk")
        if ports.STATION_TLS & row.keys():
            result.update({"eap-methods": row.get("eap-methods", "eap-tls"), "tls-mode": "verify-certificate",
                           "eap-password-set": bool(row.get("eap-password"))})
        result.update({"encryption": "ccmp", "group-encryption": "ccmp", "has-passphrase": bool(row.get("passphrase")),
                       "management-protection": _auth(row)[1]})
    elif path == profiles.AAA:
        result["secret-set"] = bool(row.get("secret"))
        for key, value in (("accounting", False), ("allow-cap", False), ("authentication-port", 1812),
                           ("accounting-port", 1813)):
            result.setdefault(key, value)
    elif path == profiles.MULTI:
        result["has-passphrase"] = True
        result["key-id"] = profiles.key_identifier(row)
        expiry = profiles.expiry(row)
        result["expired"] = bool(expiry and expiry <= time.time())
    elif path == profiles.STEER and profiles.transitions(row):
        threshold, dwell, period, count = profiles.transitions(row)
        result.update({"transition-threshold": str(threshold), "transition-threshold-time": str(dwell) + "s",
                       "transition-request-count": count, "transition-time": "unlimited"})
        name = "transition-threshold-period" if "transition-threshold-period" in row else "transition-request-period"
        result[name] = str(period) + "s"
    elif path == CONFIG:
        result["mode"] = "ap"
        result.setdefault("hide-ssid", False)
    elif path == DATAPATH:
        result.setdefault("client-isolation", False)
    elif path == LEGACY_ACL:
        result["authentication"] = result.pop("action") == "accept"
    elif path == ACL and "forwarding" in result:
        result["client-isolation"] = not result.pop("forwarding")
    return result


def _id(*parts):
    return "*" + hashlib.sha256("/".join(parts).encode()).hexdigest()[:8].upper()


def _identity(row):
    return _id(row["name"], row["mac-address"])


def _text(path):
    try:
        return path.read_text().strip()
    except OSError:
        return ""


def _iw(name, *args):
    # Only fixed read operations on enumerated wireless interfaces.
    if not IFNAME.fullmatch(name):
        raise ValueError("Invalid WiFi interface")
    try:
        proc = subprocess.run(["iw", "dev", name, *args], capture_output=True, text=True,
                              errors="replace", timeout=2)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return proc.stdout if not proc.returncode else ""


HW_CAPS = {
    "ap": r"^\s*\*\s+AP\s*$", "station": r"^\s*\*\s+managed\s*$",
    "mesh": r"^\s*\*\s+mesh point\s*$", "vlan": r"^\s*\*\s+AP/VLAN\s*$",
    "ht": r"^\s*HT (?:TX/RX )?MCS", "vht": r"^\s*VHT Capabilities",
    "he-ap": r"^\s*HE Iftypes:.*\bAP\b", "eht-ap": r"^\s*EHT Iftypes:.*\bAP\b",
    "ccmp": r"^\s*\*\s+CCMP-128\b", "gcmp": r"^\s*\*\s+GCMP-128\b",
}


def _driver_info(phy):
    """Read capabilities per band, without changing interface mode or scanning."""
    if not re.fullmatch(r"phy[0-9]{1,8}", phy):
        return ""
    try:
        result = subprocess.run(["iw", "phy", phy, "info"], capture_output=True, text=True, errors="replace",
                                timeout=2, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout if not result.returncode else ""


def _hardware(info):
    return sorted(key for key, pattern in HW_CAPS.items() if re.search(pattern, info, re.MULTILINE))


def _driver_rates(phy, info=None):
    if info is None:
        info = _driver_info(phy)
    frequencies = {}
    for band in re.split(r"(?m)^[ \t]*Band \d+:[ \t]*$", info)[1:]:
        units = set()
        for value in re.findall(r"(?m)^[ \t]*\*[ \t]+(\d+(?:\.\d+)?) Mbps\b", band):
            key = value.removesuffix(".0")
            if key in RATE_UNITS:
                units.add(RATE_UNITS[key])
        for freq, flags in re.findall(r"(?m)^[ \t]*\*[ \t]+(\d{4}) MHz\b(.*)$", band):
            if "(disabled)" not in flags and units:
                frequencies[int(freq)] = units
    return frequencies


def _rate_lines(data, config, phy):
    selected = _rate_profile(data, config)
    if not selected:
        return []
    freq = _effective_channel(data, config)["frequency"]
    basic, supported = _rate_sets(selected, freq)
    available = _driver_rates(phy).get(freq, set())
    if not supported <= available:
        raise ValueError("The radio does not report every requested rate on the chosen channel")
    return ["basic_rates=" + " ".join(map(str, sorted(basic))),
            "supported_rates=" + " ".join(map(str, sorted(supported)))]


def _radios():
    result = {}
    for dev in sorted(NET.iterdir()):
        if not IFNAME.fullmatch(dev.name) or not (dev / "phy80211").is_dir():
            continue
        phy = (dev / "phy80211").resolve()
        mac = _text(dev / "address").lower()
        if not MAC.fullmatch(mac):
            continue
        info = _iw(dev.name, "info")
        mode = re.search(r"(?m)^\s*type (\S+)", info)
        freq = re.search(r"(?m)^\s*channel \d+ \((\d+) MHz\)", info)
        power = re.search(r"(?m)^\s*txpower (-?\d+(?:\.\d+)? dBm)", info)
        ident = _id(dev.name, mac)
        result[ident] = {".id": ident, "interface": dev.name, "radio-mac": mac, "radio": phy.name,
                         "phy-id": _text(phy / "index"), "mode": mode[1] if mode else "",
                         "frequency": freq[1] if freq else "",
                         "tx-power": power[1] if power else "",
                         "driver": (dev / "device/driver").resolve().name if (dev / "device/driver").exists() else ""}
    return result


def _stations(radio, average=False):
    name = radio["interface"]
    tags = {"signal": "signal", "connected time": "uptime", "rx bytes": "rx-bytes", "tx bytes": "tx-bytes",
            "rx bitrate": "rx-rate", "tx bitrate": "tx-rate", "authorized": "authorized",
            "rx packets": "rx-packets", "tx packets": "tx-packets", "tx retries": "tx-retries",
            "tx failed": "tx-failed", "inactive time": "last-activity", "MFP": "mfp"}
    if average:
        tags["WMM/WME"] = "wmm-enabled"
        tags["expected throughput"] = "p-throughput"
        tags["signal avg"] = "avg-signal"
        tags["last ack signal"] = "ack"
        tags["avg ack signal"] = "avg-ack"
    current = None
    for line in _iw(name, "station", "dump").splitlines():
        if line.startswith("Station "):
            if current:
                yield current
            mac = line.split()[1].lower()
            current = ({".id": _id(name, mac), "interface": name, "mac-address": mac}
                       if MAC.fullmatch(mac) else None)
        elif current:
            key, _, value = line.strip().partition(":")
            if key in tags:
                current[tags[key]] = value.strip()
    if current:
        yield current


def _paths(ident):
    return RUN / (ident[1:] + ".pid"), RUN / (ident[1:] + ".conf")


def _owner(ident):
    """Hold a pidfd before inspecting the process. Never signal a recycled PID."""
    pidfile, config = _paths(ident)
    raw = _text(pidfile)
    if not re.fullmatch(r"[1-9][0-9]{0,7}", raw):
        return None
    proc = Path("/proc") / raw
    try:
        fd = os.pidfd_open(int(raw))
    except ProcessLookupError:
        return None
    try:
        if ((proc / "exe").resolve().name == "hostapd"
                and os.fsencode(config) in (proc / "cmdline").read_bytes().split(b"\0")):
            return fd
    except FileNotFoundError:
        pass
    except Exception:
        os.close(fd)
        raise
    os.close(fd)
    return None


def _running(ident):
    fd = _owner(ident)
    if fd is None:
        return False
    os.close(fd)
    return True


def _stop(ident):
    fd = _owner(ident)
    if fd is not None:
        try:
            with suppress(ProcessLookupError):
                signal.pidfd_send_signal(fd, signal.SIGTERM)
            if not select.select([fd], [], [], 3)[0]:
                raise ValueError("Timed out stopping the access point")
        finally:
            os.close(fd)
    for suffix in (".pid", ".conf", ".acl", ".guest-acl", ".psk", ".expiry", ".steer", ".advice", ".throughput",
                   ".listen"):
        file = RUN / (ident[1:] + suffix)
        file.unlink(missing_ok=True)
    directory = RUN / (ident[1:] + ".rrm")
    ports._restore_mtu(directory)
    ports.restore_chains(directory)


def _vlan_ready(bridge, vid):
    settings = NET / bridge / "bridge"
    pvid = _text(settings / "default_pvid") or _text(settings / "vlan_default_pvid")
    if not pvid:
        from openros_network import command
        links = json.loads(command("ip", "-j", "-d", "link", "show", "dev", bridge))
        if len(links) == 1 and links[0].get("ifname") == bridge:
            pvid = str(links[0].get("linkinfo", {}).get("info_data", {}).get("vlan_default_pvid", ""))
    if _text(settings / "vlan_filtering") != "1" or pvid not in ("0", str(vid)):
        raise ValueError("Choose a VLAN-filtering bridge with default PVID zero or the selected VLAN ID")


def _confirmed_vlan(name, dp):
    if "vlan-id" not in dp:
        return None
    with suppress(ValueError, OSError, subprocess.TimeoutExpired):
        _vlan_ready(dp["bridge"], dp["vlan-id"])
        if ((NET / name / "master").resolve() == (NET / dp["bridge"]).resolve()
                and ports._access_vlan(name, dp["vlan-id"])):
            return dp["vlan-id"]
    return None


def _attach_vlan(name, bridge, vid):
    from openros_network import command
    _vlan_ready(bridge, vid)
    if (NET / name / "master").resolve() != (NET / bridge).resolve():
        raise ValueError("The radio did not join its authorized VLAN bridge")
    if not ports._access_vlan(name, vid):
        # A bridge with default PVID zero initially denies all untagged traffic.
        # Never remove or replace another actor's membership.
        current = json.loads(command("bridge", "-j", "vlan", "show", "dev", name))
        if any(r.get("vlans") for r in current):
            raise ValueError("Unexpected AP bridge membership")
        command("bridge", "vlan", "add", "dev", name, "vid", vid, "pvid", "untagged")
    if not ports._access_vlan(name, vid) or (NET / name / "master").resolve() != (NET / bridge).resolve():
        raise ValueError("Unable to confirm the AP access VLAN")


def _directives(data, binding, config, security, datapath):
    name = binding["name"]
    method, protection = _auth(security)
    key_mgmt = method + " FT-PSK" if security.get("ft-enabled") else method
    lines = ["auth_algs=1", "wpa=2", "wpa_key_mgmt=" + key_mgmt, "rsn_pairwise=CCMP",
             "ieee80211w=" + str(("disabled", "allowed", "required").index(protection))]
    lines.extend(profiles.security(security, method, protection, binding["mac-address"]))
    prefix = _identity(binding)[1:]
    if "WPA-PSK" in method:
        lines.extend(profiles.psk_lines(data, config, security, RUN / (prefix + ".psk"), name))
    extras = _extra(data, config)
    lines.extend(profiles.directives(extras, binding, config["ssid"]))
    # A private local socket also supplies negotiated station details for
    # registration-table. Only the fixed requests in this provider reach it.
    directory = RUN / (prefix + ".rrm")
    directory.mkdir(mode=0o700, exist_ok=True)
    (directory / "ctrl").mkdir(mode=0o700, exist_ok=True)
    lines.append("ctrl_interface=" + str(directory / "ctrl"))
    if "SAE" in method:
        # SAE requires the password itself. Validation excludes line breaks,
        # separators and qualifiers. The config is private and ephemeral.
        lines.extend(["sae_password=" + security["passphrase"], "sae_require_mfp=1"])
    if config.get("multicast-enhance"):
        lines.append("multicast_to_unicast=1")
    for field, option in (("beacon-interval", "beacon_int"), ("dtim-period", "dtim_period"),
                          ("max-clients", "max_num_sta")):
        if field in config:
            lines.append(f"{option}={config[field]}")
    if "group-key-update" in security:
        lines.append(f"wpa_group_rekey={security['group-key-update']}")
    if security.get("disable-pmkid") or (RUN / (prefix + ".expiry")).exists():
        lines.append("disable_pmksa_caching=1")
    if (datapath.get("client-isolation") or _isolated(data, name)
            or any(r.get("isolation") for r in profiles.additional(data, security))):
        if datapath.get("wds-peer"):
            raise ValueError("Station isolation conflicts with four-address bridging")
        lines.append("ap_isolate=1")
    bridge = datapath.get("bridge")
    if bridge:
        saved = network()
        if (bridge == name or not (NET / bridge / "bridge").is_dir()
                or saved["links"].get(bridge, {}).get("kind") != "bridge"):
            raise ValueError("Select an existing OpenROS bridge")
        if "vlan-id" in datapath:
            _vlan_ready(bridge, datapath["vlan-id"])
        if (name in saved["ports"] or name in saved["servers"] or saved["dhcp"].get(name)
                or Path(f"/run/udhcpc.{name}.pid").exists()
                or any(dev == name for dev, _ in saved["addresses"])):
            raise ValueError("Use an unassigned radio. Configure addresses and DHCP on the bridge.")
        proc = subprocess.run(["ip", "-j", "address", "show", "dev", name], text=True,
                              capture_output=True, timeout=2)
        addresses = json.loads(proc.stdout or "[]")
        if (proc.returncode or len(addresses) != 1 or addresses[0].get("ifname") != name
                or any(a.get("scope") != "link" for a in addresses[0].get("addr_info", []))):
            raise ValueError("Refusing to bridge a radio with active network addresses")
        # hostapd manages membership for the lifetime of this AP. Never
        # create a bridge or adopt an interface that already has a master.
        lines.append("bridge=" + bridge)
    default, exceptions = _rules(data, name)
    if "allowed-stations" in datapath:
        selected = _station_list(datapath["allowed-stations"])
        effective = [addr for addr in selected if (default == "reject") == (addr in exceptions)]
        if not effective:
            raise ValueError("Every permitted station is rejected by the existing access rules")
        default, exceptions = "reject", effective
    if datapath.get("wds-peer"):
        peer = datapath["wds-peer"].lower()
        if (default == "reject") != (peer in exceptions):
            raise ValueError("Peer is rejected by the AP access rules")
        default, exceptions = "reject", [peer]
        lines.extend(["wds_sta=1", "wds_bridge=" + bridge])
    if default == "reject" or exceptions:
        acl = RUN / (_identity(binding)[1:] + ".acl")
        atomic(acl, "".join(mac + "\n" for mac in exceptions))
        if default == "reject":
            lines.extend(["macaddr_acl=1", "accept_mac_file=" + str(acl)])
        else:
            lines.extend(["macaddr_acl=0", "deny_mac_file=" + str(acl)])
    return "\n".join(lines) + "\n"


def _start(data, binding):
    # Hold the network manager's lock through hostapd's bridge attachment
    # so that an OpenROS edit cannot remove the bridge during startup.
    with Path("/run/openros-network.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        _start_locked(data, binding)


def _start_locked(data, binding):
    ident = _identity(binding)
    if _running(ident):
        return
    radio = _radios().get(ident)
    name = binding["name"]
    if not radio or radio["interface"] != name or radio["radio-mac"] != binding["mac-address"]:
        raise ValueError("Assigned WiFi radio is unavailable")
    if (radio["mode"] != "managed" or _text(NET / name / "carrier") == "1"
            or (NET / name / "master").exists() or _iw(name, "link").strip() != "Not connected."):
        raise ValueError("Use a dedicated, disconnected WiFi interface in managed mode")
    if not shutil.which("hostapd") or not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise ValueError("Hostapd or safe process control unavailable")
    config, channel, security, datapath = _profiles(data, binding)
    _stop(ident)
    mode, number = _channel(channel["frequency"])
    ssid = config["ssid"].encode()
    guest = None
    try:
        rate_lines = _rate_lines(data, config, radio["radio"])
        block, _, channel_lines = _channel_settings(channel)
        if channel_lines:
            info = _driver_info(radio["radio"])
            for freq in block:
                entry = re.search(r"(?m)^\s*\*\s+" + str(freq) + r" MHz\b(.*)$", info)
                if not entry or re.search(r"disabled|no IR|radar detection", entry[1], re.I):
                    raise ValueError("The radio does not permit AP operation across this channel block")
        directives = _directives(data, binding, config, security, datapath)
        if channel_lines:
            directives += "\n".join(channel_lines) + "\n"
        if channel.get("country"):
            directives += "country_code=" + _country(channel["country"], name) + "\nieee80211d=1\n"
        if rate_lines:
            directives += "\n".join(rate_lines) + "\n"
        if data.get("quick"):
            import openros_quick as quick
            guest = quick.guest_assignment(data, binding)
            if guest:
                directives += quick.guest_config(data, binding, guest)
    except ValueError:
        _stop(ident)
        raise
    except (OSError, subprocess.TimeoutExpired):
        _stop(ident)
        raise ValueError("Could not inspect the WiFi interface before activation") from None
    pidfile, private = _paths(ident)
    pidfile.unlink(missing_ok=True)
    try:
        ports.apply_chains(channel, name, binding["mac-address"], RUN / (ident[1:] + ".rrm"))
        if "mtu" in binding:
            ports._radio_mtu({"interface": name, "local-mac": binding["mac-address"], "mtu": binding["mtu"]},
                             RUN / (ident[1:] + ".rrm"))
        atomic(private, f"interface={name}\ndriver=nl80211\nhw_mode={mode}\nchannel={number}\n"
               f"ssid2={ssid.hex()}\nignore_broadcast_ssid={int(config.get('hide-ssid', False))}\n"
               + directives)
        proc = subprocess.run(["hostapd", "-B", "-P", str(pidfile), str(private)],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
        if (proc.returncode or not _running(ident)
                or datapath.get("bridge") and (NET / name / "master").resolve() != (NET / datapath["bridge"]).resolve()):
            raise ValueError("Access point startup failed. Check radio capabilities and channel restrictions.")
        if "vlan-id" in datapath:
            _attach_vlan(name, datapath["bridge"], datapath["vlan-id"])
        if datapath.get("bridge-cost"):
            from openros_network import command
            command("bridge", "link", "set", "dev", name, "cost", str(datapath["bridge-cost"]))
        if guest:
            from openros_network import command
            if (NET / guest["name"] / "master").resolve() != (NET / guest["bridge"]).resolve():
                raise ValueError("Guest BSS could not join the designated bridge")
            command("bridge", "link", "set", "dev", guest["name"], "isolated", "on")
            if not quick.guest_active(guest):
                raise ValueError("Guest BSS isolation unavailable")
        if (RUN / (ident[1:] + ".expiry")).exists():
            directory = RUN / (ident[1:] + ".rrm")
            if ports._control(directory, name, "RELOAD_WPA_PSK") != ["OK"]:
                raise ValueError("Expiring credentials require live PSK reload")
        if profiles.transitions(_extra(data, config).get("steering", {})):
            atomic(RUN / (ident[1:] + ".steer"), name)
        if not _cap_owner(ident) and any(not rule.get("disabled") and rule["interface"] in ("all", name)
                                        for rule in data.get("access-list", [])):
            atomic(RUN / (ident[1:] + ".listen"), name)
        ensure_policy()
    except (ValueError, OSError, subprocess.TimeoutExpired):
        _stop(ident)
        raise ValueError("Access point startup failed. Check radio capabilities and channel restrictions.") from None


def _guest_links(data):
    if not any("guest" in owner for owner in data.get("quick", {}).values()):
        return {}
    from openros_quick import guest_assignment, guest_active
    result = {}
    for binding in data["interfaces"]:
        guest = guest_assignment(data, binding)
        if not guest:
            continue
        ready = _running(_identity(binding)) and guest_active(guest)
        result[guest["name"]] = {"master": binding["name"], "ssid": guest["ssid"], "bridge": guest["bridge"],
                                 "client-isolation": True, "max-clients": guest["limit"], "disabled": False,
                                 "status": "guest" if ready else "guest unavailable", "running": ready}
    return result


def _interfaces(data, radios):
    bindings = {_identity(r): r for r in data["interfaces"]}
    guests = _guest_links(data)
    antennas = {}
    result = []
    for ident in sorted(radios.keys() | bindings.keys()):
        radio = radios.get(ident, {})
        assigned = bindings.get(ident, {})
        disabled = assigned.get("disabled", True)
        active = _running(ident)
        status = "unavailable" if not radio else "running" if active else "disabled" if disabled else "stopped"
        remote = _cap_owner(ident)
        if remote:
            status = "managed by CAPsMAN" if active else "CAP waiting"
            disabled = not active
        rates = {}
        if active and remote:
            rates = rate_report(remote.get("current-basic-rate-set", ""), remote.get("current-rate-set", ""))
        elif active and assigned:
            rates = _current_rates(data, _profiles(data, assigned)[0])
        result.append({".id": ident, "name": radio.get("interface") or assigned["name"],
                       "mac-address": radio.get("radio-mac") or assigned["mac-address"],
                       "radio": radio.get("radio", ""), "actual-mode": radio.get("mode", ""),
                       "current-frequency": radio.get("frequency", ""),
                       "configuration": remote.get("configuration", assigned.get("configuration", "")),
                       "cap": bool(remote), "current-capsman-identity": remote.get("manager", ""),
                       "disabled": disabled, "running": active, "status": status, **rates})
        if radio:
            dev = NET / radio["interface"]
            phy = radio["radio"]
            if phy not in antennas:
                antennas[phy] = reports.antenna_info(_driver_info(phy))
            result[-1].update({"current-" + key: value for key, value in antennas[phy].items()
                               if key in ("tx-chains", "rx-chains")})
            result[-1].update({"state": _text(dev / "operstate"), "current-mtu": _text(dev / "mtu"),
                               "tx-power": radio["tx-power"]})
            if radio["frequency"]:
                result[-1]["current-channel"] = radio["frequency"] + " MHz"
        if assigned and not remote:
            config, channel, security, dp = _profiles(data, assigned)
            if "mtu" in assigned:
                result[-1]["mtu"] = assigned["mtu"]
            for source, fields in ((config, ("ssid", "channel", "security", "datapath", "hide-ssid", "max-clients",
                                             "beacon-interval", "dtim-period", "steering", "interworking", "aaa")),
                                   (_public(CHANNEL, channel), CHANNEL_OVERRIDES),
                                   (_public(SECURITY, security), ("management-protection", "group-key-update")),
                                   (dp, ("bridge", "client-isolation", "vlan-id"))):
                result[-1].update({k: source[k] for k in fields if k in source})
            if active and "vlan-id" in dp:
                result[-1]["current-vlan-id"] = _confirmed_vlan(assigned["name"], dp) or ""
                if not result[-1]["current-vlan-id"]:
                    result[-1]["status"] = "access VLAN unconfirmed"
        if radio.get("interface") in guests:
            result[-1].update(guests[radio["interface"]])
    return result


def _validate_groups(data, ids):
    groups = data.get("neighbor-groups", [])
    if not isinstance(groups, list) or len(groups) > 128:
        raise ValueError("Choose up to 128 neighbor groups")
    names = set()
    for group in groups:
        if (not isinstance(group, dict) or group.keys() - {".id", "name", "bssids", "comment"}
                or not isinstance(group.get(".id"), str) or not re.fullmatch(r"\*[0-9A-F]{8}", group[".id"])
                or group[".id"] in ids or not isinstance(group.get("name"), str)
                or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", group["name"])
                or group["name"] in names or not isinstance(group.get("comment", ""), str)
                or len(group.get("comment", "")) > 256 or not group.get("comment", "").isprintable()):
            raise ValueError("Invalid or duplicate neighbor group")
        entries = _station_list(group.get("bssids"))
        if not 2 <= len(entries) <= 16 or ",".join(entries) != group["bssids"]:
            raise ValueError("Specify 2 to 16 different local BSSIDs")
        ids.add(group[".id"])
        names.add(group["name"])


def _group_change(data, verb, attrs):
    proposed = deepcopy(data)
    groups = proposed.setdefault("neighbor-groups", [])
    ref = attrs.pop(".id", None)
    group = next((g for g in groups if g[".id"] == ref), None)
    if verb == "add" and not ref:
        group = {".id": "*" + secrets.token_hex(4).upper()}
        groups.append(group)
    elif not group or verb == "add":
        raise ValueError("Select a configured neighbor group. Dynamic groups are read only")
    if verb == "remove":
        if attrs:
            raise ValueError("Select one neighbor group only")
        groups.remove(group)
    else:
        if not attrs or attrs.keys() - {"name", "bssids", "comment"}:
            raise ValueError("Specify a group name, permitted BSSIDs and optional comment")
        if "bssids" in attrs:
            names = _station_list(attrs["bssids"])
            local = {r["mac-address"] for r in data["interfaces"]}
            local.update(r["radio-mac"] for r in _radios().values())
            if set(names) - local:
                raise ValueError("Select known local OpenROS radio MACs")
            attrs["bssids"] = ",".join(names)
        previous = group.get("name")
        group.update(attrs)
        if previous and previous != group["name"]:
            if any(r.get("neighbor-group") == previous for r in data["steering"]):
                raise ValueError("Detach the old group from steering profiles before renaming it")
    if verb == "remove" and any(r.get("neighbor-group") == group["name"] for r in data["steering"]):
        raise ValueError("Detach steering profiles first to avoid widening the permitted neighbor list")
    validate_settings(proposed)
    try:
        rows = _neighbors(proposed, apply=True, selected=group[".id"]) if verb != "remove" else []
        if any(r["status"] == "incomplete" for r in rows):
            raise ValueError("Could not reconcile hostapd neighbor reports")
        _save(proposed)
    except Exception:
        _neighbors(data, apply=True)
        raise
    return rows[0] if rows else {".id": group[".id"], "removed": True}


def _neighbor_state(entry, ssid):
    directory = RUN / (_identity(entry)[1:] + ".rrm")
    lines = ports._control(directory, entry["name"], "SHOW_NEIGHBOR")
    reports_by_mac = {}
    for line in lines:
        match = re.fullmatch(r"([a-fA-F0-9:]{17}) ssid=([a-fA-F0-9]{2,64}) nr=([a-fA-F0-9]{26,510})(?: .*)?", line)
        if not match or match[2].lower() != ssid or len(match[3]) % 2:
            continue
        address = match[1].lower()
        if MAC.fullmatch(address) and match[3][:12].lower() == address.replace(":", ""):
            reports_by_mac[address] = match[3].lower()
    if entry["mac-address"] not in reports_by_mac:
        raise ValueError("No local neighbor report")
    return reports_by_mac


def _neighbor_sync(rows, ssid, apply, allowed):
    # Copy the exact self report generated by each participating hostapd.
    # Only the private control socket of an owned local AP is reachable.
    if len(rows) > 16:
        return 0, "limit of 16 local APs"
    own, tables = {}, {}
    for entry in rows:
        mac = entry["mac-address"]
        try:
            tables[mac] = _neighbor_state(entry, ssid)
            own[mac] = tables[mac][mac]
        except (OSError, ValueError):
            pass
    count = 0
    complete = len(own) == len(rows)
    for entry in rows:
        mac = entry["mac-address"]
        if mac not in own:
            continue
        wanted = {k:v for k, v in own.items() if k != mac and k in allowed and mac in allowed}
        observed = tables[mac].copy()
        observed.pop(mac)
        if apply and observed != wanted:
            directory = RUN / (_identity(entry)[1:] + ".rrm")
            commands = ["REMOVE_NEIGHBOR " + k + " ssid=" + ssid for k in observed.keys() - wanted.keys()]
            commands.extend(f"SET_NEIGHBOR {k} ssid={ssid} nr={v}" for k,v in wanted.items()
                            if v != observed.get(k))
            try:
                for command in commands:
                    if ports._control(directory, entry["name"], command) != ["OK"]:
                        raise ValueError("Neighbor report rejected")
                observed = _neighbor_state(entry, ssid)
                observed.pop(mac)
            except (ValueError, OSError):
                complete = False
        count += sum(observed.get(k) == v for k,v in wanted.items())
        complete = complete and observed == wanted
    return count, "synchronized" if complete else "incomplete"


def _neighbor_groups(data):
    groups = {}
    for entry in data["interfaces"]:
        if entry["disabled"] or not _running(_identity(entry)):
            continue
        config, _, sec, dp = _profiles(data, entry)
        steer = _extra(data, config).get("steering", {})
        if steer.get("rrm"):
            if "vlan-id" in dp and not _confirmed_vlan(entry["name"], dp):
                continue
            options = {k: sec[k] for k in SECURITY_SETTINGS & sec.keys()}
            options["datapath"] = dp
            key = (config["ssid"], config["security"], steer.get("neighbor-group", ""), config.get("aaa", ""),
                   config.get("datapath", ""), "" if steer.get("neighbor-group") else steer["name"],
                   json.dumps(options, sort_keys=True))
            groups.setdefault(key, []).append((entry, steer["name"]))
    return groups


def _neighbors(data, *, apply=False, selected=None):
    groups = _neighbor_groups(data)
    manual = {row["name"]: row for row in data.get("neighbor-groups", [])}
    catalog = {name: {**row, "dynamic": False, "status": "inactive", "advertised": 0, "expected": 0,
                      "interfaces": "", "active-bssids": "", "ssid": "", "steering": ""}
               for name,row in manual.items() if not selected or row[".id"] == selected}
    result = []
    for key, members in groups.items():
        ref = manual[key[2]][".id"] if key[2] in manual else _id("neighbors", *key)
        if selected and ref != selected:
            continue
        rows = [entry for entry, _ in members]
        allowed = set(manual[key[2]]["bssids"].split(",")) if key[2] in manual else {r["mac-address"] for r in rows}
        count, status = (_neighbor_sync(rows, key[0].encode().hex(), apply, allowed) if key[2]
                         else (0, "set neighbor-group to share reports"))
        if key[2] in catalog:
            row = catalog[key[2]]
            participating = [r for r in rows if r["mac-address"] in allowed]
            if not participating:
                if status != "synchronized":
                    row["status"] = "incomplete"
                continue
            row["expected"] += len(participating)*(len(participating)-1)
            row["advertised"] += count
            if row["status"] != "incomplete":
                row["status"] = "incomplete" if status != "synchronized" else "synchronized"
            for field, values in (("interfaces", [r["name"] for r in participating]),
                                  ("active-bssids", [r["mac-address"] for r in participating]),
                                  ("steering", sorted({s for r,s in members if r in participating})),
                                  ("ssid", [key[0]])):
                row[field] = ",".join(([row[field]] if row[field] else []) + values)
            continue
        result.append({".id": ref, "dynamic": True, "name": key[2] or key[5] + "/" + key[1], "ssid": key[0],
                       "steering": ",".join(sorted({s for _,s in members})),
                       "advertised": count, "expected": len(rows)*(len(rows)-1), "status": status,
                       "interfaces": ",".join(x["name"] for x in rows),
                       "bssids": ",".join(x["mac-address"] for x in rows)})
    for row in catalog.values():
        if row["status"] == "synchronized" and set(row["bssids"].split(",")) != set(row["active-bssids"].split(",")):
            row["status"] = "some BSSIDs unavailable"
    return [*catalog.values(), *result]


def ensure_policy():
    if (any(RUN.glob("*.expiry")) or any(RUN.glob("*.steer")) or any(RUN.glob("*.listen"))
            or any(ports.RUN.glob("*/signal-policy"))):
        from openros_provider import worker
        worker(__file__, "wifi-policy")


def _expire(marker, ident, now):
    # The PSK file already contains only derived keys. Remove elapsed rows in
    # place without needing access to the original controller's credentials.
    state = json.loads(marker.read_text())
    deadlines = state["deadlines"]
    if (type(deadlines) is not list or not 2 <= len(deadlines) <= 257 or deadlines[0] != 0
            or any(type(d) is not int or d < 0 for d in deadlines)):
        raise ValueError("Invalid PSK schedule")
    if not any(d and d <= now for d in deadlines) and now >= 1704067200:
        return
    destination = marker.with_suffix(".psk")
    payload = destination.read_text()
    lines = payload.splitlines(keepends=True)
    if len(lines) != len(deadlines) or hashlib.sha256(payload.encode()).hexdigest() != state["digest"]:
        raise ValueError("PSK file differs from the recorded schedule")
    keep = [(d, line) for d, line in zip(deadlines, lines) if not d or d > now >= 1704067200]
    new = "".join(line for _, line in keep)
    atomic(destination, new)
    directory = RUN / (ident[1:] + ".rrm")
    if ports._control(directory, ports._device(state["dev"]), "RELOAD_WPA_PSK") != ["OK"]:
        raise ValueError("PSK replacement failed")
    state.update(deadlines=[d for d, _ in keep], digest=hashlib.sha256(new.encode()).hexdigest())
    if any(state["deadlines"]):
        atomic(marker, json.dumps(state))
    else:
        marker.unlink()


def _expire_all():
    # Hold the lifecycle lock, even if the persistent database has become
    # unreadable. Stop that AP on an ambiguous key update or broken schedule.
    with _mutex():
        for marker in RUN.glob("*.expiry"):
            if not re.fullmatch("[0-9A-F]{8}", marker.stem):
                continue
            ident = "*" + marker.stem
            try:
                if _running(ident):
                    _expire(marker, ident, time.time())
                else:
                    _stop(ident)
            except (OSError, ValueError, TypeError, KeyError, IndexError):
                with suppress(OSError, ValueError):
                    _stop(ident)


def _eligibility(data, peer):
    lookup, default = _lookup(data, peer["name"])
    dp = _profiles(data, peer)[3]
    permitted = set(_station_list(dp["allowed-stations"])) if dp.get("allowed-stations") else None

    def allowed(mac):
        rule = lookup.get(mac, default)
        return (not dp.get("wds-peer") and (permitted is None or mac in permitted)
                and (rule is None or rule["action"] == "accept"))

    return allowed


def _candidates(eligible, ssid, binding, station):
    # Carry only a neighbor's own operating class/channel, BSSID information
    # and PHY type. Never forward peer-supplied optional elements.
    own = binding["mac-address"]
    choices = []
    observed = _neighbor_state(binding, ssid)
    for mac, allowed in eligible.items():
        if mac == own or not allowed(station) or mac not in observed:
            continue
        raw = bytes.fromhex(observed[mac])
        if not raw[10] or not raw[11]:
            continue
        info = int.from_bytes(raw[6:10], "little")
        choices.append(f"neighbor={mac},0x{info:08x},{raw[10]},{raw[11]},{raw[12]}")
    return choices


def _advise(binding, eligible, ssid, settings, history, now):
    threshold, dwell, period, limit = settings
    ident = _identity(binding)
    directory = RUN / (ident[1:] + ".rrm")
    name = binding["name"]
    attempt_budget = 4
    result = {}
    previous = history.get(ident, {})
    pid = _text(_paths(ident)[0])
    for row in _stations({"interface": name}):
        mac = row["mac-address"]
        signal_dbm = re.match(r"^(-?\d+)\b", row.get("signal", ""))
        if (row.get("authorized") != "yes" or not signal_dbm or int(signal_dbm[1]) >= threshold
                or not eligible[binding["mac-address"]](mac)):
            continue
        state = previous.get(mac)
        if not state or now - state["seen"] > 6 or state["pid"] != pid:
            state = {"pid": pid, "since": now, "next": now + dwell, "requests": 0, "status": "below threshold"}
        state["seen"] = now
        result[mac] = state
        if state["requests"] >= limit or state["next"] > now or not attempt_budget:
            continue
        attempt_budget -= 1
        state["next"] = now + period
        try:
            choices = _candidates(eligible, ssid, binding, mac)
            if not choices:
                state["status"] = "no eligible local neighbor"
                continue
            command = f"BSS_TM_REQ {mac} pref=1 valid_int=100 " + " ".join(choices)
            state["requests"] += 1
            reply = ports._control(directory, name, command)
            state["status"] = "advised" if reply == ["OK"] else "request rejected"
        except (OSError, ValueError):
            state["status"] = "control unavailable"
    history[ident] = result
    public = {k: {"transition-status": v["status"], "transition-requests": v["requests"]}
              for k, v in result.items()}
    path = RUN / (ident[1:] + ".advice")
    output = json.dumps(public, sort_keys=True)
    if output != _text(path):
        atomic(path, output)


def _roaming(history):
    with _locked() as data:
        active = set()
        manual = {r["name"]: set(r["bssids"].split(",")) for r in data.get("neighbor-groups", [])}
        for key, members in _neighbor_groups(data).items():
            if not key[2] or len(members) > 16:
                continue
            allowed = manual.get(key[2], {row["mac-address"] for row, _ in members})
            peers = [entry for entry, _ in members if entry["mac-address"] in allowed]
            eligible = {peer["mac-address"]: _eligibility(data, peer) for peer in peers}
            for entry, name in members:
                settings = profiles.transitions(_profile(data, "steering", name))
                if not settings or entry not in peers:
                    continue
                ident = _identity(entry)
                active.add(ident)
                _advise(entry, eligible, key[0].encode().hex(), settings, history, time.monotonic())
        for ident in history.keys() - active:
            del history[ident]
            (RUN / (ident[1:] + ".advice")).unlink(missing_ok=True)


def _acl_stats():
    with suppress(OSError, ValueError):
        value = json.loads((RUN / "access-stats.json").read_text())
        if isinstance(value, dict):
            return value
    return {}


def _acl_key(rule):
    values = [rule.get(k, "") for k in ("interface", "mac-address", "mac-address-mask", "action")]
    return hashlib.sha256(json.dumps(values).encode()).hexdigest()


def _acl_row(rule, counts):
    row = _public(ACL, rule)
    record = counts.get(rule[".id"], {})
    if record.get("key") == _acl_key(rule):
        row.update({k: record[k] for k in ("times-matched", "last-logged-in", "last-logged-out", "last-key-id") if k in record})
    return row


def _observe(ident, name):
    # An attached local hostapd monitor. Never forward unsolicited control
    # output to management interfaces or accept remote control destinations.
    directory = RUN / (ident[1:] + ".rrm")
    local = directory / "access"
    local.unlink(missing_ok=True)
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        conn.settimeout(0.25)
        conn.bind(str(local))
        conn.connect(str(directory / "ctrl" / ports._device(name)))
        conn.send(b"ATTACH")
        if conn.recv(64).strip() != b"OK":
            raise ValueError("Local event subscription declined")
        conn.setblocking(False)
        return conn
    except Exception:
        conn.close()
        local.unlink(missing_ok=True)
        raise


def _events(listeners):
    with _locked() as data:
        counts = _acl_stats()
        enabled = set()
        changed = False
        for entry in data["interfaces"]:
            ident, name = _identity(entry), entry["name"]
            marker = RUN / (ident[1:] + ".listen")
            if entry["disabled"] or not marker.exists() or not _running(ident):
                continue
            key = (ident, _text(_paths(ident)[0]), marker.stat().st_mtime_ns)
            try:
                if key not in listeners:
                    listeners[key] = _observe(ident, name)
                lookup = None
                for _ in range(256):
                    try:
                        packet = listeners[key].recv(2048).decode("ascii", "replace")
                    except BlockingIOError:
                        break
                    match = re.match(r"^<\d+>AP-STA-(CONNECTED|DISCONNECTED) ([0-9A-Fa-f:]{17})(?:\s|$)", packet)
                    if not match or not MAC.fullmatch(match[2].lower()):
                        continue
                    address = match[2].lower()
                    if lookup is None:
                        lookup, catchall = _lookup(data, name)
                    rule = lookup.get(address, catchall)
                    if rule and rule["action"] == "accept":
                        current = counts.get(rule[".id"], {})
                        stamp = _acl_key(rule)
                        if current.get("key") != stamp:
                            current = {"key": stamp, "times-matched": 0}
                        joined = match[1] == "CONNECTED"
                        if joined:
                            current["times-matched"] += 1
                            key_id = re.search(r"(?:^|\s)keyid=(ors-[0-9A-F]{8})(?:\s|$)", packet)
                            current["last-key-id"] = key_id[1] if key_id else ""
                        field = "last-logged-in" if joined else "last-logged-out"
                        current[field] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                        counts[rule[".id"]] = current
                        changed = True
                enabled.add(key)
            except (OSError, ValueError):
                continue
        for key in listeners.keys() - enabled:
            listeners.pop(key).close()
        if changed:
            fresh = {row[".id"]: counts[row[".id"]] for row in data["access-list"] if row[".id"] in counts}
            atomic(RUN / "access-stats.json", json.dumps(fresh))


def _policy_loop():
    history, listeners = {}, {}
    station = 0
    while True:
        with suppress(OSError, ValueError, TypeError, KeyError):
            if any(RUN.glob("*.expiry")):
                _expire_all()
        with suppress(OSError, ValueError, TypeError, KeyError):
            if listeners or any(RUN.glob("*.listen")):
                _events(listeners)
        with suppress(OSError, ValueError, TypeError, KeyError):
            if any(RUN.glob("*.steer")):
                _roaming(history)
            else:
                history.clear()
        with suppress(OSError, ValueError, TypeError, KeyError):
            station = ports.monitor_signals(station)
        time.sleep(1)


def _view(data, path, row):
    result = _public(ALIASES.get(path, path), row)
    if path == LEGACY_SECURITY:
        result.update({"mode": "dynamic-keys", "unicast-ciphers": "aes-ccm", "group-ciphers": "aes-ccm"})
    elif path == LEGACY_CHANNEL:
        result["width"] = result.pop("channel-width")
        secondary = result.get("secondary-frequency")
        result["extension-channel"] = "disabled" if not secondary else "above" if secondary > row["frequency"] else "below"
    elif path in (CONFIG, NETWORK):
        if row not in data.get("configuration", []):
            return result
        _, channel, security, datapath = _profiles(data, {"configuration": row["name"]})
        observed = _public(CHANNEL, channel)
        result.update({k: observed[k] for k in CHANNEL_OVERRIDES & observed.keys()})
        result["inherit-channel"] = not bool(CHANNEL_OVERRIDES & row.keys())
        result.update({k: security[k] for k in SECURITY_SETTINGS & security.keys()})
        result.update({k: datapath[k] for k in BRIDGE_SETTINGS & datapath.keys()})
        result.update({"group-encryption": "ccmp", "management-protection": _auth(security)[1],
                       "eap-accounting": _extra(data, row).get("aaa", {}).get("accounting", False)})
        result["interfaces"] = ",".join(x["name"] for x in data["interfaces"] if x["configuration"] == row["name"])
        result.update({"bridge": datapath.get("bridge", ""), "client-isolation": datapath.get("client-isolation", False)})
    elif path == NETWORK_RADIO:
        networks = [r["name"] for r in data["configuration"] if r["channel"] == row["name"]]
        result.update(networks=",".join(networks),
                      interfaces=",".join(x["name"] for x in data["interfaces"] if x["configuration"] in networks))
    return result


def _settings(data, path):
    if path == profiles.CAP_AAA:
        row = next((r for r in data["aaa"] if r["name"] == profiles.DEFAULT_AAA), None)
        result = _public(profiles.AAA, row or {".id": "*1", "name": profiles.DEFAULT_AAA, "disabled": True})
        result["called-id-format"] = result.pop("called-format", "default")
        return result
    if path == RADIO_SETTINGS:
        radios = _radios()
        eligible = []
        chains, inventory, available = [], {}, []
        for radio in radios.values():
            phy = radio["radio"]
            if phy not in inventory:
                inventory[phy] = _driver_info(phy)
                masks = re.search(r"(?im)^\s*Configured Antennas:\s*TX (0x[0-9a-f]+) RX (0x[0-9a-f]+)",
                                  inventory[phy])
                if masks:
                    chains.append(f"{phy} TX {masks[1]} RX {masks[2]}")
                masks = re.search(r"(?im)^\s*Available Antennas:\s*TX (0x[0-9a-f]+) RX (0x[0-9a-f]+)",
                                  inventory[phy])
                if masks:
                    available.append(f"{phy} TX {masks[1]} RX {masks[2]}")
            info = inventory[phy]
            if "ap" in _hardware(info) and any(
                    _band(data, f) for f in _driver_rates(phy, info)
                    if f in range(2412, 2473, 5) or f in range(5180, 5241, 20) or f in range(5745, 5806, 20)):
                eligible.append(radio["interface"])
        domains = []
        if inventory:
            with suppress(ValueError):
                domains = [r["radio"] + " " + r["country"] for r in reports.regulatory(_id)]
        return {".id": "*1", "wifi-band": data.get("wifi-band", "any"),
                "available-chains": ", ".join(available), "countries": ", ".join(domains),
                "antenna-chains": ", ".join(chains), "allowed-frequencies": data.get("allowed-frequencies", "any"),
                "radios": len(radios), "eligible": ",".join(eligible)}
    settings = data.get("alignment", {})
    return {".id": "*1", "ssid-all": True, "receive-all": "filter-mac-address" not in settings,
            **settings, "active-mode": False}


def _network_counts(data, radios):
    # Use only identities of locally operated APs and authorized supplicants.
    # No radio discovery or reading unrelated BSS cache entries.
    active = {entry["name"] for entry in data["interfaces"]
              if not entry["disabled"] and _running(_identity(entry))}
    active.update(name for name, guest in _guest_links(data).items() if guest["running"])
    known = {}
    for ident, radio in radios.items():
        if not radio["frequency"]:
            continue
        if radio["interface"] in active or _cap_owner(ident) and _running(ident):
            known.setdefault(int(radio["frequency"]), set()).add(radio["radio-mac"])
    for row in data.get("ports", {}).get(ports.CONNECT, []):
        if row["disabled"] or row.get("mode", "station") not in ("station", "w60g-station", "w60g-ap"):
            continue
        dev = row["interface"]
        if _text(NET / dev / "address").lower() != row.get("local-mac"):
            continue
        directory = ports.RUN / row[".id"][1:]
        if not ports._running(directory, ports.CONNECT):
            continue
        try:
            link = ports._fields(ports._control(directory, dev, "STATUS"))
        except OSError:
            continue
        mac, freq = link.get("bssid", "").lower(), link.get("freq", "")
        if link.get("wpa_state") == "COMPLETED" and MAC.fullmatch(mac) and freq.isdecimal():
            known.setdefault(int(freq), set()).add(mac)
    return {freq: len(macs) for freq, macs in known.items()}


def _measure(path, radios, data, reset=None):
    if path in (USAGE, LEGACY_USAGE):
        rows = reports.survey(radios, path == LEGACY_USAGE, _iw, _id, _stations)
        family = "survey"
    elif path == W60_STATION:
        rows = reports.mmwave(radios, True, _stations, lambda d: _text(NET / d / "mtu"), _iw)
        family = "wigig"
    elif path == LEGACY_STATIONS:
        rows = reports.legacy(radios, lambda r: _stations(r, True), _iw)
        family = "registration"
    else:
        rows = reports.alignment(radios, data.get("alignment", {}), lambda r: _stations(r, True), _iw)
        family = "alignment"
    rows = list(rows)
    if path == ALIGN:
        reports.alignment_samples(rows, RUN / "alignment-samples.json", reset)
    measured = reports.interval(rows, RUN / (family + "-interval.json"), family, reset)
    if not reset and path in (USAGE, LEGACY_USAGE):
        counts = _network_counts(data, radios)
        for item in measured:
            item["networks"] = counts.get(item["frequency"], 0)
    if not reset and path == W60_STATION:
        for item in measured:
            item.update(ports.arp_status(item["interface"]))
    if not reset and path == LEGACY_STATIONS:
        active = {r["name"]: _profiles(data, r) for r in data["interfaces"] if not r["disabled"] and _running(_identity(r))}
        for row in measured:
            if row["interface"] in active:
                config, channel, security, dp = active[row["interface"]]
                authentication = security.get("authentication-types", "wpa2-psk")
                if "," not in authentication:
                    row["authentication-type"] = authentication
                row.update({"encryption": "aes-ccm", "group-encryption": "aes-ccm",
                            "wds": dp.get("wds-peer", "").lower() == row["mac-address"]})
            for field in ("bytes", "packets"):
                if "tx-" + field in row and "rx-" + field in row:
                    row["tx-rx-" + field] = f"{row['tx-' + field]},{row['rx-' + field]}"
    return measured


def _wigig(data, radios):
    live = {r["name"]: r for r in reports.mmwave(
        radios, False, _stations, lambda d: _text(NET / d / "mtu"), _iw)}
    entries = [r for r in data.get("ports", {}).get(ports.CONNECT, []) if r.get("mode") in ports.WIGIG]
    result = []
    for radio in radios.values():
        name = radio["interface"]
        assigned = [r for r in entries if r["interface"] == name]
        if not assigned and name not in live and not re.search(
                r"\b(?:58320|60480|62640) MHz\b", _driver_info(radio["radio"])):
            continue
        item = {".id": radio[".id"], "name": name, "mtu": _text(NET / name / "mtu"),
                "mac-address": radio["radio-mac"], "disabled": True, "connected": False, "assigned": False,
                "status": "unassigned", "running": False, **live.get(name, {})}
        item.update({"current-" + k: v for k, v in ports.arp_status(name).items()})
        if len(assigned) == 1:
            row = assigned[0]
            item.update({k: row[k] for k in ("arp", "arp-timeout", "scan-list", "isolate-stations") if k in row})
            running, status, _ = ports._status(row, ports.CONNECT)
            item.update({"mode": row["mode"].removeprefix("w60g-"), "frequency": row["frequency"],
                         "ssid": row["ssid"], "security-profile": row["security-profile"],
                         "peer-mac": row.get("mac-address", ""), "assigned": True,
                         "current-mtu": item["mtu"], "mtu": row.get("mtu", ""),
                         "region": row.get("country", ""), "put-stations-in-bridge": row.get("bridge", ""),
                         "running": running, "status": status, "disabled": row["disabled"]})
        elif assigned:
            item["status"] = "multiple profiles, select in Connect List"
        elif name in live:
            item["status"] = "external"
        result.append(item)
    return result


def _wigig_change(data, verb, attrs):
    radios = _radios()
    ref = attrs.pop(".id", "")
    item = next((r for r in _wigig(data, radios) if r[".id"] == ref), None)
    if not item:
        raise ValueError("Select a local WiGig radio")
    dev = item["name"]
    rows = [r for r in data.get("ports", {}).get(ports.CONNECT, [])
            if r["interface"] == dev and r.get("mode") in ports.WIGIG]
    if len(rows) > 1:
        raise ValueError("Resolve multiple WiGig profiles under Connect List first")
    if rows and rows[0].get("local-mac", item["mac-address"]) != item["mac-address"]:
        raise ValueError("Radio identity changed. Review the original Connect List assignment")
    if verb != "set" and attrs:
        raise ValueError("Only select the WiGig interface")
    if attrs == {"mode": "none"} and rows:
        verb, attrs = "remove", {}
    elif "mode" in attrs:
        if attrs["mode"] not in ("ap", "station"):
            raise ValueError("Use mode ap or station")
        attrs["mode"] = "w60g-" + attrs["mode"]
    if "peer-mac" in attrs:
        attrs["mac-address"] = attrs.pop("peer-mac")
    if "put-stations-in-bridge" in attrs:
        attrs["bridge"] = attrs.pop("put-stations-in-bridge")
    if "region" in attrs:
        attrs["country"] = attrs.pop("region")
    if rows:
        attrs[".id"] = rows[0][".id"]
    elif verb == "set" and attrs.get("mode") in ports.WIGIG:
        verb = "add"
        attrs["interface"] = dev
    else:
        raise ValueError("Assign the WiGig role and security profile first")
    result = ports.change(data, ports.CONNECT, verb, attrs, validate_settings, _save, _cap_owner, _id)
    return {".id": ref, "name": dev, "assigned": verb != "remove",
            "status": result.get("status", "unassigned"), "disabled": result.get("disabled", True)}


def _station_details(ident, radio, rows):
    reports.traffic(rows, RUN / (ident[1:] + ".throughput"))
    if not rows or not _running(ident):
        return
    advice = {}
    with suppress(OSError, ValueError):
        advice = json.loads((RUN / (ident[1:] + ".advice")).read_text())
    directory = RUN / (ident[1:] + ".rrm")
    methods = {"1": "wpa2-eap", "2": "wpa2-psk", "3": "ft-eap", "4": "ft-psk",
               "5": "wpa2-eap-sha256", "6": "wpa2-psk-sha256", "8": "wpa3-psk", "9": "ft-sae"}
    deadline = time.monotonic() + 0.5
    for item in rows:
        mac = item["mac-address"]
        if item.get("authorized") != "yes":
            continue
        item.update(advice.get(mac, {}))
        if time.monotonic() >= deadline:
            continue
        try:
            lines = ports._control(directory, radio["interface"], "STA " + mac)
        except OSError:
            continue
        if not lines or lines[0].lower() != mac:
            continue
        fields = ports._fields(lines)
        if re.fullmatch(r"ors-[0-9A-F]{8}", fields.get("keyid", "")):
            item["key-id"] = fields["keyid"]
        selector = re.fullmatch(r"00-0f-ac-(\d+)", fields.get("AKMSuiteSelector", "").lower())
        if selector and selector[1] in methods:
            item["auth-type"] = methods[selector[1]]
        vlan = fields.get("vlan_id", "")
        if vlan.isdecimal() and 1 <= int(vlan) <= 4094:
            item["vlan-id"] = int(vlan)


def _regulatory_rows():
    rows = list(reports.regulatory(_id))
    radios = list(_radios().values())
    per_phy = {r["radio"] for r in rows if r["radio"] != "global"}
    observed = {}
    for row in rows:
        selected = [r for r in radios if ("phy#" + r["phy-id"] if "phy#" + r["phy-id"] in per_phy else "global") == row["radio"]]
        row["interfaces"] = ",".join(r["interface"] for r in selected)
        row["active-channels"] = ",".join(f'{r["interface"]}={r["frequency"]}' for r in selected if r["frequency"])
        for phy in {r["radio"] for r in selected}:
            if phy not in observed:
                observed[phy] = reports.capabilities(_driver_info(phy), "").get("current-channels", "").split(",")
        for flag, key in (("dfs", "radar-channels"), ("no-ir", "no-ir-channels")):
            row[key] = ",".join(sorted({channel.split("/")[0] for r in selected
                                        for channel in observed[r["radio"]] if flag in channel.split("/")[1:]}, key=int))
    return rows


def read(path):
    if path == REGULATORY:
        return _regulatory_rows()
    with _locked() as data:
        if path in ports.SCHEMAS:
            return ports.read(data, path)
        if path in SINGLE:
            return [_settings(data, path)]
        if path == NEIGHBORS:
            return _neighbors(data)
        source = ALIASES.get(path, path)
        if source in PROFILES:
            return [_view(data, path, row) for row in data[PROFILES[source][0]]]
        if path in (ACL, LEGACY_ACL):
            if path == ACL:
                counters = _acl_stats()
                return [_acl_row(row, counters) for row in data["access-list"]]
            return [_public(path, row) for row in data["access-list"]]
        radios = _radios()
        if path in (USAGE, LEGACY_USAGE, W60_STATION, ALIGN, LEGACY_STATIONS):
            return _measure(path, radios, data)
        if path == W60:
            return _wigig(data, radios)
        if path == BASE:
            return _interfaces(data, radios)
        if path == RADIO:
            capabilities = {}
            hardware = {}
            details = {}
            domains = {}
            with suppress(ValueError):
                domains = {r["radio"]: r["country"] for r in reports.regulatory(_id)}
            for row in radios.values():
                phy = row["radio"]
                if phy not in capabilities:
                    info = _driver_info(phy)
                    capabilities[phy] = _driver_rates(phy, info)
                    hardware[phy] = ",".join(_hardware(info))
                    details[phy] = info
                row.update(reports.capabilities(details[phy], row["frequency"]))
                row["current-country"] = domains.get("phy#" + row["phy-id"], domains.get("global", ""))
                row["hw-caps"] = hardware[phy]
                for band, low, high in (("2ghz", 2400, 2500), ("5ghz", 4900, 5925)):
                    rates = {r for freq, advertised in capabilities[phy].items() if low <= freq < high for r in advertised}
                    if rates:
                        row["supported-rates-" + band] = _format_rates(rates)
            return list(radios.values())
        assignments = {_identity(row): _profiles(data, row)[0] for row in data["interfaces"]}
        if path == WIRELESS:
            result = _interfaces(data, radios)
            for row in result:
                dev = NET / row["name"]
                row.update(mode=row.pop("actual-mode"), frequency=row.pop("current-frequency"),
                           ssid=assignments.get(row[".id"], {}).get("ssid", row.get("ssid", "")), mtu=_text(dev / "mtu"),
                           state=_text(dev / "operstate"))
                row.pop("radio")
                row.pop("tx-power", None)
                row.pop("current-channel", None)
                if row["running"]:
                    cfg = assignments.get(row[".id"])
                    if cfg:
                        row["channel-width"] = _effective_channel(data, cfg).get("channel-width", "20mhz")
                public = {k.lstrip("!?#") for k in SCHEMAS[WIRELESS][1].split()} | {".id"}
                for key in row.keys() - public:
                    row.pop(key)
            return result
        if path == STATIONS:
            rows = []
            guests = _guest_links(data)
            access = {_identity(r): _profiles(data, r)[3] for r in data["interfaces"] if not r["disabled"]}
            for ident, radio in radios.items():
                peers = list(_stations(radio))
                _station_details(ident, radio, peers)
                vid = _confirmed_vlan(radio["interface"], access.get(ident, {})) if peers else None
                for row in peers:
                    if ident in assignments and _running(ident):
                        row["ssid"] = assignments[ident]["ssid"]
                        if vid and row.get("authorized") == "yes":
                            row["access-vlan-id"] = vid
                    elif guests.get(radio["interface"], {}).get("running"):
                        row["ssid"] = guests[radio["interface"]]["ssid"]
                    freq = radio["frequency"]
                    if freq and 2400 <= int(freq) <= 2500:
                        row["band"] = "2ghz"
                    elif freq and 4900 <= int(freq) < 5925:
                        row["band"] = "5ghz"
                    rows.append(row)
            return sorted(rows, key=lambda r: (r["interface"], r["mac-address"]))
        raise ValueError("Unsupported WiFi menu")


def _save(data):
    atomic(STATE, json.dumps(data, sort_keys=True) + "\n")


def _assign(data, verb, attrs):
    ident = attrs.pop(".id", "")
    radios = _radios()
    current = next((r for r in _interfaces(data, radios) if r[".id"] == ident), None)
    if not current or not attrs and verb == "set":
        raise ValueError("Select a WiFi interface and provide settings")
    if current.get("cap"):
        raise ValueError("Disable CAP before changing this managed radio")
    if current.get("master"):
        raise ValueError("Manage the guest BSS in its owning Quick Set preset")
    if ports.station_assigned(data, current["name"]):
        raise ValueError("Disable the managed station before assigning an AP")
    if verb != "set":
        if attrs:
            raise ValueError("Unexpected WiFi operation arguments")
        attrs["disabled"] = verb == "disable"
    if attrs.keys() - {"configuration", "disabled", "mtu"}:
        raise ValueError("Unknown interface setting")
    next_state = deepcopy(data)
    bindings = next_state["interfaces"]
    bindings[:] = [r for r in bindings if _identity(r) != ident]
    entry = {k: current[k] for k in ("name", "mac-address", "disabled", "configuration")}
    if "mtu" in current:
        entry["mtu"] = current["mtu"]
    entry.update(attrs)
    if entry.get("mtu") == 0:
        entry.pop("mtu")
    if "mtu" in attrs and (not current["disabled"] or not entry["configuration"] or entry["configuration"] == "none"):
        raise ValueError("Choose an AP configuration on a disabled interface before changing its MTU")
    if type(entry["disabled"]) is not bool:
        raise ValueError("Expected disabled=yes or disabled=no")
    if not current["disabled"] and entry["configuration"] != current["configuration"]:
        raise ValueError("Disable the access point before changing configuration")
    if entry["configuration"] == "none":
        if not entry["disabled"]:
            raise ValueError("Select an AP configuration before enabling WiFi")
    elif entry["configuration"] or not entry["disabled"]:
        bindings.append(entry)
    validate_settings(next_state)
    if entry["disabled"]:
        _stop(ident)
    else:
        _start(next_state, entry)
    try:
        _save(next_state)
    except OSError:
        if entry["disabled"] and current["running"]:
            _start(data, current)
        elif not entry["disabled"] and not current["running"]:
            _stop(ident)
        raise
    _neighbors(next_state, apply=True)
    return next((r for r in _interfaces(next_state, _radios()) if r[".id"] == ident), {".id": ident})


def _options_change(data, path, attrs):
    if attrs.pop(".id", "*1") != "*1" or not attrs:
        raise ValueError("Specify a WiFi setting")
    if path == RADIO_SETTINGS:
        if set(attrs) - {"wifi-band", "allowed-frequencies"}:
            raise ValueError("Expected wifi-band or allowed-frequencies")
        data.update(attrs)
        _validate_options(data)
        for marker in RUN.glob("*.cap"):
            cap = _cap_owner("*" + marker.stem)
            if cap and (not cap.get("frequency")
                        or not all(_band(data, int(f)) for f in cap.get("block", [cap["frequency"]]))):
                raise ValueError("Release CAP assignments outside this band first")
    else:
        settings = data.setdefault("alignment", {})
        settings.update(attrs)
        if "filter-mac-address" in attrs and "receive-all" not in attrs:
            settings["receive-all"] = attrs["filter-mac-address"] in ("", "none")
        for field in ("ssid", "filter-mac-address", "interface", "minimum-rssi", "maximum-rssi"):
            if settings.get(field) in ("", "none"):
                settings.pop(field)
    validate_settings(data)
    result = _settings(data, path)
    _save(data)
    return result


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported WiFi operation")
    attrs = attrs.copy()
    with _locked() as data:
        if path == W60:
            return _wigig_change(data, verb, attrs)
        if path in (USAGE, LEGACY_USAGE, W60_STATION, ALIGN, LEGACY_STATIONS):
            if set(attrs) != {".id"} or not attrs[".id"]:
                raise ValueError("Select one radio measurement")
            return _measure(path, _radios(), data, attrs[".id"])
        if path == NEIGHBORS:
            if verb != "refresh":
                return _group_change(data, verb, attrs)
            if set(attrs) != {".id"} or not attrs[".id"]:
                raise ValueError("Select one local neighbor group")
            rows = _neighbors(data, apply=True, selected=attrs[".id"])
            if len(rows) != 1:
                raise ValueError("No such local group")
            return rows[0]
        if path in ports.TABLES:
            return ports.change(data, path, verb, attrs, validate_settings, _save, _cap_owner, _id)
        requested = path
        path = ALIASES.get(path, path)
        if requested == LEGACY_CHANNEL and "width" in attrs:
            attrs["channel-width"] = attrs.pop("width")
        extension = attrs.pop("extension-channel", None) if requested == LEGACY_CHANNEL else None
        if path in (RADIO_SETTINGS, ALIGN_SETTINGS):
            return _options_change(data, path, attrs)
        if path == profiles.CAP_AAA:
            # A singleton editor for one named profile. The same row is
            # visible and removable under WiFi AAA.
            if not attrs.keys() - {".id"} or "name" in attrs:
                raise ValueError("Supply settings for the default CAP AAA profile")
            current = _settings(data, path)
            if attrs.pop(".id", current[".id"]) != current[".id"]:
                raise ValueError("The CAP AAA profile has changed")
            path = profiles.AAA
            if "called-id-format" in attrs:
                attrs["called-format"] = attrs.pop("called-id-format")
            if current["secret-set"]:
                attrs[".id"] = current[".id"]
            else:
                verb = "add"
                attrs["name"] = profiles.DEFAULT_AAA
        if path in (BASE, WIRELESS):
            return _assign(data, verb, attrs)
        if path in (ACL, LEGACY_ACL):
            if path == ACL and verb == "reset-counters":
                match = next((r for r in data["access-list"] if r[".id"] == attrs.get(".id")), None)
                if match is None or attrs.keys() != {".id"}:
                    raise ValueError("Select one existing station access rule")
                counters = _acl_stats()
                counters.pop(match[".id"], None)
                atomic(RUN / "access-stats.json", json.dumps(counters))
                return _acl_row(match, counters)
            if path == ACL and "client-isolation" in attrs:
                if type(attrs["client-isolation"]) is not bool or "forwarding" in attrs:
                    raise ValueError("Expected client-isolation=yes or no")
                attrs["forwarding"] = not attrs.pop("client-isolation")
            if path == LEGACY_ACL:
                if "action" in attrs:
                    raise ValueError("Use authentication=yes or no")
                if "authentication" in attrs:
                    if type(attrs["authentication"]) is not bool:
                        raise ValueError("Expected authentication=yes or no")
                    attrs["action"] = "accept" if attrs.pop("authentication") else "reject"
            key, fields = "access-list", {"interface", "mac-address", "mac-address-mask", "action", "disabled",
                                          "comment", "forwarding"}
        else:
            key, fields = PROFILES[path]
            fields = fields | {"name", "comment"}
        updated = deepcopy(data)
        rows = updated[key]
        if verb == "add":
            row = {".id": "*" + secrets.token_hex(4).upper()}
            rows.append(row)
        else:
            ref = attrs.pop(".id", "")
            row = next((r for r in rows if r[".id"] == ref), None)
            if row is None:
                raise ValueError("Select an existing WiFi profile")
        if path == CONFIG:
            fields = fields | {"inherit-channel"}
        if attrs.keys() - fields:
            raise ValueError("Unknown WiFi profile field")
        if verb == "remove":
            if attrs:
                raise ValueError("Unexpected WiFi removal arguments")
            rows.remove(row)
        elif verb in ("enable", "disable"):
            if attrs:
                raise ValueError("Unexpected WiFi operation arguments")
            row["disabled"] = verb == "disable"
        else:
            if not attrs and extension is None:
                raise ValueError("Supply WiFi profile settings")
            if path == SECURITY:
                if attrs.get("eap-methods") == "eap-tls" and "eap-password" not in attrs:
                    row.pop("eap-password", None)
                if attrs.get("eap-methods") in ("eap-peap", "eap-ttls") and "tls-certificate" not in attrs:
                    row.pop("tls-certificate", None)
                if row.get("eap-password") and "eap-password" not in attrs and any(
                        k in attrs and attrs[k] != row.get(k)
                        for k in ("server-name", "ca-certificate", "eap-methods", "supplicant-identity")):
                    if attrs.get("supplicant-identity") not in ("", "none"):
                        raise ValueError("Re-enter the EAP password when changing identity, method or server trust")
            row.update(attrs)
            if path in (CHANNEL, CONFIG):
                for key_name in ports.CHAIN_KEYS:
                    if attrs.get(key_name) in ("", "default"):
                        row.pop(key_name, None)
            if path in (ACL, LEGACY_ACL) and attrs.get("mac-address-mask") in ("", "none"):
                row.pop("mac-address-mask", None)
            if path == CONFIG and "inherit-channel" in attrs:
                inherit = row.pop("inherit-channel")
                if type(inherit) is not bool or inherit == bool(CHANNEL_OVERRIDES & attrs.keys()):
                    raise ValueError("Set inherit-channel=yes alone or supply local channel overrides")
                if inherit:
                    for key_name in CHANNEL_OVERRIDES:
                        row.pop(key_name, None)
            if path == CONFIG and ({"channel-width", "frequency"} & attrs.keys()) and "secondary-frequency" not in attrs:
                row.pop("secondary-frequency", None)
            if path == CONFIG and attrs.get("country") in ("", "none"):
                row.pop("country", None)
            if path == CHANNEL:
                if attrs.get("channel-width") == "20mhz" and "secondary-frequency" not in attrs:
                    row.pop("secondary-frequency", None)
                if extension is not None:
                    if extension not in ("above", "below", "disabled"):
                        raise ValueError("Use above, below or disabled for extension-channel")
                    if extension == "disabled":
                        row.update({"channel-width": "20mhz"})
                        row.pop("secondary-frequency", None)
                    else:
                        _channel(row.get("frequency"))
                        if "channel-width" not in attrs:
                            row["channel-width"] = "40mhz"
                        row["secondary-frequency"] = row["frequency"] + (20 if extension == "above" else -20)
            if path in (CONFIG, DATAPATH) and row.get("bridge") in ("", "none"):
                row.pop("bridge")
                row.pop("bridge-cost", None)
                row.pop("vlan-id", None)
            if path in (CONFIG, DATAPATH) and attrs.get("vlan-id") == 0:
                row.pop("vlan-id", None)
            if path == CONFIG and attrs.get("datapath") not in ("", "none", None):
                for field in BRIDGE_SETTINGS - attrs.keys():
                    row.pop(field, None)
            if path == profiles.STEER and row.get("neighbor-group") in ("", "none"):
                row.pop("neighbor-group")
            if path == CONFIG:
                for ref in ("datapath", "rate", *profiles.REFERENCES):
                    if row.get(ref) in ("none", ""):
                        row.pop(ref, None)
            if path == profiles.MULTI and row.get("mac-address") in ("", "none"):
                row.pop("mac-address")
            if path == DATAPATH and row.get("wds-peer") in ("", "none"):
                row.pop("wds-peer")
            if path == DATAPATH and row.get("allowed-stations") in ("", "none"):
                row.pop("allowed-stations")
            if path == CHANNEL and row.get("country") in ("", "none"):
                row.pop("country")
            if path == profiles.AAA and attrs.get("accounting") is False and "interim-update" not in attrs:
                row.pop("interim-update", None)
            if path == profiles.AAA and attrs.get("mac-format") in ("", "none", "default"):
                row.pop("mac-format", None)
            if path == profiles.MULTI and attrs.get("expires") in ("", "none", "never"):
                row.pop("expires", None)
            if path == profiles.STEER:
                if attrs.get("transition-threshold") in ("", "none"):
                    for key_name in profiles.TRANSITION:
                        row.pop(key_name, None)
                elif "transition-request-period" in attrs and "transition-threshold-period" not in attrs:
                    row.pop("transition-threshold-period", None)
                elif "transition-threshold-period" in attrs and "transition-request-period" not in attrs:
                    row.pop("transition-request-period", None)
            if path == profiles.INTERWORK:
                if ("authentication-types" in attrs and attrs["authentication-types"] != "http-redirection"
                        and "redirect-url" not in attrs):
                    row.pop("redirect-url", None)
                if attrs.get("redirect-url") in ("", "none"):
                    row.pop("redirect-url", None)
                if attrs.get("hotspot-2-0") is False:
                    for key_name in profiles.HS_KEYS - attrs.keys():
                        row.pop(key_name, None)
                if attrs.get("wan-status") in ("", "none"):
                    for key_name in profiles.WAN_KEYS - attrs.keys():
                        row.pop(key_name, None)
                for name in ("venue", "hessid", "authentication-types", "wan-status"):
                    if row.get(name) in ("", "none"):
                        row.pop(name)
            if path in (CONFIG, SECURITY):
                if attrs.get("ft-enabled") is False:
                    for key_name in profiles.FT_KEYS - attrs.keys():
                        row.pop(key_name, None)
                if "authentication-types" in attrs and "wpa3-psk" not in attrs["authentication-types"]:
                    for key_name in profiles.SAE_KEYS - attrs.keys():
                        row.pop(key_name, None)
                for key_name in ("ft-nas-identifier", "dh-groups", "sae-pwe", "management-encryption"):
                    if row.get(key_name) in ("", "none"):
                        row.pop(key_name)
            if path == SECURITY and row.get("authentication-types") == "wpa2-eap" and not attrs.get("passphrase"):
                row.pop("passphrase", None)
            if path == SECURITY and attrs.get("supplicant-identity") in ("", "none"):
                for field in ports.STATION_TLS:
                    row.pop(field, None)
            if path == SECURITY and attrs.get("anonymous-identity") in ("", "none"):
                row.pop("anonymous-identity", None)
            if path == RATES:
                for field in ("basic-rates", "supported-rates"):
                    if field in row:
                        row[field] = _format_rates(_parse_rates(row[field]))
            if path == SECURITY and row.get("management-protection") == "":
                row.pop("management-protection")
        validate_settings(updated)
        ports.guard_profiles(data, updated)
        if key in ("access-list", "aaa"):
            for marker in RUN.glob("*.cap"):
                cap = _cap_owner("*" + marker.stem)
                if cap and (_rules(data, cap["interface"]) != _rules(updated, cap["interface"])
                            or _isolated(data, cap["interface"]) != _isolated(updated, cap["interface"])):
                    raise ValueError("Disable CAP before editing active access rules")
                if cap.get("aaa") and _profile(data, "aaa", cap["aaa"]) != _profile(updated, "aaa", cap["aaa"]):
                    raise ValueError("Disable CAP before changing its local AAA profile")
        for entry in data["interfaces"]:
            if entry["disabled"]:
                continue
            before, after = _profiles(data, entry), _profiles(updated, entry)
            if data.get("quick"):
                from openros_quick import guest_assignment
                guest = guest_assignment(data, entry)
                if guest and (guest != guest_assignment(updated, entry)
                              or _rules(data, guest["name"]) != _rules(updated, guest["name"])):
                    raise ValueError("Disable the Quick Set preset before editing guest credentials or ACLs")
            if (before != after or _rate_profile(data, before[0]) != _rate_profile(updated, after[0])
                    or _extra(data, before[0]) != _extra(updated, after[0])
                    or profiles.additional(data, before[2]) != profiles.additional(updated, after[2])
                    or _isolated(data, entry["name"]) != _isolated(updated, entry["name"])
                    or _rules(data, entry["name"]) != _rules(updated, entry["name"])):
                raise ValueError("Disable the access point before editing active profiles or access rules")
        _save(updated)
        if requested == profiles.CAP_AAA:
            return _settings(updated, requested)
        return _view(updated, requested, row)


def _cap_owner(ident):
    if not re.fullmatch(r"\*[A-F0-9]{8}", ident):
        return {}
    try:
        return json.loads((RUN / (ident[1:] + ".cap")).read_text())
    except FileNotFoundError:
        return {}


def cap_bundle(configuration, interface):
    """Controller side. Only call after the receiver's identity and pin match."""
    with _locked() as data:
        config, channel, security, datapath = _profiles(data, {"configuration": configuration})
        extras = _extra(data, config)
        if ports.CHAIN_KEYS.intersection(channel):
            raise ValueError("Antenna chain selections are local to the assigned radio")
        if "vlan-id" in datapath:
            raise ValueError("AP access VLANs require a local bridge assignment")
        if datapath.get("wds-peer"):
            raise ValueError("WDS peer bindings are local-only")
        if any(r.get("disabled") for r in (config, channel, security, datapath, *extras.values())):
            raise ValueError("Provisioning references a disabled profile")
        bundle = {"configuration": [config], "channel": [channel], "security": [security],
                  "datapath": [datapath] if config.get("datapath") else [],
                  "access-list": [r for r in data["access-list"] if r["interface"] in ("all", interface)
                                  and not r.get("disabled")]}
        if config.get("rate"):
            selected = _rate_profile(data, config)
            _rate_sets(selected, channel["frequency"])
            bundle["rates"] = [selected]
        for key in ("steering", "interworking"):
            if key in extras:
                bundle[key] = [extras[key]]
        additions = profiles.additional(data, security)
        if additions:
            bundle["multi-passphrase"] = additions
        return bundle


def _cap_data(local, cap, bundle):
    keys = {"configuration", "channel", "security", "datapath", "access-list"}
    if (not isinstance(bundle, dict) or bundle.keys() - {"rates", "steering", "interworking", "multi-passphrase"} != keys
            or any(not isinstance(value, list) for value in bundle.values())
            or any(len(bundle[k]) != 1 for k in ("configuration", "channel", "security"))
            or len(bundle["datapath"]) > 1 or len(bundle.get("rates", [])) > 1):
        raise ValueError("Invalid controller assignment")
    data = {**bundle, "schema": 1, "interfaces": [], "wifi-band": local.get("wifi-band", "any"),
            "allowed-frequencies": local.get("allowed-frequencies", "any")}
    config = data["configuration"][0]
    if not isinstance(config, dict):
        raise ValueError("Invalid CAP configuration")
    # A remote manager cannot choose a RADIUS destination or obtain the
    # shared secret. An administrator must permit a local profile by name.
    if config.get("aaa"):
        local_aaa = _profile(local, "aaa", config["aaa"])
        if local_aaa.get("disabled") or not local_aaa.get("allow-cap"):
            raise ValueError("No locally approved EAP profile for this CAP")
        data["aaa"] = [local_aaa]
    for kind in ("steering", "interworking"):
        if len(data.get(kind, [])) != int(bool(config.get(kind))):
            raise ValueError("Unexpected CAP profile")
    validate_settings(data)
    if ports.CHAIN_KEYS.intersection(data["channel"][0]) or ports.CHAIN_KEYS.intersection(config):
        raise ValueError("A remote controller cannot alter the local antenna selection")
    if profiles.transitions(_extra(data, config).get("steering", {})):
        raise ValueError("Advisory roaming requires locally managed neighbor groups")
    if profiles.additional(data, data["security"][0]) != data.get("multi-passphrase", []):
        raise ValueError("Unexpected additional CAP credentials")
    if bool(data.get("rates")) != bool(data["configuration"][0].get("rate")):
        raise ValueError("Unexpected CAP rate profile")
    dev = cap["interfaces"]
    binding = {"name": dev, "mac-address": cap["radio-mac"], "disabled": False,
               "configuration": data["configuration"][0]["name"]}
    data["interfaces"].append(binding)
    validate_settings(data)
    _, _, _, path = _profiles(data, binding)
    if "vlan-id" in path:
        raise ValueError("A remote controller cannot change the CAP access VLAN")
    if path.get("wds-peer"):
        raise ValueError("Remote WDS bindings are not supported")
    if path.get("bridge", "") != cap["bridge"]:
        raise ValueError("Controller datapath differs from the locally authorized bridge")
    # Intersect the controller and local MAC policies. Neither can override
    # a rejection made by the other, regardless of each policy's default.
    first, second = _rules(local, dev), _rules(data, dev)
    isolated = _isolated(local, dev) or _isolated(data, dev)
    def allows(policy, addr):
        return (policy[0] == "accept") != (addr in policy[1])
    default = first[0] == second[0] == "accept"
    exceptions = [mac for mac in sorted(set(first[1]) | set(second[1]))
                  if (allows(first, mac) and allows(second, mac)) != default]
    if len(exceptions) + int(not default or isolated) > 512:
        raise ValueError("Combined access policy is too large")
    data["access-list"] = [{"interface": dev, "action": "reject" if default else "accept",
                            "mac-address": mac} for mac in exceptions]
    if not default or isolated:
        data["access-list"].append({"interface": dev, "action": "accept" if default else "reject",
                                    "forwarding": not isolated})
    return data, binding


def cap_release(expired_only=False, radio=None):
    """Stop only APs with a CAP ownership marker and no local assignment."""
    with _locked() as data:
        assigned = {_identity(r) for r in data["interfaces"]}
        for marker in RUN.glob("*.cap"):
            ident = "*" + marker.stem
            if radio is not None and ident != radio:
                continue
            owner = _cap_owner(ident)
            if expired_only and owner.get("expires", 0) > time.monotonic():
                continue
            if owner and ident not in assigned:
                _stop(ident)
                marker.unlink(missing_ok=True)


def cap_apply(cap, manager, bundle, revision, lease):
    """The remote profile is never written to the local WiFi database."""
    with _locked() as local:
        data, binding = _cap_data(local, cap, bundle)
        dev, ident = binding["name"], _identity(binding)
        if (ports.station_assigned(local, dev) or
                any(r["name"] == dev or r["mac-address"] == binding["mac-address"] for r in local["interfaces"])):
            raise ValueError("Radio already assigned locally")
        digest = hashlib.sha256(json.dumps([data, revision], sort_keys=True).encode()).hexdigest()
        owner = _cap_owner(ident)
        marker = RUN / (ident[1:] + ".cap")
        record = json.dumps({"interface": dev, "configuration": binding["configuration"],
                             "manager": manager, "digest": digest, "expires": time.monotonic() + lease,
                             "block": _channel_settings(data["channel"][0])[0],
                             "frequency": data["channel"][0]["frequency"], "aaa": data["configuration"][0].get("aaa", ""),
                             **_current_rates(data, data["configuration"][0])})
        if _running(ident):
            if not owner:
                raise ValueError("Refusing to adopt a local AP")
            if owner["digest"] == digest:
                atomic(marker, record)
                return binding["configuration"]
            _stop(ident)
        with Path("/run/openros-network.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            saved = network()
            if (dev in saved["ports"] or dev in saved["servers"] or saved["dhcp"].get(dev)
                    or any(n == dev for n, _ in saved["addresses"]) or Path(f"/run/udhcpc.{dev}.pid").exists()):
                raise ValueError("CAP requires a dedicated radio")
            check = subprocess.run(["ip", "-j", "address", "show", "dev", dev],
                                   text=True, capture_output=True, timeout=2)
            addresses = json.loads(check.stdout or "[]")
            if (check.returncode or len(addresses) != 1 or addresses[0].get("ifname") != dev
                    or any(a.get("scope") != "link" for a in addresses[0].get("addr_info", []))):
                raise ValueError("CAP refuses an addressed radio")
            atomic(marker, record)
            try:
                _start_locked(data, binding)
            except Exception:
                marker.unlink(missing_ok=True)
                raise
        return binding["configuration"]


def replay():
    if STATE.exists():
        with _locked() as data:
            ports.replay(data)
            for entry in data["interfaces"]:
                if not entry["disabled"]:
                    try:
                        _start(data, entry)
                    except (ValueError, OSError, subprocess.TimeoutExpired):
                        print("OpenROS WiFi: unable to start " + entry["name"], file=sys.stderr)
            _neighbors(data, apply=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        _policy_loop()
    if sys.argv[1:] != ["replay"]:
        raise SystemExit("usage: openros_wifi.py replay")
    try:
        replay()
    except (ValueError, OSError):
        raise SystemExit("Unable to load WiFi configuration") from None
