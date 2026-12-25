# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Managed supplicants and software-only, single-station wired access ports.

All persistent mutations hold the WiFi lock. The authenticator's traffic policy
is installed before bridge attachment and expires independently of this worker.
"""
from contextlib import suppress
from copy import deepcopy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import subprocess
import sys
import time

from openros_network import atomic, command, load as network, yes
import openros_provider as provider
import openros_wifi_profiles as profiles

CONNECT = "interface/wireless/connect-list"
MESH = "mesh"
WIGIG = ("w60g-station", "w60g-ap")
CLIENT = "interface/dot1x/client"
SERVER = "interface/dot1x/server"
STATE = "interface/dot1x/state"
ACTIVE = SERVER + "/active"
CHAIN_KEYS = {"chains", "tx-chains"}
CHAIN_HINT = (" Use comma-separated zero-based Chains such as 0,1 and an optional TX Chains subset. "
              "Only currently enabled antennas on an idle, dedicated radio can be selected. "
              "Use default to clear a selection. This does not select physical antenna connectors.")
LINK_STATE = " !?carrier !link-changes !rx-packets !tx-packets"
SCHEMAS = {
    CONNECT: (provider.EDIT, "*interface *ssid mac-address security-profile bridge mode country #frequency #mtu "
              "chains tx-chains scan-list ?isolate-stations arp #arp-timeout signal-strength-range allow-signal-out-of-range "
              "!signal-dbm !signal-status !out-of-range-seconds !connect !wireless-protocol "
              "?disabled comment !running !status !local-mac"),
    CLIENT: (provider.EDIT, "*interface *identity anon-identity certificate ca-certificate server-name "
             "password !password-set "
             "eap-methods #eapol-version #fragment-size ?fast-reauth ?require-ocsp ?reauthenticate "
             "?disabled comment !running !status !local-mac" + LINK_STATE),
    SERVER: (provider.EDIT, "*interface bridge aaa auth-types ?accounting #interim-update #reauth-timeout "
             "#auth-timeout #quiet-period #eapol-version #access-vlan-id ?reauthenticate ?disabled comment !running !status !about "
             "!local-mac !accounting-source !effective-interim-update" + LINK_STATE),
    STATE: ("", "!interface !role !status !running !authorized !local-mac" + LINK_STATE),
    ACTIVE: ("", "!interface !username !client-mac-address !session-id !vlan-id !auth-info !session-time "
             "!rx-eapol !tx-eapol !eap-method !invalid-eapol !eap-length-errors !reauthentications"),
}
HINTS = {
    CONNECT: "Use station with WPA2-PSK or WPA3-SAE, mesh with SAE, or w60g-station or w60g-ap with WPA2-PSK and GCMP. "
             "Mesh and 60 GHz require a fixed frequency in MHz. Station frequency limits association to one channel. "
             "Use an optional MTU from 1280 to 2304 on a dedicated 60 GHz endpoint. Select a profile and SSID, optionally pin a "
             "BSSID. Bridge selects 4-address mode with a pinned WDS peer. New entries start disabled. "
             "Configure IP separately. One active assignment per device. Scan List limits a pinned station "
             "to the specified centers in MHz. An optional signal range such as -85..-30 requires a pinned "
             "station. Outside it for 10s by default, the local station disconnects until disabled and enabled. "
             "Choose 0s through 3600s or always to monitor only. Only WiGig APs support Isolate Stations here. "
             "Unbridged WiGig can temporarily select ARP and a base neighbor reachability time in seconds.",
    CLIENT: "Select eap-tls with a client certificate, eap-peap with tunneled MSCHAPv2 or eap-ttls with "
            "tunneled PAP. Password methods require an identity and password. All three require the server CA "
            "and exact authentication server DNS name. eap-mschapv2 needs neither: it runs without TLS, checks no server, "
            "and who reads the exchange on the wire can search for the password. Set reauthenticate=yes alone for fresh authentication.",
    SERVER: "Closes an Ethernet port until one device has signed in. The port stays in its bridge, and the servers with "
            "service=dot1x in /radius are asked. With a bridge set here a dedicated, unaddressed port joins that bridge "
            "only while the service runs. With an AAA profile of the WiFi menu its server is asked. "
            "Optional per-port accounting overrides, interim, auth and quiet "
            "timers in seconds. Auth timeout applies to the hostapd backend state machine once a station exists. "
            "A device signs in again every hour, or after reauth-timeout, and after its cable was out. "
            "Use reauthenticate=yes alone for the current station. "
            "For a VLAN-filtering bridge set here configure access-vlan-id=2..4094. Zero removes the setting.",
    STATE: "Authentication and process state for managed wired interfaces.",
    ACTIVE: "Single authenticated wired station per port. A stale or missing authorization denies forwarding.",
}
HINTS[CONNECT] += CHAIN_HINT
TABLES = (CONNECT, CLIENT, SERVER)
RUN = Path("/run/openros-wifi/ports")
NET = Path("/sys/class/net")
CERTS = Path("/etc/openros/certs")
WIFI = Path("/etc/openros/wifi.json")
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
IDENT = re.compile(r"\*[0-9A-F]{8}")
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
ERRORS = (ValueError, OSError, subprocess.SubprocessError)
# The bit in an Ethernet address that says a frame is for a group. IPv6 finds its neighbours that way.
GROUP = "01:00:00:00:00:00"


def _text(path):
    try:
        return path.read_text().strip()
    except OSError:
        return ""


def _device(name):
    if not isinstance(name, str) or not NAME.fullmatch(name) or name in ("lo", "all", "default"):
        raise ValueError("Use a single interface name")
    return name


def _selected(data, kind, name):
    table = data.get(kind, [])
    selected = next((item for item in table if item["name"] == name), None)
    if selected is None and (kind, name) == ("security", profiles.DEFAULT_SECURITY["name"]):
        return profiles.DEFAULT_SECURITY
    if selected is None:
        raise ValueError("Unknown " + kind + " profile")
    return selected


def _suites(sec):
    """How a station authenticates. Without a type and a passphrase the network is an open one."""
    return set(filter(None, (sec.get("authentication-types") or ("wpa2-psk" if sec.get("passphrase") else "")).split(",")))


def _options(path):
    return {s.lstrip("*?#") for s in SCHEMAS[path][1].split() if not s.startswith("!")} - {"reauthenticate"}


def _wired_aaa(data, row):
    """The settings for RADIUS of a port. Without a profile the reference reports the use of a port by itself."""
    aaa = dict(_selected(data, "aaa", row["aaa"])) if row.get("aaa") else {"accounting": True}
    if "accounting" in row:
        aaa["accounting"] = bool(profiles._flag(row, "accounting"))
    if not aaa.get("accounting"):
        aaa.pop("interim-update", None)
        if row.get("interim-update"):
            raise ValueError("Enable accounting before specifying an interim interval")
    if "interim-update" in row:
        if row["interim-update"] == 0:
            aaa.pop("interim-update", None)
        else:
            aaa["interim-update"] = profiles._number(row, "interim-update", 600, 60, 86400)
    return aaa


STATION_TLS = {"supplicant-identity", "anonymous-identity", "tls-certificate", "ca-certificate", "server-name",
               "eap-methods", "eap-password"}


def _tls_values(sec):
    values = {"identity": sec.get("supplicant-identity"), "certificate": sec.get("tls-certificate"),
              "ca-certificate": sec.get("ca-certificate"), "server-name": sec.get("server-name"),
              "eap-methods": sec.get("eap-methods", "eap-tls"), "password": sec.get("eap-password", "")}
    if "anonymous-identity" in sec:
        values["anon-identity"] = sec["anonymous-identity"]
    return values


def _validate_identity(row):
    for field in ("identity", "anon-identity"):
        if field == "identity" or field in row:
            profiles._text(row, field, r"[A-Za-z0-9@_+.-]{1,127}", "Invalid EAP identity")


def _validate_password(row):
    password = row.get("password")
    if (row.get("certificate") or not isinstance(password, str) or not password.strip()
            or not password.isprintable() or len(password.encode()) > 128):
        raise ValueError("EAP with a password needs one of up to 128 bytes and no client certificate")


def _bare(row):
    """Whether a wired client asks to sign in without TLS."""
    return row.get("eap-methods") == "eap-mschapv2"


def _validate_tls(row):
    _validate_identity(row)
    provider.label(row.get("ca-certificate"))
    method = row.get("eap-methods", "eap-tls")
    if method == "eap-tls":
        provider.label(row.get("certificate"))
        if row["certificate"] == row["ca-certificate"] or row.get("password"):
            raise ValueError("Use distinct client and CA certificates without a password for EAP-TLS")
    elif method in ("eap-peap", "eap-ttls"):
        _validate_password(row)
    else:
        raise ValueError("Select one of eap-tls, eap-peap or eap-ttls")
    server = profiles._text(row, "server-name", r"[A-Za-z0-9.-]{3,253}", "Invalid EAP server DNS name")
    if "." not in server or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
                                for part in server.split(".")):
        raise ValueError("Specify the full DNS name of the EAP server")


def _station_frequencies(row):
    from openros_wifi import _channel
    if "scan-list" not in row:
        return [row["frequency"]] if "frequency" in row else []
    if row.get("mode", "station") not in ("station", "w60g-station") or not row.get("mac-address"):
        raise ValueError("A station frequency list requires a pinned AP BSSID")
    value = row["scan-list"]
    if not isinstance(value, str) or not re.fullmatch(r"\d{4,5}(?:,\d{4,5}){0,15}", value):
        raise ValueError("Specify up to 16 comma-separated station frequencies in MHz")
    freqs = list(map(int, value.split(",")))
    if len(freqs) != len(set(freqs)) or row.get("frequency", freqs[0]) != freqs[0]:
        raise ValueError("Choose distinct station frequencies with the primary frequency first")
    for freq in freqs:
        if row.get("mode") == "w60g-station":
            if freq not in (58320, 60480, 62640):
                raise ValueError("Use supported 60 GHz frequencies")
        else:
            _channel(freq)
    return freqs


def _chain_mask(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9]|[12][0-9]|3[01])(?:,(?:[0-9]|[12][0-9]|3[01])){0,31}", value):
        raise ValueError("Choose comma-separated antenna chain indexes in 0–31")
    indexes = [int(index) for index in value.split(",")]
    if len(indexes) != len(set(indexes)):
        raise ValueError("Use each antenna chain index once")
    return sum(1 << index for index in indexes)


def chain_limits(row):
    rx = _chain_mask(row["chains"]) if "chains" in row else None
    tx = _chain_mask(row["tx-chains"]) if "tx-chains" in row else None
    if tx and rx and tx & ~rx:
        raise ValueError("Select TX chains from the chosen receive chains")
    return tx, rx


def _antenna_masks(phy):
    from openros_wifi import _driver_info
    info = _driver_info(phy)
    result = []
    for group in ("Configured", "Available"):
        pattern = r"(?im)^\s*" + group + r" Antennas:\s*TX (0x[0-9a-f]{1,8}) RX (0x[0-9a-f]{1,8})\s*$"
        match = re.search(pattern, info)
        if not match:
            raise ValueError("The radio must report both configured and available antenna masks")
        result.append([int(mask, 16) for mask in match.groups()])
    if any(not mask or mask & ~available for mask, available in zip(*result)):
        raise ValueError("Inconsistent or missing radio chain capability")
    return result


def _chain_identity(dev, mac):
    port = NET / _device(dev)
    phy = (port / "phy80211").resolve(strict=True)
    if (not re.fullmatch(r"phy[0-9]{1,8}", phy.name) or _text(port / "address").lower() != mac
            or not _text(port / "ifindex").isdecimal() or not _text(phy / "index").isdecimal()
            or _text(port / "carrier") == "1" or any(
                other != port and (other / "phy80211").resolve() == phy for other in NET.iterdir())):
        raise ValueError("Antenna masks require one idle interface on a dedicated physical radio")
    # Include non-netdev wireless devices such as a separate P2P interface.
    listing = command("iw", "dev")
    groups = re.split(r"(?m)^phy#(\d+)\s*$", listing)
    entries = [body for idx, body in zip(groups[1::2], groups[2::2]) if idx == _text(phy / "index")]
    if (len(entries) != 1 or re.findall(r"(?m)^\s*Interface (\S+)\s*$", entries[0]) != [dev]
            or len(re.findall(r"(?m)^\s*wdev\s+0x[0-9a-fA-F]+\s*$", entries[0])) != 1):
        raise ValueError("The wireless device is shared or unavailable for antenna selection")
    return {"dev": dev, "mac": mac, "index": _text(port / "ifindex"), "phy": phy.name,
            "phy-index": _text(phy / "index"), "device": str(phy)}


def _set_antenna(identity, masks):
    if _chain_identity(identity["dev"], identity["mac"]) != identity:
        raise ValueError("The radio identity changed before setting antenna chains")
    phy = identity["phy"]
    command("iw", "phy", phy, "set", "antenna", *(hex(value) for value in masks))
    if _antenna_masks(phy)[0] != masks:
        raise ValueError("The driver did not confirm the antenna masks")


def apply_chains(row, dev, mac, directory):
    if not CHAIN_KEYS.intersection(row):
        return
    tx, rx = chain_limits(row)
    identity = _chain_identity(dev, mac)
    original, available = _antenna_masks(identity["phy"])
    # Omitting TX selects only active transmit chains that remain selected
    # for reception. Never activate a previously disabled transmitter.
    rx = rx or original[1]
    tx = tx or (original[0] & rx)
    requested = [tx, rx]
    if (not tx or tx & ~rx or any(mask & ~current for mask, current in zip(requested, original))):
        raise ValueError("Select a nonempty subset of the currently configured TX and RX chains")
    if requested == original:
        return
    marker = directory / "antenna"
    if marker.exists():
        raise ValueError("Release the previous antenna assignment first")
    atomic(marker, json.dumps({"identity": identity, "original": original,
                               "available": available, "requested": requested}))
    _set_antenna(identity, requested)


def restore_chains(directory):
    marker = directory / "antenna"
    if not marker.exists():
        return
    prior = json.loads(marker.read_text())
    identity = prior["identity"]
    dev = _device(identity["dev"])
    # Never write to a replacement adapter or overwrite another user's choice.
    if (_text(NET / dev / "ifindex") == identity["index"]
            and _text(NET / dev / "address").lower() == identity["mac"]):
        current, available = _antenna_masks(identity["phy"])
        if current == prior["requested"] and available == prior["available"]:
            _set_antenna(identity, prior["original"])
    marker.unlink(missing_ok=True)


def _signal_limits(row):
    if row.get("mode", "station") not in ("station", "w60g-station") or not row.get("mac-address"):
        raise ValueError("Signal policy needs a pinned local station")
    match = re.fullmatch(r"(-[1-9][0-9]{0,2}|0)\.\.(-[1-9][0-9]{0,2}|0)", row.get("signal-strength-range", ""))
    if not match or not -127 <= int(match[1]) <= int(match[2]) <= 0:
        raise ValueError("Specify a signal range such as -85..-30 dBm")
    grace = row.get("allow-signal-out-of-range", "10s")
    duration = re.fullmatch(r"(0|[1-9][0-9]{0,3})(s|m)?", grace)
    if grace != "always" and not duration:
        raise ValueError("Allow a signal outside the range for 0s to 3600s or always")
    seconds = int(duration[1]) * (60 if duration[2] == "m" else 1) if duration else None
    if seconds is not None and seconds > 3600:
        raise ValueError("Maximum signal grace period is one hour")
    return int(match[1]), int(match[2]), seconds


def _validate(data, path, row):
    if (not isinstance(row, dict) or row.keys() - _options(path) - {".id", "local-mac"}
            or not isinstance(row.get(".id"), str) or not IDENT.fullmatch(row[".id"])
            or type(row.get("disabled")) is not bool or not isinstance(row.get("comment", ""), str)
            or len(row.get("comment", "")) > 256 or not row.get("comment", "").isprintable()):
        raise ValueError("Invalid port assignment")
    dev = _device(row.get("interface"))
    if "local-mac" in row or not row["disabled"]:
        profiles._station(row.get("local-mac"))
    if path in (CLIENT, SERVER):
        profiles._number(row, "eapol-version", 2, 1, 2)
    if path == CONNECT:
        if (not isinstance(row.get("ssid"), str) or not row["ssid"].isprintable()
                or not 1 <= len(row["ssid"].encode()) <= 32):
            raise ValueError("Expected a printable SSID of 1-32 bytes")
        if "mac-address" in row:
            profiles._station(row["mac-address"])
        if "country" in row:
            from openros_wifi import _country
            _country(row["country"])
        if "bridge" in row and (dev == _device(row["bridge"])
                               or row.get("mode", "station") == "station" and not row.get("mac-address")):
            raise ValueError("Use a distinct bridge and pin the AP BSSID on a 4-address station")
        sec = _selected(data, "security", row.get("security-profile"))
        mode = row.get("mode", "station")
        freq = row.get("frequency")
        if mode not in ("station", MESH, *WIGIG):
            raise ValueError("Select station, mesh, w60g-station or w60g-ap")
        if mode != "station" and type(freq) is not int:
            raise ValueError("Dedicated mesh and WiGig radios need a frequency")
        if mode == "w60g-station" and "bridge" in row:
            raise ValueError("WiGig station mode does not support transparent bridging")
        if mode in (MESH, "w60g-ap") and "mac-address" in row:
            raise ValueError("Peer pinning applies only to station mode")
        if mode in WIGIG and freq not in (58320, 60480, 62640):
            raise ValueError("Select 58320, 60480 or 62640 MHz")
        if mode == "station" and "frequency" in row:
            from openros_wifi import _channel
            _channel(freq)
        _station_frequencies(row)
        chain_limits(row)
        if {"signal-strength-range", "allow-signal-out-of-range"} & row.keys():
            if not all(isinstance(row.get(k, ""), str) for k in ("signal-strength-range", "allow-signal-out-of-range")):
                raise ValueError("Specify a signal range and an optional grace period")
            _signal_limits(row)
        if "isolate-stations" in row:
            profiles._flag(row, "isolate-stations")
            if mode != "w60g-ap":
                raise ValueError("Station isolation requires WiGig AP mode")
        if {"arp", "arp-timeout"} & row.keys():
            if mode not in WIGIG or row.get("bridge") or row.get("arp", "enabled") not in ("enabled", "disabled"):
                raise ValueError("ARP controls require a dedicated unbridged WiGig interface")
            if "arp-timeout" in row:
                profiles._number(row, "arp-timeout", 30, 1, 3600)
                if row.get("arp") == "disabled":
                    raise ValueError("ARP timeout requires ARP enabled")
        if "mtu" in row and (mode not in WIGIG or type(row["mtu"]) is not int or not 1280 <= row["mtu"] <= 2304):
            raise ValueError("Specify an MTU from 1280 to 2304 on a WiGig radio")
        if sec.get("ft-enabled") or sec.get("beacon-protection") or "sae-anti-clogging-threshold" in sec:
            raise ValueError("Select security without AP-only FT, beacon protection or anti-clogging overrides")
        if mode != "station" and sec.get("management-encryption"):
            raise ValueError("Use default management encryption for mesh and WiGig")
        if mode == MESH:
            from openros_wifi import _channel
            _channel(freq)
            if (sec.get("authentication-types") != "wpa3-psk"
                    or sec.get("management-protection", "required") != "required"
                    or not re.fullmatch(r'[A-Za-z0-9 _.!@%+=,:/?^-]{12,63}', sec.get("passphrase", ""))):
                raise ValueError("Use an SAE profile, required management protection and a simple 12–63 character key")
        elif sec.get("authentication-types") == "wpa2-eap":
            if (mode != "station" or not row.get("mac-address") or sec.get("disable-pmkid")
                    or sec.get("management-protection") == "disabled"):
                raise ValueError("Enterprise access requires station mode, a pinned BSSID and management protection")
            _validate_tls(_tls_values(sec))
        elif not _suites(sec) <= ({"wpa2-psk", "wpa3-psk", "owe"} if mode == "station" else {"wpa2-psk"}) or sec.get("disable-pmkid"):
            raise ValueError("Use one compatible personal authentication method and default PMKID behavior")
        elif mode != "station" and not _suites(sec):
            raise ValueError("A WiGig network needs a security profile with a passphrase")
        elif not row["disabled"] and _suites(sec) - {"owe"} and not sec.get("passphrase"):
            raise ValueError("Set a passphrase in the security profile first")
        if not row["disabled"] and sec.get("disabled"):
            raise ValueError("Enable the WiFi security profile first")
    elif path == CLIENT:
        profiles._flag(row, "fast-reauth")
        profiles._flag(row, "require-ocsp")
        profiles._number(row, "fragment-size", 1398, 512, 1398)
        if _bare(row):
            _validate_identity(row)
            _validate_password(row)
        else:
            _validate_tls(row)
    elif path == SERVER:
        if row.get("bridge"):
            if dev == _device(row["bridge"]):
                raise ValueError("Choose a separate bridge")
        elif "access-vlan-id" in row:
            raise ValueError("An access VLAN is set together with a bridge. A port of a bridge has its PVID")
        if row.get("auth-types", "dot1x") != "dot1x":
            raise ValueError("Use auth-types=dot1x. hostapd has no login by hardware address for a wired port")
        profiles._number(row, "reauth-timeout", 3600, 60, 86400)
        profiles._number(row, "auth-timeout", 30, 5, 600)
        profiles._number(row, "quiet-period", 60, 5, 600)
        profiles._number(row, "interim-update", 0, 0, 86400)
        if "access-vlan-id" in row:
            profiles._number(row, "access-vlan-id", 0, 2, 4094)
        if _wired_aaa(data, row).get("disabled") and not row["disabled"]:
            raise ValueError("Enable the AAA profile first")


def validate(data, ids):
    tables = data.get("ports", {})
    if not isinstance(tables, dict) or tables.keys() - set(TABLES):
        raise ValueError("Invalid access port settings")
    occupied = {entry["name"] for entry in data["interfaces"]}
    for path, rows in tables.items():
        if not isinstance(rows, list) or len(rows) > (8 if path == SERVER else 32):
            raise ValueError("Too many access port definitions")
        for row in rows:
            _validate(data, path, row)
            if row[".id"] in ids:
                raise ValueError("Duplicate access port ID")
            ids.add(row[".id"])
            if not row["disabled"]:
                if row["interface"] in occupied:
                    raise ValueError("Remove conflicting interface assignments before enabling this port")
                occupied.add(row["interface"])


def guard_profiles(before, after):
    for row in before.get("ports", {}).get(SERVER, []):
        if not row["disabled"] and row.get("aaa") and _selected(before, "aaa", row["aaa"]) != _selected(after, "aaa", row["aaa"]):
            raise ValueError("Disable active ports before editing their profiles")


def nameless(row):
    """A profile without what a new name or comment changes."""
    return {key: value for key, value in row.items() if key not in ("name", "comment", "security-profile")}


def follow(before, after):
    """Connect the stations again whose security profile has changed."""
    for row in after.get("ports", {}).get(CONNECT, []):
        old = next((entry for entry in before.get("ports", {}).get(CONNECT, []) if entry[".id"] == row[".id"]), row)
        if not row["disabled"] and nameless(_selected(before, "security", old["security-profile"])) != nameless(_selected(
                after, "security", row["security-profile"])):
            with Path("/run/openros-network.lock").open("a") as lock, suppress(*ERRORS):
                fcntl.flock(lock, fcntl.LOCK_EX)
                _operate(before, CONNECT, row, False)
                _operate(after, CONNECT, row, True)


def station_assigned(data, dev):
    return any(r["interface"] == dev and not r["disabled"] for r in data.get("ports", {}).get(CONNECT, []))


def _control(directory, dev, request, timeout=0.25):
    path = directory / ("query-" + secrets.token_hex(6))
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as conn:
            conn.settimeout(timeout)
            conn.bind(str(path))
            conn.connect(str(directory / "ctrl" / dev))
            conn.send(request.encode("ascii"))
            return conn.recv(8192).decode("utf-8", "replace").splitlines()
    finally:
        path.unlink(missing_ok=True)


def _fields(lines):
    return dict(line.split("=", 1) for line in lines if "=" in line)


def _program(path):
    return "hostapd" if path == SERVER else "wpa_supplicant"


def _owner(directory, path):
    pid = _text(directory / "pid")
    if not re.fullmatch(r"[1-9][0-9]{0,7}", pid):
        return None
    proc = Path("/proc") / pid
    try:
        fd = os.pidfd_open(int(pid))
    except ProcessLookupError:
        return None
    try:
        if ((proc / "exe").resolve().name == _program(path)
                and os.fsencode(directory / "config") in (proc / "cmdline").read_bytes().split(b"\0")):
            return fd
    except OSError:
        pass
    os.close(fd)
    return None


def _running(directory, path):
    fd = _owner(directory, path)
    if fd is None:
        return False
    os.close(fd)
    return True


def _halt(directory, path):
    fd = _owner(directory, path)
    if fd is not None:
        try:
            with suppress(ProcessLookupError):
                signal.pidfd_send_signal(fd, signal.SIGTERM)
            if not select.select([fd], [], [], 4)[0]:
                raise ValueError("Access service did not shut down")
        finally:
            os.close(fd)
    for file in ("pid", "config", "active"):
        (directory / file).unlink(missing_ok=True)


def _status(row, path):
    dev, directory = row["interface"], RUN / row[".id"][1:]
    active = {}
    running = _running(directory, path)
    status = "disabled" if row["disabled"] else "stopped"
    if running:
        status = "waiting"
        try:
            if path == SERVER:
                active = json.loads(_text(directory / "active") or "{}")
                if (not 0 <= time.monotonic() - active.get("time", -10) <= 3
                        or not (directory / "watch").exists()
                        or row.get("bridge") and (
                            _text(NET / dev / "address").lower() != row.get("local-mac")
                            or (NET / dev / "master").resolve() != (NET / row["bridge"]).resolve())
                        or active.get("vlan-id") != row.get("access-vlan-id")
                        or active.get("carrier") != _text(NET / dev / "carrier_down_count")
                        or _text(NET / dev / "carrier") != "1"):
                    active = {}
                if active:
                    status = "authorized"
                elif (directory / "link-lost").exists():
                    status = "port changed, re-enable"
            else:
                info = _fields(_control(directory, dev, "STATUS"))
                phase = info.get("wpa_state", "").lower()
                if phase == "completed" and (path == CONNECT or info.get("suppPortStatus") == "Authorized"):
                    status = {"mesh": "mesh active", "w60g-ap": "AP active"}.get(row.get("mode"), "authorized")
                elif re.fullmatch(r"[a-z0-9_]{1,32}", phase):
                    status = phase if phase != "completed" else "waiting"
                if path == CONNECT and phase != "completed" and (directory / "signal-hold").exists():
                    status = "signal outside range, disable and re-enable"
        except ERRORS:
            active = {}
            status = "unavailable"
    return running, status, active


def _closed(row, running):
    """Why nobody can sign in at a port."""
    if row["disabled"]:
        return ""
    if not row.get("aaa"):
        import openros_access as access
        if not access.servers("dot1x"):
            return "The port is closed, because /radius has no server with service=dot1x and a secret"
    if not running:
        return "The port is closed, because its service does not run. Disable and enable it to try again"
    if int(_text(NET / row["interface"] / "brport" / "group_fwd_mask") or "0", 0) & 8:
        return "The bridge forwards the frames of a login. Set forward-reserved-addresses=no on it"
    return ""


def read(data, path):
    result = []
    for role in ((CLIENT, SERVER) if path == STATE else (SERVER,) if path == ACTIVE else (path,)):
        for row in data.get("ports", {}).get(role, []):
            running, status, active = _status(row, role)
            common = {".id": row[".id"], "interface": row["interface"], "running": running, "status": status,
                      "local-mac": row.get("local-mac", "")}
            if role in (CLIENT, SERVER):
                device = NET / row["interface"]
                if _text(device / "address").lower() == row.get("local-mac"):
                    common["carrier"] = _text(device / "carrier") == "1"
                    common["link-changes"] = _text(device / "carrier_changes")
                    for direction in ("rx", "tx"):
                        value = _text(device / "statistics" / (direction + "_packets"))
                        if value.isdecimal():
                            common[direction + "-packets"] = int(value)
            if path == STATE:
                result.append({**common, "role": role.rsplit("/", 1)[-1], "authorized": status == "authorized"})
            elif path == ACTIVE:
                if active:
                    result.append({".id": row[".id"], "interface": row["interface"], "client-mac-address": active["mac"],
                                   "session-id": active.get("session", ""), "auth-info": "dot1x",
                                   **{k:active[k] for k in ("session-time", "rx-eapol", "tx-eapol", "username", "vlan-id",
                                                            "eap-method", "invalid-eapol", "eap-length-errors",
                                                            "reauthentications") if k in active}})
            elif path == SERVER:
                aaa = _wired_aaa(data, row)
                result.append({**row, **common, "auth-types": "dot1x", "accounting": aaa.get("accounting", False),
                               "about": "" if status == "authorized" else _closed(row, running),
                               "accounting-source": "port" if "accounting" in row else "profile" if row.get("aaa") else "default",
                               "effective-interim-update": aaa.get("interim-update", "")})
            elif path == CLIENT:
                result.append({**{k:v for k,v in row.items() if k != "password"}, **common,
                               "eap-methods": row.get("eap-methods", "eap-tls"),
                               "password-set": bool(row.get("password"))})
            else:
                mode = row.get("mode", "station")
                protocol = "802.11ad" if mode in WIGIG else "802.11s" if mode == MESH else "802.11"
                if "signal-strength-range" in row:
                    common["allow-signal-out-of-range"] = row.get("allow-signal-out-of-range", "10s")
                    sample = json.loads(_text(RUN / row[".id"][1:] / "signal-sample") or "{}")
                    if running and (0 <= time.monotonic() - sample.get("time", -120) <= 60
                                    or sample.get("signal-status") == "held"):
                        common.update({k:v for k,v in sample.items() if k in
                                       ("signal-dbm", "signal-status", "out-of-range-seconds")})
                result.append({**row, **common, "mode": mode, "connect": True, "wireless-protocol": protocol})
    return result


def _supplicant(data, path, row, directory):
    lines = ["ctrl_interface=" + str(directory / "ctrl"), "update_config=0"]
    if path == CLIENT:
        for key, option in (("eapol-version", "eapol_version"), ("fast-reauth", "fast_reauth")):
            if key in row:
                lines.append(option + "=" + str(int(row[key])))
    enterprise = False
    if path == CONNECT:
        sec = _selected(data, "security", row["security-profile"])
        enterprise = sec.get("authentication-types") == "wpa2-eap"
        protection = ("disabled", "allowed", "required").index(
            sec.get("management-protection", "allowed" if enterprise else "disabled"))
        ssid = row["ssid"].encode()
        mode = row.get("mode", "station")
        suites = _suites(sec)
        sae = "wpa3-psk" in suites
        if sae and ("sae-pwe" in sec or mode == "station"):
            pwe = ("hunting-and-pecking", "hash-to-element", "both").index(sec.get("sae-pwe", "both"))
            lines.append(f"sae_pwe={pwe}")
        if sae and sec.get("dh-groups"):
            lines.append("sae_groups=" + sec["dh-groups"].replace(",", " "))
        if mode == MESH:
            # SAE needs the actual passphrase. The restricted alphabet excludes
            # quotes, escapes, comments and line breaks. atomic() creates 0600.
            lines.extend(["network={", "ssid=" + ssid.hex(), "mode=5", "key_mgmt=SAE",
                          'psk="' + sec["passphrase"] + '"', "ieee80211w=2",
                          "frequency=" + str(row["frequency"]), "}", ""])
            return "\n".join(lines)
        if mode == "w60g-ap":
            lines.append("ap_scan=2")
            if "isolate-stations" in row:
                lines.append("ap_isolate=" + str(int(row["isolate-stations"])))
        cipher = "GCMP" if mode in WIGIG else "CCMP"
        lines.extend(["network={", "ssid=" + ssid.hex()])
        if suites:
            lines.extend(["proto=RSN", "pairwise=" + cipher, "group=" + cipher])
        if not suites:
            lines.append("key_mgmt=NONE")
        elif suites == {"owe"}:
            lines.extend(["key_mgmt=OWE", "ieee80211w=2"])
        elif enterprise:
            lines.extend(["key_mgmt=WPA-EAP", f"ieee80211w={protection}"])
        else:
            key = hashlib.pbkdf2_hmac("sha1", sec["passphrase"].encode(), ssid, 4096, 32)
            lines.extend(["key_mgmt=" + " ".join(name for word, name in (("wpa2-psk", "WPA-PSK"), ("wpa3-psk", "SAE")) if word in suites),
                          f"ieee80211w={2 if suites == {'wpa3-psk'} else max(protection, int(sae))}"])
            if sae:
                lines.append("sae_password=" + sec["passphrase"].encode().hex())
            if "wpa2-psk" in suites:
                lines.append("psk=" + key.hex())
        if sec.get("management-encryption"):
            lines.append("group_mgmt=" + profiles.MGMT_CIPHERS[sec["management-encryption"]])
        if mode == "w60g-ap":
            lines.extend(["mode=2", "frequency=" + str(row["frequency"])])
        if mode == "station":
            # Ask for the network by name too, as a hidden one does not tell its own.
            lines.append("scan_ssid=1")
        if mode in ("station", "w60g-station") and ("frequency" in row or "scan-list" in row):
            choices = " ".join(map(str, _station_frequencies(row)))
            lines.extend(["scan_freq=" + choices, "freq_list=" + choices])
        if row.get("mac-address"):
            lines.append("bssid=" + row["mac-address"])
    if path == CLIENT and _bare(row):
        _validate_identity(row)
        _validate_password(row)
        lines.extend(["ap_scan=0", "network={", "key_mgmt=IEEE8021X", "eapol_flags=0", "eap=MSCHAPV2",
                      'identity="' + row["identity"] + '"', "password=" + row["password"].encode().hex()])
    elif path == CLIENT or enterprise:
        if enterprise:
            row = _tls_values(sec)
        else:
            lines.extend(["ap_scan=0", "network={", "key_mgmt=IEEE8021X", "eapol_flags=0"])
            if row.get("require-ocsp"):
                lines.append("ocsp=2")
            if "fragment-size" in row:
                lines.append("fragment_size=" + str(row["fragment-size"]))
        _validate_tls(row)
        method = row.get("eap-methods", "eap-tls")
        trust = CERTS / (row["ca-certificate"] + ".crt")
        if trust.is_symlink() or not trust.is_file():
            raise ValueError("Install the EAP server CA first")
        from cryptography import x509
        from cryptography.x509.oid import ExtendedKeyUsageOID
        from openros_storage import _read
        try:
            signer = x509.load_pem_x509_certificate(_read(trust, 131072))
            if not signer.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
                raise ValueError
            if method == "eap-tls":
                # Never offer a router's web server identity as a client credential.
                crt, key = CERTS / (row["certificate"] + ".crt"), CERTS / (row["certificate"] + ".key")
                if (not all(p.is_file() and not p.is_symlink() for p in (crt, key))
                        or key.stat().st_mode & 0o077):
                    raise ValueError
                issued = x509.load_pem_x509_certificate(_read(crt, 131072))
                eku = issued.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                if (ExtendedKeyUsageOID.CLIENT_AUTH not in eku
                        or issued.extensions.get_extension_for_class(x509.BasicConstraints).value.ca):
                    raise ValueError
        except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension):
            raise ValueError("Check the EAP server CA, client certificate and private key permissions") from None
        tls = "tls_disable_tlsv1_0=1 tls_disable_tlsv1_1=1"
        if method == "eap-peap":
            tls += " peapver=0"
        lines.extend(['phase1="' + tls + '"', 'identity="' + row["identity"] + '"', f'ca_cert="{trust}"',
                      'domain_match="' + row["server-name"] + '"'])
        if method == "eap-tls":
            lines.extend(["eap=TLS", f'client_cert="{crt}"', f'private_key="{key}"'])
        else:
            # Hex encoding protects the config syntax, not the password. Only
            # the transient owner-only supplicant file receives this value.
            lines.extend(["eap=PEAP", 'phase2="auth=MSCHAPV2"'] if method == "eap-peap"
                         else ["eap=TTLS", 'phase2="auth=PAP"'])
            lines.append("password=" + row["password"].encode().hex())
        if row.get("anon-identity"):
            lines.append('anonymous_identity="' + row["anon-identity"] + '"')
    return "\n".join([*lines, "}", ""])


def _nft(batch):
    result = subprocess.run(["nft", "-f", "-"], input=batch, text=True, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=2)
    if result.returncode:
        raise ValueError("Unable to install the wired access policy. Check netdev ingress and egress support.")


def _install(directory, dev, bridge, row):
    table = "openros_dot1x_" + directory.name
    # Only EAPOL reaches an unauthorized port. Frames for all or for a group
    # also require a live authorization.
    # The rules replace earlier ones in one step, so that a port that is in its bridge is never open in between.
    _nft(f"""add table netdev {table}
delete table netdev {table}
create table netdev {table}
add set netdev {table} authorized {{ type ether_addr; flags timeout; timeout 4s; }}
add set netdev {table} outgoing {{ type ether_addr; flags timeout; timeout 4s; }}
add chain netdev {table} rx {{ type filter hook ingress device "{dev}" priority -500; policy drop; }}
add chain netdev {table} tx {{ type filter hook egress device "{dev}" priority -500; policy drop; }}
add rule netdev {table} rx ether type 0x888e accept
add rule netdev {table} tx ether type 0x888e accept
add rule netdev {table} rx ether saddr @authorized accept
add rule netdev {table} tx ether daddr @outgoing accept
add rule netdev {table} tx ether daddr and {GROUP} @outgoing accept
""")
    try:
        timers = {k:row[k] for k in ("auth-timeout", "quiet-period") if k in row}
        atomic(directory / "guard", json.dumps({"dev": dev, "bridge": bridge, "ifindex": _text(NET/dev/"ifindex"),
                                                  "vid": row.get("access-vlan-id"), "mac": row["local-mac"],
                                                  "carrier": _text(NET/dev/"carrier_down_count"), "timers": timers}))
    except OSError:
        _nft(f"delete table netdev {table}\n")
        raise


def _authorize(directory, station):
    table = "netdev openros_dot1x_" + directory.name
    batch = f"flush set {table} authorized\nflush set {table} outgoing\n"
    if station:
        addr = profiles._station(station["mac"])
        batch += f"add element {table} authorized {{ {addr} }}\n"
        batch += f"add element {table} outgoing {{ {addr}, {GROUP} }}\n"
    _nft(batch)


def _access_vlan(dev, vid, attach=False):
    """Require one untagged access VLAN. Never edit an existing member's policy."""
    table = json.loads(command("bridge", "-j", "vlan", "show", "dev", dev))
    rows = [entry for item in table if item.get("ifname") == dev for entry in item.get("vlans", [])]
    if attach:
        if len(rows) > 1 or any(r.get("vlanEnd", r["vlan"]) != r["vlan"] or
                                not {"PVID", "Egress Untagged"} <= set(r.get("flags", [])) for r in rows):
            raise ValueError("Unexpected existing VLAN membership")
        if rows and rows[0]["vlan"] != vid:
            command("bridge", "vlan", "del", "dev", dev, "vid", rows[0]["vlan"])
        if not rows or rows[0]["vlan"] != vid:
            command("bridge", "vlan", "add", "dev", dev, "vid", vid, "pvid", "untagged")
        return _access_vlan(dev, vid)
    return (len(rows) == 1 and rows[0].get("vlan") == rows[0].get("vlanEnd", vid) == vid
            and {"PVID", "Egress Untagged"} <= set(rows[0].get("flags", [])))


def _station(directory, dev, timers=None):
    lines = _control(directory, dev, "STA-FIRST")
    for _ in range(16):
        if not lines or not MAC.fullmatch(lines[0]):
            break
        addr = lines[0]
        # Identity is supplemental display data, never an authorization input.
        # Reject duplicates in consumed fields without rejecting repeated vendor attributes.
        attrs = [line for line in lines[1:] if "=" in line and
                 line.startswith(("flags=", "vlan_id=", "dot1xAuth", "last_eap_type_as="))]
        info = _fields(attrs)
        if len(attrs) != len(info):
            return {}
        # Only a discovered station can have its EAPOL state machine updated.
        # A missing timer capability must never result in a traffic permit.
        for key, parameter in (("auth-timeout", "serverTimeout"), ("quiet-period", "quietPeriod")):
            if timers and key in timers:
                seconds = profiles._number(timers, key, 30, 5, 600)
                if _control(directory, dev, f"EAPOL_SET {addr} {parameter} {seconds}") != ["OK"]:
                    return {}
        if (len(lines) > 1 and lines[1].startswith("flags=") and "[AUTHORIZED]" in lines[1]
                and info.get("vlan_id", "0") in ("", "0")):
            session = info.get("dot1xAuthSessionId", "")
            result = {"mac": profiles._station(addr),
                      "session": session if re.fullmatch("[0-9A-Fa-f]{1,64}", session) else ""}
            identity = info.get("dot1xAuthSessionUserName", "")
            if identity and identity != "N/A" and identity.isprintable() and len(identity.encode()) <= 253:
                result["username"] = identity
            method = info.get("last_eap_type_as", "")
            if re.fullmatch(r"[0-9]+ \([a-zA-Z0-9 _/-]{1,64}\)", method):
                result["eap-method"] = method
            for key, source in (("session-time", "dot1xAuthSessionTime"), ("rx-eapol", "dot1xAuthEapolFramesRx"),
                                ("tx-eapol", "dot1xAuthEapolFramesTx"), ("invalid-eapol", "dot1xAuthInvalidEapolFramesRx"),
                                ("eap-length-errors", "dot1xAuthEapLengthErrorFramesRx"),
                                ("reauthentications", "dot1xAuthAuthReauthsWhileAuthenticated")):
                if re.fullmatch("[0-9]{1,20}", info.get(source, "")):
                    result[key] = int(info[source])
            return result
        lines = _control(directory, dev, "STA-NEXT " + addr)
    return {}


def _refresh(directory):
    marker = directory / "watch"
    if not marker.exists():
        return
    state = json.loads((directory / "guard").read_text())
    dev = _device(state["dev"])
    port = NET / dev
    lost = directory / "link-lost"
    vid = state.get("vid")

    def moved():
        """A port that joins a bridge for this service has to stay as it was then. Another one only has to be the same."""
        return _text(port / "ifindex") != state["ifindex"] or state["bridge"] and (
            _text(port / "address").lower() != state.get("mac", _text(port / "address").lower())
            or (port / "master").resolve() != (NET / state["bridge"]).resolve())

    if (moved() or state["bridge"] and _text(NET / state["bridge"] / "bridge" / "vlan_filtering") != ("1" if vid else "0")
            or vid and not _access_vlan(dev, vid)):
        if not lost.exists():
            atomic(lost, "1")
    if not lost.exists() and (_text(port / "carrier_down_count") != state["carrier"]
                              or _text(port / "address").lower() != state.get("mac", _text(port / "address").lower())):
        _begin_again(directory, dev, state)
        return
    station = {}
    if state.get("known") and _text(port / "carrier") == "1" and not lost.exists():
        # The cable is back. The device may have asked while nobody was listening.
        _invite({".id": "*" + directory.name, "interface": dev}, state.pop("known"))
        atomic(directory / "guard", json.dumps(state))
    if not lost.exists() and _text(port / "carrier") == "1" and _running(directory, SERVER):
        station = _station(directory, dev, state.get("timers"))
        if _text(port / "carrier_down_count") != state["carrier"] or _text(port / "carrier") != "1" or moved():
            station = {}
    _authorize(directory, station)
    if station:
        if vid:
            station["vlan-id"] = vid
        atomic(directory / "active", json.dumps({**station, "time": time.monotonic(), "carrier": state["carrier"]}))
    else:
        (directory / "active").unlink(missing_ok=True)


def _begin_again(directory, dev, state):
    """The cable was out, so whoever is there now has to sign in. The guard keeps the port closed meanwhile."""
    _authorize(directory, {})
    known = json.loads(_text(directory / "active") or "{}").get("mac") or state.get("known")
    config = (directory / "config").read_text()
    fresh = {**state, "carrier": _text(NET / dev / "carrier_down_count"), "mac": _text(NET / dev / "address").lower(), "known": known}
    _halt(directory, SERVER)
    atomic(directory / "config", config)
    _launch(directory, dev, SERVER, [str(directory / "config")])
    atomic(directory / "guard", json.dumps(fresh))


def _sample_signal(directory, timeout):
    policy = json.loads(_text(directory / "signal-policy") or "{}")
    if not policy or (directory / "signal-hold").exists() or not _running(directory, CONNECT):
        return
    dev = _device(policy["dev"])
    if (_text(NET / dev / "ifindex") != policy["index"] or _text(NET / dev / "address").lower() != policy["mac"]
            or _text(directory / "pid") != policy["pid"]):
        return
    sample_file = directory / "signal-sample"
    old = json.loads(_text(sample_file) or "{}")
    now = time.monotonic()
    sample = {"time": now, "signal-status": "unavailable"}

    def associated():
        current = _fields(_control(directory, dev, "STATUS"))
        return current.get("wpa_state") == "COMPLETED" and current.get("bssid", "").lower() == policy["ap"]

    try:
        if associated():
            signal = _fields(_control(directory, dev, "SIGNAL_POLL")).get("RSSI", "")
            if re.fullmatch(r"-[1-9][0-9]{0,2}", signal) and -127 <= int(signal) < 0:
                sample.update({"signal-dbm": int(signal), "signal-status": "in range"})
                if not policy["low"] <= int(signal) <= policy["high"]:
                    start = now
                    if (old.get("signal-status") == "outside" and 0 < now-old["time"] <= timeout
                            and old.get("carrier") == _text(NET / dev / "carrier_down_count")):
                        start = old["start"]
                    sample.update({"signal-status": "outside", "start": start,
                                   "carrier": _text(NET / dev / "carrier_down_count"),
                                   "out-of-range-seconds": int(now-start)})
                    if (policy["grace"] is not None and now-start >= policy["grace"] and associated()
                            and _control(directory, dev, "DISCONNECT") == ["OK"]):
                        sample["signal-status"] = "held"
                        atomic(directory / "signal-hold", "1")
    except OSError:
        sample = {"time": now, "signal-status": "unavailable"}
    atomic(sample_file, json.dumps(sample))


def monitor_signals(cursor):
    # Limit each pass to one supplicant so AP key expiry and roaming still run.
    pending = sorted(p.parent for p in RUN.glob("*/signal-policy")
                     if re.fullmatch("[0-9A-F]{8}", p.parent.name) and not (p.parent / "signal-hold").exists())
    if not pending:
        return 0
    directory = pending[cursor % len(pending)]
    with suppress(*ERRORS, KeyError, TypeError):
        with provider.locked("dot1x-" + directory.name, wait=False):
            _sample_signal(directory, 2 * len(pending) + 3)
    return cursor + 1


def _watch():
    # One supervisor for at most eight ports. Never extend the four-second
    # permit on a communication error or while an administrator disables a port.
    while True:
        for marker in RUN.glob("*/watch"):
            if re.fullmatch("[0-9A-F]{8}", marker.parent.name):
                try:
                    with provider.locked("dot1x-" + marker.parent.name, wait=False):
                        _refresh(marker.parent)
                except ERRORS:
                    pass
        time.sleep(0.75)


def _enabled(dev, *paths):
    """The entries of a port that are on. Avoid taking the WiFi lock in reverse order, as the network lock may be held."""
    try:
        data = json.loads(WIFI.read_text())
    except FileNotFoundError:
        return []
    return [row for path in paths for row in data.get("ports", {}).get(path, []) if row["interface"] == dev and not row["disabled"]]


def reserved(dev):
    """Whether a port joins a bridge for a service, so that it can have no other use."""
    return any(row.get("bridge") for row in _enabled(dev, SERVER, CONNECT))


def guarded(dev):
    """Whether devices sign in at this port. It is turned on once its guard is there."""
    return bool(_enabled(dev, SERVER))


def attached(port):
    """Whether an interface belongs to a bridge or a bond. A VRF only chooses its routes."""
    if not (port / "master").exists():
        return False
    master = (port / "master").resolve().name
    done = subprocess.run(["ip", "-d", "-j", "link", "show", "dev", master], capture_output=True, text=True, timeout=3)
    return done.returncode != 0 or json.loads(done.stdout)[0].get("linkinfo", {}).get("info_kind") != "vrf"


def _owned_port(dev, path, row):
    port = NET / dev
    stays = _stays(row, path)
    if stays and (_text(port / "type") != "1" or (port / "bridge").exists()
                  or attached(port) and not (port / "brport").exists()):
        raise ValueError("Select an Ethernet port. It may belong to a bridge, but not to a bond")
    if not stays and (_text(port / "address").lower() != row["local-mac"] or _text(port / "type") != "1"
                      or attached(port) or (port / "bridge").exists()):
        raise ValueError("Select the original unbridged Ethernet or WiFi device")
    if path == CONNECT:
        import openros_packages
        openros_packages.require("wireless")
        if not (port / "phy80211").is_dir() or _text(port / "carrier") == "1":
            raise ValueError("Select a disconnected, dedicated WiFi radio")
        if "country" in row:
            from openros_wifi import _country
            _country(row["country"], dev)
        if command("iw", "dev", dev, "link") != "Not connected.":
            raise ValueError("The selected station already has an active link")
        if "bridge" in row and re.search(r"(?m)^\s*4addr:\s*on", command("iw", "dev", dev, "info")):
            raise ValueError("Use a station without an existing 4-address assignment")
    else:
        import openros_lines
        import openros_pppoe
        if openros_lines.owns(dev) or openros_pppoe.owns(dev):
            raise ValueError("Disable MACsec and PPPoE before assigning this interface to 802.1X")
        if ((port / "phy80211").exists() or not (port / "device").exists()
                or (port / "physfn").exists() or _text(port / "phys_switch_id")):
            raise ValueError("A software-managed Ethernet endpoint is required")
    if stays and not _text(port / "carrier_down_count").isdecimal():
        raise ValueError("The driver of this port does not tell when its cable was out")
    if row.get("bridge"):
        saved = network()
        bridge = row["bridge"]
        if (saved["links"].get(bridge, {}).get("kind") != "bridge" or not (NET / bridge / "bridge").is_dir()
                or _text(NET / bridge / "bridge" / "vlan_filtering") != ("1" if row.get("access-vlan-id") else "0")
                or int(_text(NET / bridge / "bridge" / "group_fwd_mask") or "65535", 0) & 8
                or path == SERVER and not _text(port / "carrier_down_count").isdecimal()):
            raise ValueError("Select an OpenROS bridge with VLAN filtering only for an access VLAN and a port with carrier tracking")
        live = json.loads(command("ip", "-j", "address", "show", "dev", dev))
        if (dev in saved["ports"] or dev in saved["servers"] or saved["dhcp"].get(dev)
                or any(n == dev for n, _ in saved["addresses"]) or Path(f"/run/udhcpc.{dev}.pid").exists()
                or len(live) != 1 or live[0].get("ifname") != dev
                or any(a.get("scope") != "link" for a in live[0].get("addr_info", []))):
            raise ValueError("Use a dedicated unnumbered port with no DHCP or bridge assignment")


def _stays(row, path):
    """Whether a port is closed where it is, instead of joining a bridge for the service."""
    return path == SERVER and not row.get("bridge")


def _radio_mtu(row, directory):
    dev = _device(row["interface"])
    port = NET / dev
    current = _text(port / "mtu")
    requested = str(row["mtu"])
    saved = network()
    if (not current.isdecimal() or dev in saved["settings"] or dev in saved["servers"]
            or dev in saved["ports"] or dev in saved["dhcp"] or any(n == dev for n, _ in saved["addresses"])
            or any(port.glob("upper_*")) or Path(f"/run/udhcpc.{dev}.pid").exists()):
        raise ValueError("Quick radio MTU requires a dedicated interface without interface overrides")
    if current != requested:
        marker = {"dev": dev, "ifindex": _text(port / "ifindex"), "mac": row["local-mac"],
                  "previous": current, "requested": requested}
        atomic(directory / "mtu", json.dumps(marker))
        command("ip", "link", "set", "dev", dev, "mtu", requested)


def _restore_mtu(directory):
    saved = directory / "mtu"
    if not saved.is_file():
        return
    state = json.loads(saved.read_text())
    dev = _device(state["dev"])
    port = NET / dev
    if (_text(port / "ifindex") == state["ifindex"] and _text(port / "address").lower() == state["mac"]
            and _text(port / "mtu") == state["requested"] and not (port / "master").exists()):
        command("ip", "link", "set", "dev", dev, "mtu", state["previous"])
    saved.unlink()


def _arp_path(dev):
    return Path("/proc/sys/net/ipv4/neigh") / _device(dev) / "base_reachable_time_ms"


def arp_status(dev):
    flags = _text(NET / _device(dev) / "flags")
    result = {}
    if re.fullmatch("0x[0-9a-fA-F]+", flags):
        result["arp"] = "disabled" if int(flags, 16) & 0x80 else "enabled"
    limit = _text(_arp_path(dev))
    if limit.isdecimal():
        result["arp-timeout"] = int(limit) / 1000
    return result


def _arp_apply(row, directory):
    dev = _device(row["interface"])
    port = NET / dev
    before = arp_status(dev)
    time_path = _arp_path(dev)
    current_ms = _text(time_path)
    saved = network()
    if (dev in saved["settings"] or dev in saved["ports"] or dev in saved["servers"]
            or any(d == dev for d, _ in saved["addresses"]) or saved["dhcp"].get(dev)
            or "arp" not in before or not current_ms.isdecimal() or (port / "master").exists()):
        raise ValueError("ARP overrides require an unused, dedicated radio with Linux neighbor support")
    requested = row.get("arp", before["arp"])
    if requested == "disabled" and "arp-timeout" in row:
        raise ValueError("Enable ARP before setting a neighbor timeout")
    new_ms = str(1000 * row["arp-timeout"]) if "arp-timeout" in row else current_ms
    marker = {"dev": dev, "mac": row["local-mac"], "ifindex": _text(port / "ifindex"),
              "old": before["arp"], "new": requested, "old-ms": current_ms, "new-ms": new_ms}
    atomic(directory / "arp", json.dumps(marker))
    if new_ms != current_ms:
        time_path.write_text(new_ms + "\n")
    if requested != before["arp"]:
        command("ip", "link", "set", "dev", dev, "arp", "on" if requested == "enabled" else "off")
    if _text(time_path) != new_ms or arp_status(dev).get("arp") != requested:
        raise ValueError("The radio did not apply the ARP settings")


def _arp_release(directory):
    marker = directory / "arp"
    if not marker.is_file():
        return
    state = json.loads(marker.read_text())
    dev = _device(state["dev"])
    port = NET / dev
    if (_text(port / "ifindex") == state["ifindex"] and _text(port / "address").lower() == state["mac"]
            and not (port / "master").exists()):
        if state["old"] != state["new"] and arp_status(dev).get("arp") == state["new"]:
            command("ip", "link", "set", "dev", dev, "arp", "on" if state["old"] == "enabled" else "off")
        if state["new-ms"] != state["old-ms"] and _text(_arp_path(dev)) == state["new-ms"]:
            _arp_path(dev).write_text(state["old-ms"] + "\n")
    marker.unlink()


def _radio_role(row, directory):
    dev = _device(row["interface"])
    port = NET / dev
    phy = (port / "phy80211").resolve()
    if (not re.fullmatch(r"phy[0-9]+", phy.name) or any(
            p.parent != port and p.resolve() == phy for p in NET.glob("*/phy80211"))):
        raise ValueError("Use a dedicated wireless radio with just one network interface")
    mode = row["mode"]
    role = {MESH: "mesh point", "w60g-ap": "AP", "w60g-station": "managed"}[mode]
    from openros_wifi import _driver_info
    info = _driver_info(phy.name)
    freq = str(row["frequency"])
    entry = re.search(r"(?m)^\s*\*\s+" + freq + r" MHz\b(.*)$", info)
    if (not entry or "disabled" in entry[1] or role != "managed" and "no IR" in entry[1]
            or not re.search(r"(?m)^\s*\*\s+" + re.escape(role) + r"\s*$", info)
            or not re.search(r"(?m)^\s*type managed\s*$", command("iw", "dev", dev, "info"))):
        raise ValueError("Driver or regulatory rules do not permit that frequency and mode on a free station")
    if role == "managed":
        return
    link = json.loads(command("ip", "-j", "address", "show", "dev", dev))
    saved = network()
    if (len(link) != 1 or any(a.get("scope") != "link" for a in link[0].get("addr_info", []))
            or dev in saved["ports"] or dev in saved["servers"] or saved["dhcp"].get(dev)
            or any(n == dev for n, _ in saved["addresses"]) or Path(f"/run/udhcpc.{dev}.pid").exists()
            or any(port.glob("upper_*"))):
        raise ValueError("Use an unnumbered dedicated radio without upper devices or DHCP")
    atomic(directory / "radio", json.dumps({"dev": dev, "ifindex": _text(port / "ifindex"),
                                           "bridge": row.get("bridge", ""),
                                           "mac": row["local-mac"], "up": "UP" in link[0]["flags"]}))
    if mode == MESH:
        command("ip", "link", "set", "dev", dev, "down")
        command("iw", "dev", dev, "set", "type", "mp")
        command("ip", "link", "set", "dev", dev, "up")


def _release_radio(directory):
    marker = directory / "radio"
    if not marker.exists():
        return
    state = json.loads(marker.read_text())
    dev = _device(state["dev"])
    port = NET / dev
    if (_text(port / "ifindex") == state["ifindex"] and _text(port / "address").lower() == state["mac"]
            and not (port / "master").exists()):
        info = command("iw", "dev", dev, "info")
        if re.search(r"(?m)^\s*type (mesh point|AP)\s*$", info):
            command("ip", "link", "set", "dev", dev, "down")
            command("iw", "dev", dev, "set", "type", "managed")
        elif not re.search(r"(?m)^\s*type managed\s*$", info):
            raise ValueError("Radio mode changed outside OpenROS")
        command("ip", "link", "set", "dev", dev, "up" if state["up"] else "down")
    marker.unlink()


def _radio_ready(dev, row):
    if row.get("mode") not in (MESH, "w60g-ap"):
        return True
    expected = "mesh point" if row["mode"] == MESH else "AP"
    info = command("iw", "dev", dev, "info")
    return (re.search(r"(?m)^\s*type " + expected + r"\s*$", info)
            and re.search(r"\(" + str(row["frequency"]) + r" MHz\)", info))


def _stop_locked(directory, path, held=False):
    """held: the port stays closed, because its service starts again or cannot start."""
    (directory / "watch").unlink(missing_ok=True)
    for marker in ("signal-policy", "signal-sample", "signal-hold"):
        (directory / marker).unlink(missing_ok=True)
    (directory / "active").unlink(missing_ok=True)
    guard = directory / "guard"
    if guard.exists() and held:
        _authorize(directory, {})
    elif guard.exists():
        state = json.loads(guard.read_text())
        port = NET / _device(state["dev"])
        if (state["bridge"] and (port / "master").exists() and _text(port / "ifindex") == state["ifindex"]
                and (port / "master").resolve() == (NET / state["bridge"]).resolve()):
            command("ip", "link", "set", "dev", state["dev"], "nomaster")
        _nft(f"delete table netdev openros_dot1x_{directory.name}\n")
        guard.unlink()
    if (directory / "radio").exists():
        role = json.loads((directory / "radio").read_text())
        dev = _device(role["dev"])
        port = NET / dev
        if (role.get("bridge") and _text(port / "ifindex") == role["ifindex"]
                and _text(port / "address").lower() == role["mac"]
                and (port / "master").resolve() == (NET / _device(role["bridge"])).resolve()):
            command("ip", "link", "set", "dev", dev, "nomaster")
    _halt(directory, path)
    _arp_release(directory)
    _release_radio(directory)
    _restore_mtu(directory)
    wds = directory / "wds"
    if wds.exists():
        state = json.loads(wds.read_text())
        port = NET / _device(state["dev"])
        if _text(port / "ifindex") == state["ifindex"]:
            if (port / "master").resolve() == (NET / state["bridge"]).resolve():
                command("ip", "link", "set", "dev", state["dev"], "nomaster")
            if not (port / "master").exists():
                command("iw", "dev", state["dev"], "set", "4addr", "off")
        wds.unlink()
    (directory / "link-lost").unlink(missing_ok=True)
    restore_chains(directory)


def _launch(directory, dev, path, args, row=None):
    """Start the service of a port and wait until it answers."""
    proc = subprocess.run([_program(path), "-B", "-P", str(directory / "pid"), *args],
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          timeout=8)
    if not proc.returncode:
        for _ in range(80 if (row or {}).get("mode") in (MESH, "w60g-ap") else 12):
            if _running(directory, path):
                with suppress(OSError):
                    if _control(directory, dev, "PING") == ["PONG"] and (row is None or _radio_ready(dev, row)):
                        return
            time.sleep(0.05)
    raise ValueError("Failed to start the requested access service")


def _shut(directory, row):
    """Close a port whose service does not run. It is off when even that is not possible."""
    dev = _device(row["interface"])
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        _install(directory, dev, "", {**row, "local-mac": _text(NET / dev / "address").lower()})
    except ERRORS:
        command("ip", "link", "set", "dev", dev, "down")
        raise


def protect():
    """Close the ports where devices sign in before anything turns them on. The services start later."""
    try:
        rows = json.loads(WIFI.read_text()).get("ports", {}).get(SERVER, [])
    except FileNotFoundError:
        return
    except (OSError, ValueError) as error:
        print(f"OpenROS: the ports with a login are not known: {error}", file=sys.stderr)
        return
    for row in rows:
        if not row["disabled"] and _stays(row, SERVER) and (NET / row["interface"]).exists():
            directory = RUN / row[".id"][1:]
            try:
                with provider.locked("dot1x-" + directory.name):
                    _shut(directory, row)
            except ERRORS as error:
                print(f"OpenROS: {row['interface']} has no guard yet: {error}", file=sys.stderr)


def _start_locked(data, path, row, directory, renew=False):
    """renew: start a running service with new settings."""
    dev = row["interface"]
    held = _stays(row, path) and json.loads(_text(directory / "guard") or "{}").get("ifindex") == _text(NET / dev / "ifindex")
    if _running(directory, path) and not renew:
        if path != SERVER:
            return
        if not (directory / "link-lost").exists() and (directory / "watch").exists():
            provider.worker(__file__, "wired-access")
            return
        _stop_locked(directory, path, held)
    elif renew or any((directory / marker).exists() for marker in ("guard", "wds", "radio", "mtu", "arp", "antenna")):
        _stop_locked(directory, path, held)
    _owned_port(dev, path, row)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    ctl = directory / "ctrl"
    ctl.mkdir(mode=0o700, exist_ok=True)
    (directory / "pid").unlink(missing_ok=True)
    if path == SERVER:
        aaa = _wired_aaa(data, row)
        if _stays(row, path):
            row = {**row, "local-mac": profiles._station(_text(NET / dev / "address"))}
        config = "\n".join(["driver=wired", "interface=" + dev, "ctrl_interface=" + str(ctl),
                            "ssid=OpenROS-Wired", "use_pae_group_addr=1", "max_num_sta=1",
                            "eapol_version=" + str(row.get("eapol-version", 2)),
                            "eap_reauth_period=" + str(row.get("reauth-timeout", 3600)),
                            *profiles.radius(aaa, {"name": dev, "mac-address": row["local-mac"]}, service="dot1x"), ""])
        args = [str(directory / "config")]
    else:
        config = _supplicant(data, path, row, directory)
        args = ["-i", dev, "-D", "wired" if path == CLIENT else "nl80211", "-c", str(directory / "config")]
    try:
        atomic(directory / "config", config)
        if path == CONNECT:
            apply_chains(row, dev, row["local-mac"], directory)
        if path == SERVER:
            _install(directory, dev, row.get("bridge", ""), row)
            # It was left off when the router started, so that nobody reached the router before the guard was there.
            if not yes(network()["settings"].get(dev, {}).get("disabled", "no")):
                command("ip", "link", "set", "dev", dev, "up")
        elif path == CONNECT and row.get("mode") in (MESH, *WIGIG):
            _radio_role(row, directory)
            if "mtu" in row:
                _radio_mtu(row, directory)
            if {"arp", "arp-timeout"} & row.keys():
                _arp_apply(row, directory)
        elif path == CONNECT and row.get("bridge"):
            command("iw", "dev", dev, "set", "4addr", "on")
            try:
                atomic(directory / "wds", json.dumps({"dev": dev, "bridge": row["bridge"],
                                                        "ifindex": _text(NET / dev / "ifindex")}))
            except OSError:
                command("iw", "dev", dev, "set", "4addr", "off")
                raise
            command("ip", "link", "set", "dev", dev, "master", row["bridge"])
            args.extend(["-b", row["bridge"]])
        _launch(directory, dev, path, args, row)
        if path == CONNECT and "signal-strength-range" in row:
            from openros_wifi import ensure_policy
            low, high, grace = _signal_limits(row)
            for marker in ("signal-hold", "signal-sample"):
                (directory / marker).unlink(missing_ok=True)
            atomic(directory / "signal-policy", json.dumps({
                "dev": dev, "index": _text(NET / dev / "ifindex"), "mac": row["local-mac"],
                "pid": _text(directory / "pid"), "ap": row["mac-address"].lower(),
                "low": low, "high": high, "grace": grace}))
            ensure_policy()
        if path == CONNECT and row.get("mode") in (MESH, "w60g-ap") and row.get("bridge"):
            command("ip", "link", "set", "dev", dev, "master", row["bridge"])
        if path == SERVER:
            if row.get("bridge"):
                command("ip", "link", "set", "dev", dev, "master", row["bridge"])
            if row.get("access-vlan-id") and not _access_vlan(dev, row["access-vlan-id"], attach=True):
                raise ValueError("Failed to assign the access VLAN")
            atomic(directory / "watch", "1")
            provider.worker(__file__, "wired-access")
    except ERRORS:
        _stop_locked(directory, path, held)
        raise ValueError("Access service unavailable. Verify port, daemon, credentials and netdev policy support.") from None


def _operate(data, path, row, start, renew=False):
    """renew: the service starts again, or will. A port that is closed where it is stays closed until then."""
    directory = RUN / row[".id"][1:]
    with provider.locked("dot1x-" + directory.name):
        if start:
            _start_locked(data, path, row, directory, renew)
        else:
            _stop_locked(directory, path, renew and _stays(row, path))


def _invite(row, address):
    """Ask a device to sign in again. It saw no change on its cable, so it would not start by itself."""
    if address:
        with suppress(OSError):
            _control(RUN / row[".id"][1:], row["interface"], "NEW_STA " + profiles._station(address))


def renew(data):
    """Start the ports that ask the servers of /radius with the present ones. Who is signed in is asked again."""
    for row in data.get("ports", {}).get(SERVER, []):
        if row["disabled"] or row.get("aaa"):
            continue
        with provider.locked("network"):
            _begin(data, row, renew=True)


def _begin(data, row, renew=False):
    """Start the service of a port without anybody who waits for the result. The port is closed when it does not start."""
    directory = RUN / row[".id"][1:]
    known = _status(row, SERVER)[2].get("mac")
    try:
        _operate(data, SERVER, row, True, renew)
    except ERRORS:
        print("OpenROS: unable to start managed access port " + row["interface"], file=sys.stderr)
        if _stays(row, SERVER) and (NET / row["interface"]).exists():
            with suppress(*ERRORS), provider.locked("dot1x-" + directory.name):
                _shut(directory, row)
        return
    _invite(row, known)


def _reauthenticate(path, row):
    dev, directory = row["interface"], RUN / row[".id"][1:]
    with provider.locked("network"), provider.locked("dot1x-" + directory.name):
        if (row["disabled"] or not _stays(row, path) and _text(NET / dev / "address").lower() != row.get("local-mac")
                or _text(NET / dev / "carrier") != "1" or not _running(directory, path)):
            raise ValueError("Use a running 802.1X service on the original physical link")
        request = "REAUTHENTICATE"
        if path == SERVER:
            active = _status(row, path)[2]
            guard = json.loads((directory / "guard").read_text())
            if (not active or guard["dev"] != dev or _text(NET / dev / "ifindex") != guard["ifindex"]
                    or row.get("bridge") and (NET / dev / "master").resolve() != (NET / row["bridge"]).resolve()
                    or _station(directory, dev).get("mac") != active["mac"]):
                raise ValueError("No current authorized station on this bridge port")
            request = "EAPOL_REAUTH " + profiles._station(active["mac"])
        if _control(directory, dev, request) != ["OK"]:
            raise ValueError("The access service declined reauthentication")
    return {".id": row[".id"], "interface": dev, "status": "reauthentication requested"}


def change(data, path, verb, attrs, validate_all, save, cap_owner, radio_id):
    updated = deepcopy(data)
    rows = updated.setdefault("ports", {}).setdefault(path, [])
    ref = attrs.pop(".id", None)
    if "reauthenticate" in attrs:
        request = attrs.pop("reauthenticate")
        if request is True:
            row = next((r for r in rows if r[".id"] == ref), None)
            if path not in (CLIENT, SERVER) or verb != "set" or not row or attrs:
                raise ValueError("Request reauthentication alone on a configured access port")
            return _reauthenticate(path, row)
    if verb == "add":
        if ref is not None:
            raise ValueError("New access port IDs are allocated automatically")
        old = None
        row = {".id": "*" + secrets.token_hex(4).upper(), "disabled": True}
        if path == CONNECT:
            row["security-profile"] = profiles.DEFAULT_SECURITY["name"]
        rows.append(row)
    else:
        row = next((r for r in rows if r[".id"] == ref), None)
        if row is None:
            raise ValueError("Unknown access port")
        old = row.copy()
    if verb in ("add", "set"):
        if not attrs or attrs.keys() - _options(path):
            raise ValueError("Provide supported access port settings")
        if path == CLIENT:
            if attrs.get("eap-methods") == "eap-tls" and "password" not in attrs:
                row.pop("password", None)
            if attrs.get("eap-methods") in ("eap-peap", "eap-ttls", "eap-mschapv2") and "certificate" not in attrs:
                row.pop("certificate", None)
            if row.get("password") and "password" not in attrs and any(
                    key in attrs and attrs[key] != row.get(key) for key in
                    ("interface", "identity", "ca-certificate", "server-name", "eap-methods")):
                raise ValueError("Re-enter the EAP password when changing port, identity, method or server trust")
        if attrs.get("interface", row.get("interface")) != row.get("interface"):
            row.pop("local-mac", None)
        row.update(attrs)
        if path == SERVER:
            if attrs.get("access-vlan-id") == 0:
                row.pop("access-vlan-id", None)
            for key in ("aaa", "bridge", "accounting"):
                if row.get(key) in ("", "none"):
                    row.pop(key)
        for key in ("anon-identity", "mac-address"):
            if row.get(key) in ("", "none"):
                row.pop(key)
        if path == CONNECT and row.get("bridge") in ("", "none"):
            row.pop("bridge")
        if path == CONNECT and row.get("country") in ("", "none"):
            row.pop("country")
        if path == CONNECT:
            for key in CHAIN_KEYS:
                if attrs.get(key) in ("", "default"):
                    row.pop(key, None)
            if attrs.get("security-profile") in ("", "none"):
                row["security-profile"] = profiles.DEFAULT_SECURITY["name"]
            if attrs.get("signal-strength-range") in ("", "none"):
                row.pop("signal-strength-range", None)
                row.pop("allow-signal-out-of-range", None)
            if attrs.get("scan-list") in ("", "none"):
                row.pop("scan-list", None)
            if attrs.get("arp") in ("", "default"):
                row.pop("arp", None)
            if "mode" in attrs and row["mode"] != "w60g-ap" and "isolate-stations" not in attrs:
                row.pop("isolate-stations", None)
            for key in ("mtu", "frequency", "arp-timeout"):
                if attrs.get(key) == 0:
                    row.pop(key, None)
    elif attrs:
        raise ValueError("Unexpected access port arguments")
    elif verb in ("enable", "disable"):
        row["disabled"] = verb == "disable"
    elif verb == "remove":
        rows.remove(row)
    else:
        raise ValueError("Unknown access port action")
    start = verb != "remove" and not row["disabled"]
    if start:
        dev = _device(row.get("interface"))
        if "local-mac" not in row:
            row["local-mac"] = profiles._station(_text(NET / dev / "address"))
        if cap_owner(radio_id(dev, row["local-mac"])):
            raise ValueError("Release the managed CAP assignment first")
    validate_all(updated)
    with Path("/run/openros-network.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        was_enabled = old is not None and not old["disabled"]
        same = was_enabled and {k: v for k, v in row.items() if k != "comment"} == {k: v for k, v in old.items() if k != "comment"}
        # A service that does not run starts again when it is asked for.
        kept = start and same and (path == CONNECT or _status(row, path)[0] and not (RUN / row[".id"][1:] / "link-lost").exists())
        # A port that stays where it is stays closed for the moment between the old settings and the new ones.
        renewed = (start and was_enabled and row["interface"] == old["interface"]
                   and _stays(row, path) and _stays(old, path))
        known = _status(old, path)[2].get("mac") if path == SERVER and was_enabled else None
        if was_enabled and start and not kept and not renewed:
            _operate(data, path, old, False)
        if (start or was_enabled) and not kept:
            try:
                _operate(updated, path, row if start else old, start, renewed)
            except ERRORS:
                if was_enabled:
                    with suppress(*ERRORS):
                        _operate(data, path, old, True, renewed)
                        _invite(old, known)
                raise
            if start:
                _invite(row, known)
        try:
            save(updated)
        except OSError:
            if was_enabled != start:
                _operate(data, path, old or row, was_enabled)
            raise
    if verb == "remove":
        return {".id": ref, "removed": True}
    return next(item for item in read(updated, path) if item[".id"] == row[".id"])


def replay(data):
    for path, rows in data.get("ports", {}).items():
        for row in rows:
            if row["disabled"]:
                continue
            with provider.locked("network"):
                if path == SERVER:
                    _begin(data, row)
                    continue
                try:
                    _operate(data, path, row, True)
                except ERRORS:
                    print("OpenROS: unable to start managed access port " + row["interface"], file=sys.stderr)


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit("Expected the access port worker switch")
    _watch()
