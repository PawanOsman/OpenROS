# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""An explicit, temporary IP session on a dedicated Linux USB MBIM modem.

Reads never start a modem transaction. Saved settings contain no connect intent.
Session ownership and the MBIM transaction counter only live in /run.
"""
from contextlib import suppress
from copy import deepcopy
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

import openros_network as net
import openros_provider as provider
import openros_quick_network as gateway
import openros_storage as storage

LTE = "interface/lte"
APN = LTE + "/apn"
SETTINGS = LTE + "/settings"
CELL = "interface/lte-cell-monitor"
QUICK = "quick-set/lte"
STATUS = ("!status !running !ip-address !gateway !dns-servers !registration-status !current-operator "
          "!access-technology !data-class !rssi !rsrp !rsrq !sinr !rscp !ec-no !ec-io !nr-rsrp !nr-rsrq "
          "!nr-sinr !signal-age !session-uptime")
POLICY = "#mtu network-mode operator ?allow-roaming"
POLICY_FIELDS = {"mtu", "network-mode", "operator", "allow-roaming"}
DETAILS = (" !operator-code !roaming !frame-error-rate !pin-status !functionality !packet-service "
           "!active-sim-slot !sim-slot-status "
           "!highest-data-class !uplink-speed !downlink-speed !sample-age !current-mtu !rx-bytes !tx-bytes "
           "!current-cell-id !phy-cell-id !enb-id !sector-id !primary-band !lac !earfcn")
SCHEMAS = {
    LTE: ("set enable disable", "!name !manufacturer !model !revision !mode apn-profile ?refresh ?connect "
          "?accept-charges ?accept-roaming-charges !disabled !carrier !ip-type !ipv6-address !ipv6-gateway "
          "!use-peer-dns !negotiated-mtu " + POLICY + " " + STATUS + DETAILS),
    APN: ("add set remove", "*name apn ?use-network-apn ?use-peer-dns ?add-default-route #default-route-distance "
          "ip-type !ipv6-interface authentication auth-operator user password !password-set !selected !active !?default comment"),
    SETTINGS: ("set", "mode interface apn-profile ?release-missing !available !running !session-state "
               "!selected-profile !registration-status !current-operator !highest-data-class !pin-status "
               "sim-slot !active-sim-slot !sim-slot-status !functionality !current-mtu !sample-age " + POLICY),
    CELL: ("", "!interface !rssi !age !registration-status !current-operator !data-class "
           "!operator-code !highest-data-class !frame-error-rate !roaming"),
    QUICK: ("set", "?enabled interface apn ?add-default-route #default-route-distance bridge "
            "?reconnect ?accept-charges !lte-running " + STATUS.replace("!dns-servers", "!carrier-dns")
            + " " + gateway.fields(QUICK)),
}
SINGLE = {SETTINGS, QUICK}
SECRET_FIELDS = {APN: {"password"}}
HINTS = {
    LTE: "Select a dedicated USB MBIM modem and APN profile under LTE Settings. Set refresh=yes for status. "
         "Set connect=yes and accept-charges=yes to start a billable session. Roaming additionally requires "
         "a pinned operator, allow-roaming=yes and fresh accept-roaming-charges=yes. Disable disconnects.",
    APN: "Choose ipv4, ipv6 or ipv4v6. Use a literal APN or use-network-apn=yes for the network default. "
         "Use Peer DNS publishes the negotiated resolvers while connected. Choose a route metric from 1 to 65535. "
         "PAP, CHAP and MSCHAPv2 require a literal APN, user, password and exact carrier auth-operator before a session starts. "
         "If omitted when creating a profile, auth-operator uses the operator in LTE Settings. "
         "Both operator selections must match the serving network. Connections always require explicit consent.",
    SETTINGS: "Mode off or mbim. Select one dedicated Linux cdc_mbim interface. No other modem manager may use it. "
              "MTU 0 keeps the modem MTU. Network Mode and Operator constrain activation to the reported "
              "class and PLMN without changing registration. SIM Slot accepts auto or a zero-based MBIM slot "
              "number to require for data activation. The modem's slot assignment stays unchanged. "
              "Disable the session before editing. "
              "Release Missing clears a stale local record after physical removal, without contacting any device.",
    CELL: "Last explicitly requested signal and registration sample. RSSI is the MBIM 0-31 index.",
    QUICK: "Select MBIM mode first. Set enabled=yes, accept-charges=yes, interface and a literal APN to start "
           "a billable session. Choose LAN ports, LAN address and optional DHCP or NAT for a gateway. After reboot "
           "use reconnect=yes with fresh consent and APN. Disable with enabled=no alone. "
           "UPnP permits inbound mappings for trusted LAN clients. Use a dedicated new private /24 to /30 "
           "LAN with NAT and a custom firewall.",
}
RUN = Path("/run/openros-lte")
ACTIVE = RUN / "session.json"
SNAPSHOT = RUN / "sample.json"
PEER_DNS = Path("/run/openros-lte-dns.conf")
NET = Path("/sys/class/net")
DEVICE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
DEFAULTS = {SETTINGS: {"mode": "off", "interface": "", "apn-profile": ""},
            APN: {"add-default-route": False, "default-route-distance": 500}}


def _profile(row):
    name = row.get("apn", "")
    if type(row.get("use-network-apn", False)) is not bool or type(row.get("use-peer-dns", False)) is not bool:
        raise ValueError("Expected yes or no for APN and DNS options")
    # With use-network-apn the literal name is kept, and the session asks for the one of the network.
    if (name or not row.get("use-network-apn")) and (not isinstance(name, str) or len(name) > 100 or any(
            not re.fullmatch("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part) for part in name.split("."))):
        raise ValueError("Specify a literal carrier APN, up to 100 characters")
    if row.get("ip-type", "ipv4") not in ("ipv4", "ipv6", "ipv4v6"):
        raise ValueError("Use ipv4, ipv6 or ipv4v6")
    auth = row.get("authentication", "none")
    if auth not in ("none", "pap", "chap", "mschapv2"):
        raise ValueError("APN authentication requires none, pap, chap or mschapv2")
    if row.get("auth-operator") and not re.fullmatch(r"[0-9]{5,6}", row["auth-operator"]):
        raise ValueError("Specify the exact five- or six-digit carrier code for these credentials")
    for field in ("user", "password"):
        value = row.get(field, "")
        if not isinstance(value, str) or value and not value.isprintable() or len(value.encode("utf-16-le")) > 128:
            raise ValueError("Supply a user and password of 1–64 printable UTF-16 units")
    metric = row["default-route-distance"]
    if type(metric) is not int or not 1 <= metric <= 65535 or type(row["add-default-route"]) is not bool:
        raise ValueError("Select a route metric between 1 and 65535")


def _credentials(profile):
    """What a session with a login needs. A profile may lack it until it is used."""
    if profile.get("authentication", "none") == "none":
        return
    if profile.get("use-network-apn") or not profile.get("apn"):
        raise ValueError("Authenticated profiles need a literal carrier APN")
    if not profile.get("auth-operator"):
        raise ValueError("Specify the exact five- or six-digit carrier code for these credentials")
    if not (profile.get("user", "").strip() and profile.get("password", "").strip()):
        raise ValueError("Supply a user and password of 1–64 printable UTF-16 units")


def _validate(tables):
    if len(tables[APN]) > 64:
        raise ValueError("Use at most 64 APN profiles")
    for row in tables[APN]:
        _profile(row)
    settings = tables[SETTINGS][0]
    if "release-missing" in settings:
        raise ValueError("Release Missing is a one-time operation")
    if settings["mode"] not in ("mbim", "off"):
        raise ValueError("Mode must be off or mbim")
    if not re.fullmatch(r"auto|[0-9]|[12][0-9]|3[01]", settings.get("sim-slot", "auto")):
        raise ValueError("Use sim-slot=auto or an MBIM slot index from 0 to 31")
    if settings["mode"] == "mbim" or settings["interface"]:
        if not DEVICE.fullmatch(settings["interface"]):
            raise ValueError("Choose one dedicated MBIM interface")
    if settings["apn-profile"] and not any(r["name"] == settings["apn-profile"] for r in tables[APN]):
        raise ValueError("Unknown APN profile")
    mtu = settings.get("mtu", 0)
    if type(mtu) is not int or mtu != 0 and not 1280 <= mtu <= 1500:
        raise ValueError("Use MTU 1280–1500 or 0 for the current modem MTU")
    if settings.get("network-mode", "any") not in ("any", "3g", "lte", "5g"):
        raise ValueError("Choose any, 3g, lte or 5g as the required service class")
    if settings.get("operator") and not re.fullmatch(r"[0-9]{5,6}", settings["operator"]):
        raise ValueError("Specify a five- or six-digit network operator code")
    if settings.get("allow-roaming") and not settings.get("operator"):
        raise ValueError("A roaming session requires a pinned operator code")


# The profile a new router has. Nothing uses it before a modem is selected and a session is started.
DB = provider.Database("lte", SCHEMAS, DEFAULTS, {SETTINGS}, _validate, secrets_map=SECRET_FIELDS, initial={
    SETTINGS: [{"apn-profile": "default"}],
    APN: [{"name": "default", "apn": "internet", "add-default-route": True, "default-route-distance": 2, "ip-type": "ipv4v6",
           "use-network-apn": True, "use-peer-dns": True}]})
validate_settings = DB.validate_settings


def boot():
    # A reboot always needs fresh consent to use metered data.
    if not ACTIVE.exists():
        PEER_DNS.unlink(missing_ok=True)


def _value(path):
    try:
        text = path.read_text().strip()
    except OSError:
        return ""
    return text[:96] if text.isprintable() else ""


def _devices():
    devices = {}
    for path in sorted(NET.iterdir()):
        if not DEVICE.fullmatch(path.name) or (path / "device/driver").resolve().name != "cdc_mbim":
            continue
        parent = (path / "device").resolve()
        nodes = [p for p in (parent / "usbmisc").glob("cdc-wdm*") if re.fullmatch("cdc-wdm[0-9]{1,4}", p.name)]
        if len(nodes) != 1:
            continue
        node = Path("/dev") / nodes[0].name
        if node.is_symlink() or not node.is_char_device():
            continue
        info = node.stat()
        if _value(nodes[0] / "dev") != f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}":
            continue
        raw = f"{parent}:{info.st_ino}:{_value(path/'ifindex')}:{node}"
        token = hashlib.sha256(raw.encode()).hexdigest()
        devices[path.name] = {".id": "*" + token[:8].upper(), "token": token, "control": str(node),
                              "name": path.name, "manufacturer": _value(parent.parent / "manufacturer"),
                              "model": _value(parent.parent / "product"), "revision": _value(parent.parent / "bcdDevice"),
                              "current-mtu": _value(path / "mtu"), "carrier": _value(path / "carrier") == "1",
                              "rx-bytes": _value(path / "statistics/rx_bytes"),
                              "tx-bytes": _value(path / "statistics/tx_bytes")}
    return devices


def _load(path):
    try:
        return json.loads(storage._read(path, 8192))
    except FileNotFoundError:
        return {}


def _field(text, key, default=""):
    matches = re.findall(r"(?m)^[ \t]*" + re.escape(key) + r":[ \t]*'([^'\r\n]{1,96})'[ \t]*$", text)
    return matches[0] if len(matches) == 1 and matches[0].isprintable() else default


def _mbim(device, state, action, close=False):
    live = _devices().get(device["name"], {})
    if device["token"] != live.get("token") or state.get("token", device["token"]) != device["token"]:
        raise ValueError("Modem identity changed. Re-select the physical device")
    argv = ["mbimcli", "--device=" + device["control"]]
    if state.get("trid"):
        argv.append("--no-open=" + str(state["trid"]))
    if not close:
        argv.append("--no-close")
    try:
        timeout = 185 if action == "--query-visible-providers" else 65 if action.startswith("--connect=") else 15
        proc = subprocess.run([*argv, action], capture_output=True, timeout=timeout,
                              env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("MBIM modem command unavailable or timed out") from None
    text = proc.stdout[:262144].decode("utf-8", "replace")
    if not close:
        number = _field(text, "TRID")
        if not number.isdecimal() or not 1 <= int(number) <= 0xffffffff:
            raise ValueError("Missing MBIM transaction identifier")
        state["trid"] = int(number)
        if state.get("owned"):
            net.atomic(ACTIVE, json.dumps(state))
    if proc.returncode:
        raise ValueError("MBIM operation failed. Check the device, SIM and registration state")
    return text


def _first(text, *labels):
    return next((value for label in labels if (value := _field(text, label))), "")


def _slot(device, state, *, details=False):
    result = {}
    mappings = _mbim(device, state, "--ms-query-device-slot-mappings")
    pairs = re.findall(r"(?m)^[ \t]*Executor '([0-9]+)': slot '([0-9]+)'[ \t]*$", mappings)
    if len(pairs) != 1 or pairs[0][0] != "0" or int(pairs[0][1]) > 31:
        return result
    number = str(int(pairs[0][1]))
    result["active-sim-slot"] = number
    if details:
        with suppress(ValueError):
            response = _mbim(device, state, "--ms-query-slot-info-status=" + number)
            result["sim-slot-status"] = _field(response, "Slot '" + number + "'")
    return result


def _sample(device, state, *, details=False, require_slot=False):
    reg = _mbim(device, state, "--query-registration-state")
    signal = _mbim(device, state, "--query-signal-state")
    packet = _mbim(device, state, "--query-packet-service-state")
    rssi = _first(signal, "RSSI [0-31,99]", "RSSI")
    error_rate = _first(signal, "Error rate [0-7,99]", "Error rate", "Frame error rate")
    registered = _first(reg, "Register state", "Registration state")
    plmn = _first(reg, "Provider ID", "Provider id")
    row = {"token": device["token"], "time": time.monotonic(),
           "registration-status": registered, "current-operator": _field(reg, "Provider name"),
           "operator-code": plmn if re.fullmatch("[0-9]{5,6}", plmn) else "",
           "roaming": registered == "roaming" if registered in ("home", "roaming") else "",
           "packet-service": _field(packet, "Packet service state"),
           "highest-data-class": _first(packet, "Highest available data class", "Highest available data classes"),
           "uplink-speed": _first(packet, "Uplink speed", "Uplink speed (bps)"),
           "downlink-speed": _first(packet, "Downlink speed", "Downlink speed (bps)"),
           "frame-error-rate": int(error_rate) if error_rate.isdecimal() and int(error_rate) < 8 else "",
           "access-technology": _field(reg, "Current cellular class"), "data-class": _field(reg, "Available data classes"),
           "rssi": int(rssi) if rssi.isdecimal() and int(rssi) <= 31 else ""}
    if require_slot:
        row.update(_slot(device, state, details=details))
    elif details:
        with suppress(ValueError):
            row.update(_slot(device, state, details=True))
    if details:
        # These two queries do not return SIM credentials or subscriber numbers.
        # Older modems may lack one of them. Only cache the named status values.
        with suppress(ValueError):
            radio = _mbim(device, state, "--query-radio-state")
            hardware = _first(radio, "Hardware radio state", "Hardware state")
            software = _first(radio, "Software radio state", "Software state")
            if hardware in ("on", "off") and software in ("on", "off"):
                row["functionality"] = "hardware " + hardware + ", software " + software
        with suppress(ValueError):
            pin = _mbim(device, state, "--query-pin-state")
            status = _first(pin, "PIN state", "Pin state")
            if status in ("locked", "unlocked"):
                row["pin-status"] = status
    if _devices().get(device["name"], {}).get("token") != device["token"]:
        raise ValueError("Modem changed during status refresh")
    net.atomic(SNAPSHOT, json.dumps(row))
    return row


def _admit(settings, sample, roaming_consent):
    if settings.get("sim-slot", "auto") != "auto" and sample.get("active-sim-slot") != settings["sim-slot"]:
        raise ValueError("Modem did not confirm the required SIM slot")
    if settings.get("operator") and sample["operator-code"] != settings["operator"]:
        raise ValueError("The modem is not registered on the selected operator")
    if sample["registration-status"] == "roaming":
        if not (roaming_consent and settings.get("allow-roaming") is True and settings.get("operator")):
            raise ValueError("Roaming requires a pinned operator, allow-roaming=yes and accept-roaming-charges=yes")
    elif sample["registration-status"] != "home":
        raise ValueError("Register the modem on its home network first")
    if sample["packet-service"] != "attached":
        raise ValueError("The modem must already have packet service attached")
    required = settings.get("network-mode", "any")
    if required != "any":
        labels = {s.lower() for s in re.findall("[A-Za-z0-9_-]+", sample["highest-data-class"])}
        classes = {"3g": {"umts", "hspa", "hsdpa", "hsupa", "hspa-plus"},
                   "lte": {"lte"}, "5g": {"5g-nsa", "5g-sa", "5g", "nr", "nr5g"}}
        if not labels.intersection(classes[required]):
            raise ValueError("The reported service class does not match Network Mode")


def _unused(dev):
    saved = net.load()
    live = json.loads(net.command("ip", "-j", "address", "show", "dev", dev))
    if (len(live) != 1 or live[0].get("ifname") != dev or live[0].get("master")
            or any(r.get("scope") != "link" for r in live[0].get("addr_info", []))
            or any(iface == dev for iface, _ in saved["addresses"]) or dev in saved["ports"]
            or saved["dhcp"].get(dev) or dev in saved["servers"] or Path(f"/run/udhcpc.{dev}.pid").exists()
            or any((NET / dev).glob("upper_*"))):
        raise ValueError("Use an unaddressed dedicated MBIM port without DHCP or upper devices")
    return "UP" in live[0].get("flags", [])


def _configuration(text, family, require_route):
    """Parse a single negotiated family. Refuse partial dual-stack setup."""
    chunks = re.split(r"(?im)^[ \t]*(?:\[[^\r\n\]]+\][ \t]+)?IPv([46]) configuration[^\r\n]*\r?$", text)
    if len(chunks) > 1:
        parts = [chunks[i+1] for i in range(1, len(chunks), 2) if chunks[i] == str(family)]
        if len(parts) != 1:
            raise ValueError("Modem did not return the requested IP family")
        part = parts[0]
    else:
        part = text
    interface, host = ((ipaddress.IPv4Interface, ipaddress.IPv4Address) if family == 4
                       else (ipaddress.IPv6Interface, ipaddress.IPv6Address))
    try:
        raw = _field(part, "IP [0]")
        if "%" in raw or "%" in _field(part, "Gateway"):
            raise ValueError
        address = interface(raw)
        gateway = host(_field(part, "Gateway")) if _field(part, "Gateway") else None
        servers = []
        for i in range(4):
            candidate = _field(part, f"DNS [{i}]")
            if not candidate or "%" in candidate:
                continue
            addr = host(candidate)
            if not (addr.is_multicast or addr.is_unspecified or addr.is_loopback or addr.is_link_local
                    or addr.is_reserved or getattr(addr, "ipv4_mapped", None)):
                servers.append(str(addr))
    except ValueError:
        raise ValueError(f"The modem returned an unsupported IPv{family} configuration") from None
    if (address.ip.is_loopback or address.ip.is_unspecified or address.ip.is_multicast or address.ip.is_reserved
            or getattr(address.ip, "ipv4_mapped", None) or address.ip.is_link_local or not address.network.prefixlen
            or require_route and (not gateway or gateway.is_multicast or gateway.is_reserved or gateway.is_unspecified
                                  or gateway.is_loopback or family == 4 and gateway.is_link_local
                                  or getattr(gateway, "ipv4_mapped", None) or address.ip == gateway)):
        raise ValueError(f"The modem did not return usable IPv{family} parameters")
    advertised = _field(part, "MTU")
    mtu = int(advertised) if advertised.isdecimal() and 576 <= int(advertised) <= 65535 else 0
    return address, gateway, servers, mtu


def _record_dns(state):
    if not state.get("use-peer-dns"):
        return
    values = state.get("dns", "").split(",")
    if not values or not values[0]:
        raise ValueError("The modem reported no usable peer DNS servers")
    if PEER_DNS.exists() or PEER_DNS.is_symlink():
        raise ValueError("A previous modem DNS override has not been released")
    # The resolver only receives validated IP literals. Ownership, APN, modem
    # metadata and MBIM transaction numbers stay in the private session file.
    state["dns-publication"] = "\n".join(values) + "\n"
    net.atomic(ACTIVE, json.dumps(state))
    storage._write(PEER_DNS, state["dns-publication"].encode("ascii"), mode=0o644)


def _release_dns(state):
    if not state.get("dns-publication"):
        return
    try:
        if storage._read(PEER_DNS, 1024) != state["dns-publication"].encode("ascii"):
            raise ValueError("Cellular DNS ownership changed. Inspect the resolver configuration")
        PEER_DNS.unlink()
    except FileNotFoundError:
        pass


def _watch_dns():
    """Retire resolvers on physical removal or carrier loss without polling MBIM."""
    down_since = None
    token = None
    while True:
        with provider.locked("lte-session"):
            state = _load(ACTIVE)
            if not state.get("dns-publication"):
                return
            if token != state["token"]:
                token = state["token"]
                down_since = None
            now = time.monotonic()
            try:
                device = _devices().get(state["interface"], {})
            except OSError:
                device = {}
            if device.get("carrier"):
                down_since = None
            elif down_since is None:
                down_since = now
            if (device.get("token") != token or state.get("phase") != "configured"
                    or down_since is not None and now - down_since >= 15):
                _release_dns(state)
                state.pop("dns-publication", None)
                net.atomic(ACTIVE, json.dumps(state))
                return
        time.sleep(3)


def _configure(state, text):
    families = {"ipv4": [4], "ipv6": [6], "ipv4v6": [4, 6]}[state["ip-type"]]
    values = {f: _configuration(text, f, state["default"]) for f in families}
    dev = state["interface"]
    modem = _devices().get(dev)
    if not modem or modem["token"] != state["token"] or _unused(dev) != state["up"]:
        raise ValueError("Modem or interface changed during activation")
    maximum = min((row[3] for row in values.values() if row[3]), default=0)
    state["negotiated-mtu"] = maximum or ""
    if state["mtu"]:
        if maximum and state["mtu"] > maximum:
            raise ValueError("The configured MTU exceeds the negotiated modem limit")
        if not modem["current-mtu"].isdecimal() or dev in net.load()["settings"]:
            raise ValueError("Cannot override an independently configured modem MTU")
        if int(modem["current-mtu"]) != state["mtu"]:
            state["previous-mtu"] = modem["current-mtu"]
            net.atomic(ACTIVE, json.dumps(state))
            net.command("ip", "link", "set", "dev", dev, "mtu", str(state["mtu"]))
    if not state["up"]:
        net.command("ip", "link", "set", "dev", dev, "up")
        state["raised"] = True
        net.atomic(ACTIVE, json.dumps(state))
    resolvers = []
    for family, (address, gateway, servers, mtu) in values.items():
        option = "-" + str(family)
        prefix = "" if family == 4 else "ipv6-"
        if _devices().get(dev, {}).get("token") != state["token"]:
            raise ValueError("Modem changed while setting addresses")
        net.command("ip", option, "address", "add", str(address), "dev", dev, "noprefixroute")
        state[prefix + "address"] = str(address)
        state[prefix + "gateway"] = str(gateway or "")
        resolvers.extend(servers)
        net.atomic(ACTIVE, json.dumps(state))
        if state["default"]:
            route = ["default", "via", str(gateway), "dev", dev, "onlink", "proto", "247",
                     "metric", str(state["metric"])]
            net.command("ip", option, "route", "add", *route)
            state[prefix + "route"] = route
            net.atomic(ACTIVE, json.dumps(state))
    state["dns"] = ",".join(dict.fromkeys(resolvers))
    _record_dns(state)
    state.update(phase="configured", since=time.monotonic())
    net.atomic(ACTIVE, json.dumps(state))
    if state.get("dns-publication"):
        provider.worker(__file__, "lte-dns")


def _disconnect(device, state):
    if not state.get("owned") or state["token"] != device["token"]:
        raise ValueError("This session does not belong to the selected modem")
    dev = device["name"]
    state["phase"] = "disconnect pending"
    net.atomic(ACTIVE, json.dumps(state))
    # Only undo objects actually added by this session. Preserve any existing
    # default route and never flush the interface address or routing tables.
    if not state.get("disconnected"):
        reply = _mbim(device, state, "--disconnect=0", close=True)
        if _field(reply, "Activation state") != "deactivated":
            raise ValueError("Modem disconnect could not be confirmed. Check its data session")
        state["disconnected"] = True
        state.pop("trid", None)
        net.atomic(ACTIVE, json.dumps(state))
    if _devices().get(dev, {}).get("token") != device["token"]:
        raise ValueError("Modem changed while disconnecting. Inspect the detached port")
    _release_dns(state)
    for option, prefix in (("-6", "ipv6-"), ("-4", "")):
        if state.get(prefix + "route"):
            current = json.loads(net.command("ip", "-j", option, "route", "show", "default", "dev", dev, "proto", "247"))
            if any(r.get("gateway") == state.get(prefix + "gateway") and r.get("metric") == state["metric"] for r in current):
                net.command("ip", option, "route", "del", *state[prefix + "route"])
        if state.get(prefix + "address"):
            current = json.loads(net.command("ip", "-j", option, "address", "show", "dev", dev))
            if any(f"{a['local']}/{a['prefixlen']}" == state[prefix + "address"]
                   for link in current for a in link["addr_info"]):
                net.command("ip", option, "address", "del", state[prefix + "address"], "dev", dev)
    if state.get("previous-mtu") and _value(NET / dev / "mtu") == str(state["mtu"]):
        net.command("ip", "link", "set", "dev", dev, "mtu", state["previous-mtu"])
    if state.get("raised"):
        net.command("ip", "link", "set", "dev", dev, "down")
    ACTIVE.unlink(missing_ok=True)


def _connect(device, profile, *, owner=None, roaming_consent=False):
    _profile(profile)
    _credentials(profile)
    if ACTIVE.exists():
        raise ValueError("Disconnect the current OpenROS cellular session first")
    dev = device["name"]
    settings = DB.load()[SETTINGS][0]
    if settings["mode"] != "mbim" or settings["interface"] != dev:
        raise ValueError("Select this modem under LTE Settings first")
    if PEER_DNS.exists() or PEER_DNS.is_symlink():
        raise ValueError("Release the previous cellular DNS record before connecting")
    state = {"interface": dev, "token": device["token"], "apn": "" if profile.get("use-network-apn") else profile.get("apn", ""),
             "profile": profile.get("name", ""),
             "ip-type": profile.get("ip-type", "ipv4"), "use-peer-dns": profile.get("use-peer-dns", False),
             "mtu": settings.get("mtu", 0),
             "up": _unused(dev), "default": profile["add-default-route"], "metric": profile["default-route-distance"]}
    if state["mtu"] and dev in net.load()["settings"]:
        raise ValueError("Remove conflicting interface settings before specifying an LTE MTU")
    if state["ip-type"] != "ipv4" and _value(Path("/proc/sys/net/ipv6/conf") / dev / "disable_ipv6") != "0":
        raise ValueError("IPv6 is not enabled on the selected modem interface")
    if owner is not None:
        # This tag authorizes a combined preset to disconnect only its own
        # session. Replacing a session from LTE does not inherit the tag.
        state["quick-owner"] = owner
    try:
        authenticated = profile.get("authentication", "none") != "none"
        if authenticated and settings.get("operator") != profile["auth-operator"]:
            raise ValueError("The selected operator differs from the APN credential destination")
        _admit(settings, _sample(device, state, require_slot=settings.get("sim-slot", "auto") != "auto"),
               roaming_consent)
        if _field(_mbim(device, state, "--query-connection-state=0"), "Activation state") != "deactivated":
            raise ValueError("Session zero is not idle. OpenROS cannot adopt an external bearer")
        state.update(owned=True, phase="connecting")
        net.atomic(ACTIVE, json.dumps(state))
        if authenticated:
            import openros_mbim_sms as transport
            transport.authenticate(device, state, profile)
            response = _mbim(device, state, "--query-connection-state=0")
        else:
            action = "--connect=session-id=0,ip-type=" + state["ip-type"]
            if not profile.get("use-network-apn"):
                action += ",access-string=" + profile["apn"]
            response = _mbim(device, state, action)
        if _field(response, "Activation state") != "activated":
            raise ValueError("MBIM activation was not confirmed")
        if not _field(response, "IP [0]"):
            response = _mbim(device, state, "--query-ip-configuration=0")
        _configure(state, response)
    except Exception:
        if state.get("owned"):
            try:
                _disconnect(device, state)
            except Exception:
                raise ValueError("Cellular startup failed. Disconnect may still be pending on the modem") from None
        elif state.get("trid"):
            with suppress(ValueError):
                _mbim(device, state, "--noop", close=True)
        raise


def _policy(settings):
    return {"network-mode": settings.get("network-mode", "any"), "mtu": settings.get("mtu", 0),
            "operator": settings.get("operator", ""), "allow-roaming": settings.get("allow-roaming", False)}


def _rows(tables):
    active, sample = _load(ACTIVE), _load(SNAPSHOT)
    settings = tables[SETTINGS][0]
    result = []
    for name, device in _devices().items():
        selected = settings["interface"] == name and settings["mode"] == "mbim"
        owned = device["token"] == active.get("token")
        row = {k: v for k, v in device.items() if k not in ("control", "token")}
        if selected:
            row.update(_policy(settings))
        row.update({"mode": "mbim" if selected else "off", "disabled": not owned,
                    "apn-profile": settings["apn-profile"] if selected else "",
                    "running": owned and active["phase"] == "configured" and device["carrier"],
                    "status": active["phase"] if owned else "idle" if selected else "unselected"})
        if sample.get("token") == device["token"]:
            from openros_cellular import serving
            row.update(serving(device))
            row.update({k: v for k, v in sample.items() if k not in ("time", "token")})
            row["sample-age"] = row["signal-age"] = int(time.monotonic() - sample["time"])
        if owned:
            row.update({"ip-address": active.get("address", ""), "gateway": active.get("gateway", ""),
                        "ipv6-address": active.get("ipv6-address", ""), "ipv6-gateway": active.get("ipv6-gateway", ""),
                        "ip-type": active.get("ip-type", "ipv4"), "use-peer-dns": bool(active.get("dns-publication")),
                        "negotiated-mtu": active.get("negotiated-mtu", ""),
                        "dns-servers": active.get("dns", ""), "apn-profile": active["profile"],
                        "session-uptime": int(time.monotonic() - active.get("since", time.monotonic()))})
        result.append(row)
    return result


def _read(path):
    tables = DB.load()
    if path == APN:
        settings = tables[SETTINGS][0]
        state = _load(ACTIVE)
        live = bool(state and state.get("phase") == "configured" and
                    _devices().get(state["interface"], {}).get("token") == state["token"])
        return [{"ip-type": "ipv4", "use-peer-dns": False, "use-network-apn": False,
                 "authentication": "none", **DB.public(APN, r), "password-set": bool(r.get("password")),
                 "selected": settings["apn-profile"] == r["name"], "default": r["name"] == "default",
                 "active": live and state.get("profile") == r["name"],
                 "ipv6-interface": state["interface"] if live and state.get("profile") == r["name"]
                 and state.get("ipv6-address") else ""} for r in tables[APN]]
    rows = _rows(tables)
    if path == LTE:
        return rows
    if path == CELL:
        return [{"interface": r["name"], "age": r["signal-age"],
                 **{key: r.get(key, "") for key in (".id", "registration-status", "current-operator", "data-class", "rssi",
                                                    "frame-error-rate", "operator-code", "roaming", "highest-data-class")}}
                for r in rows if "signal-age" in r]
    settings = tables[SETTINGS][0]
    selected = next((r for r in rows if r["name"] == settings["interface"]), {})
    if path == SETTINGS:
        state = _load(ACTIVE)
        return [{"sim-slot": "auto", **settings, **_policy(settings),
                 "selected-profile": state.get("profile", settings["apn-profile"]),
                 **{k:selected.get(k, "") for k in ("registration-status", "current-operator", "highest-data-class",
                                                     "functionality", "current-mtu", "pin-status", "sample-age",
                                                     "active-sim-slot", "sim-slot-status")},
                 "available": ",".join(r["name"] for r in rows), "running": selected.get("running", False),
                 "session-state": "missing modem" if state and selected.get("disabled", True) else state.get("phase", "idle")}]
    state = _load(ACTIVE)
    return [{".id": "*1", "enabled": bool(state), "interface": settings["interface"], "apn": state.get("apn", ""),
             "default-route-distance": state.get("metric", 500), "add-default-route": state.get("default", False),
             **{field[1:]: selected.get(field[1:], "") for field in STATUS.split()}}]


def _quick_row(data):
    row = _read(QUICK)[0]
    row["carrier-dns"] = row.pop("dns-servers", "")
    plan = data.get("gateways", {}).get(QUICK)
    state = _load(ACTIVE)
    ours = bool(state and state.get("quick-owner") == (plan["token"] if plan else "standalone"))
    if state and not ours:
        row.update({"status": "in use elsewhere", "apn": "", "running": False})
    if plan:
        row["interface"] = plan["wan"]["dev"]
    row.update({"enabled": bool(plan or ours), "lte-running": bool(ours and row.get("running"))})
    return gateway.display(data, QUICK, row)


def _quick_change(attrs):
    import openros_quick as presets
    import openros_wifi as wifi
    allowed = {k.lstrip("?#") for k in SCHEMAS[QUICK][1].split() if not k.startswith("!")}
    enabled = attrs.pop("enabled", None)
    reconnect = attrs.pop("reconnect", False)
    if (attrs.pop(".id", "*1") != "*1" or attrs.keys() - allowed or type(reconnect) is not bool
            or enabled is False and (reconnect or attrs) or not reconnect and type(enabled) is not bool):
        raise ValueError("Choose a modem and APN to enable or reconnect. Use enabled=no alone to remove")
    with wifi._locked() as data:
        plan = data.get("gateways", {}).get(QUICK)
        if reconnect and not plan or plan and enabled and not reconnect:
            raise ValueError("Reconnect an existing LTE gateway, or enable a new one")
        if enabled or reconnect:
            if "interface" in attrs:
                attrs["lte-interface"] = attrs.pop("interface")
            if attrs.get("nat") or reconnect and plan["nat"]:
                attrs.setdefault("add-default-route", True)
            cell = presets._cell_parameters(attrs)
        else:
            cell = None
        if reconnect:
            if attrs:
                raise ValueError("Reconnect with modem settings only")
            with Path("/run/openros-network.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                presets._connect_cell(data, QUICK, cell)
            return _quick_row(data)
        if not plan and not attrs:
            with Path("/run/openros-network.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                if enabled:
                    _connect(*cell, owner="standalone")
                elif not presets._release_cell("standalone"):
                    raise ValueError("No standalone Quick Set LTE session to disconnect")
            return _quick_row(data)
        token = secrets.token_hex(8) if enabled else plan["token"]
        if enabled:
            gateway.prepare(QUICK, attrs, token)
        proposed = deepcopy(data)
        presets._commit(data, proposed, QUICK, enabled, attrs, True, token, cell)
        return _quick_row(proposed)


def read(path):
    with provider.locked("lte-session"):
        if path == QUICK:
            import openros_wifi as wifi
            with wifi._locked() as data:
                return [_quick_row(data)]
        return _read(path)


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported LTE operation")
    attrs = dict(attrs)
    with provider.locked("lte-session"):
        if path == QUICK:
            return _quick_change(attrs)
        if path in (APN, SETTINGS):
            if path == SETTINGS and "release-missing" in attrs:
                state = _load(ACTIVE)
                if (attrs.pop(".id", "*1") != "*1" or attrs != {"release-missing": True} or not state
                        or any(d["token"] == state["token"] for d in _devices().values())):
                    raise ValueError("Use release-missing=yes alone after physically removing the original modem")
                _release_dns(state)
                ACTIVE.unlink()
                return _read(path)[0]
            if ACTIVE.exists():
                raise ValueError("Disconnect the active session before changing APN or modem selection")
            if path == APN and verb == "remove" and any(r[".id"] == attrs.get(".id") and r["name"] == "default" for r in DB.load()[APN]):
                raise ValueError("The default profile cannot be removed")
            if path == SETTINGS and attrs.get("operator") == "none":
                attrs["operator"] = ""
            if path == SETTINGS and attrs.get("apn-profile") == "none":
                attrs["apn-profile"] = ""

            def bind_operator(tables, previous, row):
                if (path == APN and verb in ("add", "set") and row.get("authentication", "none") != "none"
                        and not row.get("auth-operator") and "auth-operator" not in attrs):
                    # The operator the credentials go to is the one of the settings, if there is one.
                    row["auth-operator"] = tables[SETTINGS][0].get("operator", "")

            def protect(tables, previous):
                if path != APN or verb != "set" or "password" in attrs:
                    return
                before = next(r for r in previous[APN] if r[".id"] == attrs[".id"])
                after = next(r for r in tables[APN] if r[".id"] == attrs[".id"])
                if before.get("password") and any(before.get(k) != after.get(k)
                                                  for k in ("authentication", "user", "apn", "auth-operator")):
                    raise ValueError("Re-enter the password when changing the APN, user, operator or method")

            result = DB.change(path, verb, attrs, apply=protect, linked=bind_operator)
            return _read(path)[0] if path == SETTINGS else result
        tables = DB.load()
        settings = tables[SETTINGS][0]
        device = _devices().get(settings["interface"])
        if settings["mode"] != "mbim" or not device:
            raise ValueError("Select a dedicated MBIM interface under LTE Settings")
        if attrs.pop(".id", None) != device[".id"]:
            raise ValueError("Select the configured modem")
        profile = next((r for r in tables[APN] if r["name"] == settings["apn-profile"]), None)
        if verb == "set" and attrs and attrs.keys() <= POLICY_FIELDS | {"apn-profile"} and not ACTIVE.exists():
            for key in ("apn-profile", "operator"):
                if attrs.get(key) == "none":
                    attrs[key] = ""
            DB.change(SETTINGS, "set", attrs)
            return next(r for r in _read(path) if r[".id"] == device[".id"])
        if verb == "set" and "connect" in attrs:
            verb = "enable" if attrs.pop("connect") else "disable"
        if verb == "enable":
            if attrs.pop("accept-charges", None) is not True:
                raise ValueError("Explicitly set connect=yes accept-charges=yes to start a billable session")
            roaming = attrs.pop("accept-roaming-charges", False) is True
        if verb == "set" and attrs != {"refresh": True} or verb != "set" and attrs:
            raise ValueError("Edit settings while idle, refresh status or connect with explicit charge consent")
        with Path("/run/openros-network.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if verb == "enable":
                if not profile:
                    raise ValueError("Select an APN profile first")
                _connect(device, profile, roaming_consent=roaming)
            elif verb == "disable":
                _disconnect(device, _load(ACTIVE))
            else:
                state = _load(ACTIVE)
                if state and state.get("phase") != "configured":
                    raise ValueError("Complete the pending disconnect first")
                try:
                    _sample(device, state, details=True)
                finally:
                    if not state.get("owned") and state.get("trid"):
                        _mbim(device, state, "--noop", close=True)
        rows = _read(path)
        return next(r for r in rows if r[".id"] == device[".id"])


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit("Expected the LTE DNS watchdog")
    _watch_dns()
