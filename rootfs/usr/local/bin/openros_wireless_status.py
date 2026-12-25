# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Read local Linux link observations and controller-owned BSS state."""
import ipaddress
import re
import subprocess
import time
from collections import Counter
from datetime import datetime, timezone

import openros_provider as provider
import openros_wifi as wifi
import openros_wifi_monitor as monitor
import openros_wifi_reports as reports

SCAN = "interface/wifi/scan"
FLAT = "interface/wifi/flat-snoop"
CAP = "caps-man/caps-scanner"
LEGACY = "interface/wireless/scanner"
SNOOP = "interface/wireless/wireless-snooper"
OPTIONS = SNOOP + "-settings"
SNIFF = "interface/wireless/sniffer"
ALIGN = "interface/wireless/align"
SINGLE = {OPTIONS}
BASE = "!interface !address !ssid !channel !frequency !security !signal !sta-count !source !last-seen"
SIGNAL = " !signal-strength !noise-floor !signal-to-noise !radio-name !routeros-version"
SCHEMAS = {
    SCAN: ("refresh", BASE),
    LEGACY: ("refresh", BASE + SIGNAL),
    CAP: ("refresh", BASE + SIGNAL + " !configuration !status"),
    FLAT: ("refresh", BASE + " !type !bss-address !beacon-interval !rate !basic-rates !supported-rates "
           "!snr !noise !seen-frame-count !beacon-size !first-beacon !country !erp-info !rsn-capabilities "
           "!pairwise-ciphers !group-data-cipher !group-mgmt-cipher !cipher !rsn !rsn-akms !bss-on-time-ns !bss-count"),
    OPTIONS: ("set", "?multiple-channels #channel-time ?receive-errors"),
    SNOOP: ("refresh", BASE + " !of-freq !of-traf !bandwidth !networks !stations !rx-ms !tx-ms !errors !interval-ms"),
}
# Settings of tools that only WinBox shows. They have no menu of their own yet.
TOOLS = {
    SNIFF: ("set", "?multiple-channels #channel-time ?only-headers ?receive-errors #memory-limit file-name #file-limit "
            "?streaming-enabled streaming-server #streaming-max-rate"),
    ALIGN: ("set", "?active-mode #frame-size #frames-per-second ?receive-all ?ssid-all filter-mac")}
HINTS = {p: "Reads managed APs and current wireless associations. No radio retuning or off-network discovery."
         for p in SCHEMAS}
HINTS[CAP] = "Live enrolled CAPs, their assigned configurations and associated station signal."
HINTS[OPTIONS] = "Sample driver counters over 20–1000 ms. Multiple channels includes available channel surveys. Receive Errors adds the device counter."
HINTS[SNOOP] = "Channel utilization uses driver survey deltas. Bandwidth is local interface receive and transmit traffic."


def _validate(t):
    capture, align = t[SNIFF][0], t[ALIGN][0]
    if not 20 <= t[OPTIONS][0]["channel-time"] <= 1000 or not 20 <= capture["channel-time"] <= 60000:
        raise ValueError("Choose a channel time of 20 to 1000 ms, or up to a minute for the sniffer")
    if not 1 <= capture["memory-limit"] <= 65536 or not 1 <= capture["file-limit"] <= 1048576 or capture["streaming-max-rate"] < 0:
        raise ValueError("Use 1-65536 KiB of memory and 1-1048576 KiB of disk")
    if capture["file-name"] and not monitor.FILE_NAME.fullmatch(capture["file-name"]):
        raise ValueError("Use a simple file name of letters, digits, dots and dashes")
    try:
        server = ipaddress.IPv4Address(capture["streaming-server"])
    except ValueError:
        raise ValueError("Enter the address of the streaming server") from None
    if capture["streaming-enabled"] and (not int(server) or server.is_multicast):
        raise ValueError("Enter the address of the streaming server")
    if not 200 <= align["frame-size"] <= 1500 or not 1 <= align["frames-per-second"] <= 100:
        raise ValueError("Use frames of 200 to 1500 bytes and 1 to 100 of them per second")
    if align["filter-mac"] and not wifi.MAC.fullmatch(align["filter-mac"]):
        raise ValueError("Enter one MAC address in lower case")


class Settings(provider.Database):
    def validate_settings(self, data):
        # Files of an earlier version have no tables for the sniffer and the alignment.
        if isinstance(data, dict) and isinstance(data.get("tables"), dict) and OPTIONS in data["tables"]:
            for path, rows in self.empty()["tables"].items():
                data["tables"].setdefault(path, rows)
        super().validate_settings(data)


DB = Settings("radio-observations", {**SCHEMAS, **TOOLS}, {
    OPTIONS: {"multiple-channels": True, "channel-time": 200, "receive-errors": False},
    SNIFF: {"multiple-channels": False, "channel-time": 200, "only-headers": False, "receive-errors": False, "memory-limit": 10,
            "file-name": "", "file-limit": 10, "streaming-enabled": False, "streaming-server": "0.0.0.0", "streaming-max-rate": 0},
    ALIGN: {"active-mode": True, "frame-size": 300, "frames-per-second": 25, "receive-all": False, "ssid-all": False, "filter-mac": ""},
}, {OPTIONS, SNIFF, ALIGN}, _validate)
validate_settings = DB.validate_settings


def boot():
    DB.load()


def choose(path, attrs):
    """Change settings of a tool. The values are text, as a client sends them."""
    import openros_sections as sections
    return DB.change(path, "set", sections._validate({"fields": sections.fields(TOOLS[path][1])}, attrs))


def _quality(row, observations, noise=None):
    signals = [int(m[1]) for station in observations
               if (m := re.match(r"^(-?\d+)\b", station.get("signal", "")))]
    if noise is not None:
        row.update({"noise-floor": noise, "noise": noise})
    if signals:
        value = round(sum(signals) / len(signals))
        row.update({"signal-strength": value, "signal": value})
        if noise is not None:
            row.update({"signal-to-noise": value - noise, "snr": value - noise})
    rates = [item["rx-rate"] for item in observations if item.get("rx-rate")]
    if len(rates) == 1:
        row["rate"] = rates[0]


def _controllers():
    import openros_capsman as caps
    configs = {item["name"]: item for item in wifi.read(wifi.CONFIG)}
    stations = caps.read(caps.STATIONS)
    for radio in caps.read(caps.INTERFACE):
        name, freq = radio["radio-name"], radio["current-channel"]
        cfg = configs.get(radio["configuration"], {})
        clients = [s for s in stations if s.get("remote-cap-identity") == name and s.get("authorized") == "yes"]
        row = {".id": radio[".id"], "address": radio["radio-mac"], "ssid": cfg.get("ssid", ""),
               "radio-name": name, "frequency": freq, "channel": freq, "source": "enrolled CAP",
               "configuration": radio["configuration"], "status": radio["current-state"],
               "sta-count": radio["current-authorized-clients"]}
        _quality(row, clients)
        yield row


def _link_details(text):
    # Only the BSS in the established association is relevant.
    row = {}
    for line in text.splitlines():
        k, sep, val = line.strip().lstrip("* ").partition(":")
        v = val.strip()
        if not sep or not v or not v.isprintable():
            continue
        key = {"SSID": "ssid", "beacon interval": "beacon-interval", "Supported rates": "supported-rates",
               "Country": "country", "ERP": "erp-info", "Group cipher": "group-data-cipher",
               "Pairwise ciphers": "pairwise-ciphers", "Authentication suites": "rsn-akms",
               "Group mgmt cipher suite": "group-mgmt-cipher", "Capabilities": "rsn-capabilities",
               "station count": "sta-count", "last seen": "last-seen"}.get(k)
        if key:
            row[key] = v[:160]
    if "rsn-akms" in row:
        row["rsn"] = "yes"
        row["security"] = row["rsn-akms"]
    if "pairwise-ciphers" in row:
        row["cipher"] = row["pairwise-ciphers"]
    if "supported-rates" in row:
        row["basic-rates"] = " ".join(s.rstrip("*") for s in row["supported-rates"].split() if s.endswith("*"))
    return row


def _managed(radios):
    configs = {c["name"]: c for c in wifi.read(wifi.CONFIG)}
    securities = {s["name"]: s for s in wifi.read(wifi.SECURITY)}
    aps = {r["name"]: r for r in wifi.read(wifi.BASE) if r["running"]}
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    result = []
    for ident, radio in radios.items():
        dev, freq = radio["interface"], radio["frequency"]
        if not freq:
            continue
        live = [s for s in wifi._stations(radio) if s.get("authorized") == "yes"]
        item = {".id": ident, "interface": dev, "channel": freq + " MHz", "frequency": freq,
                "radio-name": radio["radio"], "last-seen": now}
        if dev in aps:
            current = aps[dev]
            cfg = configs.get(current.get("configuration"), {})
            security = securities.get(cfg.get("security"), {})
            item.update({"address": radio["radio-mac"], "type": "ap", "source": "local AP",
                         "ssid": cfg.get("ssid", ""), "sta-count": len(live),
                         "beacon-interval": cfg.get("beacon-interval", ""),
                         "security": security.get("authentication-types", ""),
                         "cipher": security.get("encryption", ""),
                         "supported-rates": current.get("current-rate-set", ""),
                         "basic-rates": current.get("current-basic-rate-set", "")})
        elif radio["mode"] == "managed":
            reply = wifi._iw(dev, "link")
            match = re.search(r"(?mi)^Connected to ([a-f0-9:]{17}) ", reply)
            if not match:
                continue
            addr = match[1].lower()
            item.update({"address": addr, "type": "station", "source": "associated link"})
            item.update(_link_details(reply))
            # Read the existing driver cache only. Discard unrelated entries.
            for bss in re.split(r"(?m)^BSS ", wifi._iw(dev, "scan", "dump")):
                if bss[:17].lower() == addr and "associated" in bss.split("\n", 1)[0]:
                    item.update(_link_details(bss))
                    break
            if not live:
                signal = re.search(r"(?m)^\s*signal:\s*(-?\d+)", reply)
                if signal:
                    live = [{"signal": signal[1]}]
            item[".id"] = wifi._id(dev, addr)
        else:
            continue
        item["bss-address"] = item["address"]
        _quality(item, live, reports._noise(radio, wifi._iw))
        result.append(item)
    counts = Counter(r["frequency"] for r in result)
    for item in result:
        item["bss-count"] = counts[item["frequency"]]
    return result


def _counters(radios):
    data = {}
    for ident, radio in radios.items():
        dev = radio["interface"]
        stats = wifi.NET / dev / "statistics"
        counts = {}
        for key in ("rx_bytes", "tx_bytes", "rx_errors"):
            value = wifi._text(stats / key)
            if value.isdecimal():
                counts[key] = int(value)
        data[dev] = (time.monotonic(), counts, ident)
    survey = {row[".id"]: row for row in reports.survey(radios, True, wifi._iw, wifi._id)}
    return data, survey


AKMS = {"PSK": "wpa2-psk", "SAE": "wpa3-psk", "IEEE 802.1X": "wpa2-eap", "FT/PSK": "ft-wpa2-psk", "FT/SAE": "ft-wpa3-psk",
        "FT/IEEE 802.1X": "ft-eap", "PSK/SHA-256": "wpa2-psk-sha2", "IEEE 802.1X/SHA-256": "wpa3-eap", "OWE": "owe"}
OLD_AKMS = {"PSK": "wpa-psk", "IEEE 802.1X": "wpa-eap"}


def _suites(block, name, words):
    """The key methods one security element of a network lists."""
    part = re.search(r"(?m)^\t" + name + r":(.*(?:\n\t\t .*)*)", block)
    found = part and re.search(r"Authentication suites: (.*)", part[1])
    text = found[1].replace("IEEE 802.1X", "IEEE-802.1X") if found else ""
    return [words[item.replace("IEEE-802.1X", "IEEE 802.1X")] for item in text.split() if item.replace("IEEE-802.1X", "IEEE 802.1X") in words]


def _channel_name(block, frequency):
    """The channel as RouterOS writes it: frequency, standard and the place of the control channel, 5180/ac/Ceee."""
    kind = next((word for mark, word in (("EHT ", "be"), ("HE ", "ax"), ("VHT ", "ac"), ("HT ", "n"))
                 if re.search(r"(?m)^\t" + mark + r"(?:capabilities|operation|MAC Capabilities)", block)), "a" if frequency >= 5000 else "g")
    width = ""
    if re.search(r"(?m)^\t\t \* channel width: 1 ", block) and frequency >= 5000:
        base = 5745 if frequency >= 5745 else 5500 if frequency >= 5500 else 5180
        spot = (frequency - base) // 20 % 4
        width = "e" * spot + "C" + "e" * (3 - spot)
    elif side := re.search(r"secondary channel offset: (above|below)", block):
        width = "Ce" if side[1] == "above" else "eC"
    return "/".join(filter(None, (str(frequency), kind, width)))


def networks_heard(text):
    """The access points in the answer of a scan."""
    for block in re.split(r"(?m)^BSS ", text)[1:]:
        address, frequency = block[:17].lower(), re.search(r"(?m)^\tfreq: (\d+)", block)
        if not wifi.MAC.fullmatch(address) or not frequency:
            continue
        name, signal = re.search(r"(?m)^\tSSID: (.*)$", block), re.search(r"(?m)^\tsignal: (-?\d+)", block)
        stations = re.search(r"\* station count: (\d+)", block)
        yield {"address": address, "ssid": "".join(c for c in name[1] if c.isprintable())[:32] if name else "",
               "frequency": frequency[1], "channel": _channel_name(block, int(frequency[1])),
               "security": ",".join(_suites(block, "RSN", AKMS) + _suites(block, "WPA", OLD_AKMS)),
               **({"signal": int(signal[1])} if signal else {}), **({"sta-count": int(stations[1])} if stations else {}),
               "active": True}


def _recent(dev, since):
    """The networks a radio heard since a moment, from the memory of its driver."""
    for block in re.split(r"(?m)^(?=BSS )", wifi._iw(dev, "scan", "dump")):
        age = re.search(r"(?m)^\tlast seen: (\d+) ms ago", block)
        if age and int(age[1]) <= 1000 * (time.monotonic() - since):
            yield from networks_heard(block)


def survey(name, stopped=lambda: False):
    """Let a radio listen on every channel, and give the networks as they are found. An access point leaves its channel
    for that time, as on RouterOS."""
    radio = next((row for row in wifi._radios().values() if row["interface"] == name), None)
    if radio is None:
        raise ValueError("No such WiFi interface")
    start, args = time.monotonic(), ["iw", "dev", name, "scan", *(["ap-force"] if radio["mode"] == "AP" else [])]
    while not stopped():
        try:
            proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
        except OSError:
            raise ValueError("The radio cannot scan") from None
        while True:
            try:
                found, fault = proc.communicate(timeout=1)
                break
            except subprocess.TimeoutExpired:
                if stopped() or time.monotonic() - start > 40:
                    proc.kill()
                    proc.communicate()
                    wifi._iw(name, "scan", "abort")
                    if stopped():
                        return
                    raise ValueError("The radio did not finish the scan") from None
                yield list(_recent(name, start))
        if not proc.returncode:
            yield list(networks_heard(found))
            return
        # Another scan of the same radio, or one its driver makes for itself, soon ends. A station that looks for its
        # network scans all the time, and what it hears is as good.
        heard = list(_recent(name, start)) if "(-16)" in fault else []
        if heard and time.monotonic() - start > 5:
            yield heard
            return
        if "(-16)" not in fault or time.monotonic() - start > 15:
            raise ValueError("Enable the interface before scanning" if "(-100)" in fault else
                             "The radio is busy or cannot scan in its present mode")
        time.sleep(.5)


def peers(name):
    """The stations connected to a radio, or the access point a station is connected to."""
    radio = next((row for row in wifi._radios().values() if row["interface"] == name), None)
    return [row for row in wifi._stations(radio) if row.get("authorized") == "yes"] if radio else []


def disconnect(name, address):
    """End the connection of one station of a local access point."""
    address = address.lower()
    if not wifi.MAC.fullmatch(address):
        raise ValueError("Expected the address of a station")
    ident = next((ident for ident, row in wifi._radios().items() if row["interface"] == name), "")
    if not ident or not wifi._running(ident):
        raise ValueError("This station is not connected to an access point of OpenROS")
    try:
        reply = wifi.ports._control(wifi.RUN / (ident[1:] + ".rrm"), name, "DEAUTHENTICATE " + address)
    except OSError:
        raise ValueError("The access point did not answer") from None
    if reply != ["OK"]:
        raise ValueError("The station is no longer connected")


def _utilization(radios):
    opt = DB.read(OPTIONS)[0]
    owned = {r["interface"]: r for r in _managed(radios)}
    before, previous = _counters(radios)
    time.sleep(opt["channel-time"] / 1000)
    after, current = _counters(wifi._radios())
    for key, r in current.items():
        dev = r["interface"]
        if key not in previous or dev not in before or before[dev][2] != after[dev][2]:
            continue
        if not r["in-use"] and not opt["multiple-channels"]:
            continue
        elapsed = after[dev][0] - before[dev][0]
        if elapsed <= 0:
            continue
        row = {".id": key, "interface": dev, "channel": str(r["frequency"])+" MHz",
               "frequency": str(r["frequency"]), "interval-ms": round(elapsed*1000), "source": "driver survey"}
        delta = {k: r[k] - previous[key][k] for k in ("active-ms", "busy-ms", "rx-ms", "tx-ms")
                 if k in r and k in previous[key] and r[k] >= previous[key][k]}
        active = delta.get("active-ms", 0)
        if active > 0 and "busy-ms" in delta and delta["busy-ms"] <= active:
            row["of-freq"] = "%.2f%%" % (delta["busy-ms"] * 100 / active)
        if r["in-use"] and previous[key].get("in-use"):
            obs = owned.get(dev, {})
            if obs.get("frequency") == row["frequency"]:
                for k in ("address", "ssid", "signal", "sta-count", "security"):
                    if k in obs:
                        row[k] = obs[k]
                row["networks"] = obs["bss-count"]
                if "sta-count" in obs:
                    row["stations"] = obs["sta-count"]
            change = {k: v - before[dev][1][k] for k, v in after[dev][1].items()
                      if k in before[dev][1] and v >= before[dev][1][k]}
            if {"rx_bytes", "tx_bytes"} <= change.keys():
                row["bandwidth"] = round(8 * (change["rx_bytes"] + change["tx_bytes"]) / elapsed)
            if opt["receive-errors"] and "rx_errors" in change:
                row["errors"] = change["rx_errors"]
            if delta.get("busy-ms") and "rx-ms" in delta and "tx-ms" in delta:
                row["of-traf"] = "%.2f%%" % (100*(delta["rx-ms"]+delta["tx-ms"])/delta["busy-ms"])
        row.update({k: v for k, v in delta.items() if k in ("rx-ms", "tx-ms")})
        yield row


def read(path):
    if path == OPTIONS:
        return DB.read(path)
    if path == CAP:
        rows = list(_controllers())
    elif path == SNOOP:
        rows = list(_utilization(wifi._radios()))
    else:
        rows = _managed(wifi._radios())
    keys = {k.lstrip("!") for k in SCHEMAS[path][1].split()} | {".id"}
    return [{k: v for k, v in row.items() if k in keys} for row in rows]


def change(path, verb, attrs):
    if path == OPTIONS:
        return DB.change(path, verb, attrs)
    if verb != "refresh" or attrs:
        raise ValueError("Use Refresh for the whole table")
    return read(path)
