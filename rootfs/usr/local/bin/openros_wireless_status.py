# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Read local Linux link observations and controller-owned BSS state."""
import re
import time
from collections import Counter
from datetime import datetime, timezone

import openros_provider as provider
import openros_wifi as wifi
import openros_wifi_reports as reports

SCAN = "interface/wifi/scan"
FLAT = "interface/wifi/flat-snoop"
CAP = "caps-man/caps-scanner"
LEGACY = "interface/wireless/scanner"
SNOOP = "interface/wireless/wireless-snooper"
OPTIONS = SNOOP + "-settings"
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
HINTS = {p: "Reads managed APs and current wireless associations. No radio retuning or off-network discovery."
         for p in SCHEMAS}
HINTS[CAP] = "Live enrolled CAPs, their assigned configurations and associated station signal."
HINTS[OPTIONS] = "Sample driver counters over 20–1000 ms. Multiple channels includes available channel surveys. Receive Errors adds the device counter."
HINTS[SNOOP] = "Channel utilization uses driver survey deltas. Bandwidth is local interface receive and transmit traffic."


def _validate(t):
    if not 20 <= t[OPTIONS][0]["channel-time"] <= 1000:
        raise ValueError("Choose a sampling interval of 20 to 1000 ms")


DB = provider.Database("radio-observations", SCHEMAS, {OPTIONS: {
    "multiple-channels": False, "channel-time": 100, "receive-errors": False}}, SINGLE, _validate)
validate_settings = DB.validate_settings


def boot():
    DB.load()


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
