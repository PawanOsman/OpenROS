# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Diagnostics derived exclusively from the local kernel's wireless state."""
import json
from pathlib import Path
import re
import subprocess
import time

from openros_network import atomic


def regulatory(identifier):
    try:
        proc = subprocess.run(["iw", "reg", "get"], text=True, capture_output=True, errors="replace",
                              timeout=2, env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("Wireless regulatory state is unavailable") from None
    if proc.returncode:
        raise ValueError("The kernel could not supply wireless regulatory data")
    radio, current, managed = "global", None, False
    for raw in proc.stdout.splitlines():
        line = raw.strip()
        if line.startswith(("phy#", "global")):
            radio = line.split()[0]
            managed = "(self-managed)" in line
            current = None
        match = re.fullmatch(r"country ([A-Za-z0-9]{2}):\s*(\S*)", line)
        if match:
            current = {".id": identifier("reg", radio, match[1]), "radio": radio, "country": match[1],
                       "dfs": match[2], "fcc": match[2] == "DFS-FCC", "rules": "", "rule-count": 0,
                       "self-managed": managed}
            yield current
        elif current and line.startswith("(") and line.isprintable():
            current["rules"] = (current["rules"] + " " + line).strip()[:4096]
            current["rule-count"] += 1


def antenna_info(info):
    result = {}
    for group, prefix in (("Configured", ""), ("Available", "available-")):
        masks = re.search(r"(?im)^\s*" + group + r" Antennas:\s*TX (0x[0-9a-f]{1,8}) RX (0x[0-9a-f]{1,8})\b", info)
        if not masks:
            continue
        for name, mask in zip(("tx-chains", "rx-chains"), masks.groups()):
            value = int(mask, 16)
            if value:
                result[prefix + name] = ",".join(str(i) for i in range(value.bit_length()) if value & 1 << i)
    return result


def capabilities(info, current):
    result = antenna_info(info)
    peers = re.search(r"(?im)^\s*max #? associated stations(?: in AP mode)?:\s*(\d+)", info)
    if peers:
        result["max-peers"] = int(peers[1])
    ciphers = re.findall(r"(?im)^\s*\*\s+([\w-]+)\s+\([a-f0-9]{2}-[a-f0-9]{2}-[a-f0-9]{2}:\d+\)", info)
    if ciphers:
        result["ciphers"] = ",".join(dict.fromkeys(ciphers))
    channels, bands = [], []
    for frequency, detail in re.findall(r"(?m)^\s*\*\s+(\d{3,6}) MHz \[\d+\](.*)$", info):
        if "disabled" in detail.lower():
            continue
        for low, high, label in ((2400, 2500, "2ghz"), (4900, 5925, "5ghz"), (5925, 7126, "6ghz"),
                                 (57000, 71000, "60ghz")):
            if low <= int(frequency) < high and label not in bands:
                bands.append(label)
        power = re.search(r"\((-?\d+(?:\.\d+)?) dBm\)", detail)
        if current == frequency and power:
            result["current-max-reg-power"] = power[1] + " dBm"
        flags = []
        if "no ir" in detail.lower():
            flags.append("no-ir")
        if "radar detection" in detail.lower():
            flags.append("dfs")
        channels.append("/".join([frequency, *flags]))
    if channels:
        result["current-channels"] = ",".join(channels)
    if bands:
        result["bands"] = ",".join(bands)
    # nl80211 reports combinations that may depend on concurrently selected
    # modes. Preserve the individual ceilings rather than adding them up.
    totals = [int(value) for value in re.findall(r"\btotal\s*<=\s*(\d+)", info)]
    managed = [int(value) for modes, value in re.findall(r"#\{([^}]+)\}\s*<=\s*(\d+)", info)
               if "managed" in (mode.strip() for mode in modes.split(","))]
    if totals:
        result["max-interfaces"] = max(totals)
    if managed:
        result["max-station-interfaces"] = max(managed)
    return result


def traffic(rows, path):
    """Calculate observed throughput between reads, separate from PHY rates."""
    try:
        marks = json.loads(path.read_text())
    except (OSError, ValueError):
        marks = {}
    now = time.monotonic()
    current = {}
    for row in rows:
        address = row["mac-address"]
        if row.get("authorized") != "yes":
            continue
        for key in ("bytes", "packets"):
            pair = [row.get(direction + "-" + key, "") for direction in ("tx", "rx")]
            if all(value.isdecimal() for value in pair):
                row[key] = ",".join(pair)
        uptime = re.match(r"^(\d+)\b", row.get("uptime", ""))
        if "bytes" not in row or not uptime:
            continue
        counts = [int(v) for v in row["bytes"].split(",")]
        started = now - int(uptime[1])
        current[address] = [now, started, counts]
        if address in marks:
            then, before, old = marks[address]
            elapsed = now - then
            if (0 < elapsed <= 60 and abs(started - before) < 1.5
                    and all(n >= p for n, p in zip(counts, old))):
                if elapsed < 0.25:
                    current[address] = marks[address]
                    continue
                for i, key in enumerate(("tx-bps", "rx-bps")):
                    row[key] = round((counts[i] - old[i]) * 8 / elapsed)
    if marks != current:
        atomic(path, json.dumps(current))


def survey(radios, legacy, iw, identifier, station_rows=None):
    # One set of survey counters per wiphy even when virtual interfaces share it.
    seen = set()
    for row in radios.values():
        if row["radio"] in seen:
            continue
        dev = row["interface"]
        reply = iw(dev, "survey", "dump")
        if not reply:
            continue
        seen.add(row["radio"])
        peers = [s for s in station_rows(row) if s.get("authorized") == "yes"] if station_rows else []
        levels = [int(m[1]) for s in peers if (m := re.match(r"^(-?\d+)\b", s.get("signal", "")))]
        for group in re.split(r"(?m)^Survey data from [^\n]+\n", reply):
            freq = re.search(r"(?m)^\s*frequency:\s*(\d{3,6}) MHz(.*)$", group)
            if not freq:
                continue
            mhz = int(freq[1])
            item = {".id": identifier("survey", row["radio"], freq[1]), "interface": dev, "frequency": mhz,
                    "in-use": "[in use]" in freq[2] or row["frequency"] == freq[1]}
            if not legacy:
                item["channel"] = f"{mhz} MHz"
            if item["in-use"] and row["frequency"] == freq[1]:
                item["stations"] = len(peers)
                if levels:
                    item.update({"min-signal": min(levels), "max-signal": max(levels)})
            for field, label in (("noise-floor" if legacy else "nf", "noise"), ("active-ms", "channel active time"),
                                 ("busy-ms", "channel busy time"), ("rx-ms", "channel receive time"),
                                 ("extension-busy-ms", "extension channel busy time"),
                                 ("scan-ms", "channel scan time"), ("rx-bss-ms", "channel BSS receive time"),
                                 ("tx-ms", "channel transmit time")):
                match = re.search(r"(?m)^\s*" + label + r":\s*(-?\d+)\s", group)
                if match:
                    item[field] = int(match[1])
            if 0 <= item.get("busy-ms", -1) <= item.get("active-ms", 0) and item.get("active-ms"):
                item["usage" if legacy else "load"] = f'{100*item["busy-ms"]/item["active-ms"]:.1f}%'
            noise = item.get("noise-floor" if legacy else "nf")
            if "min-signal" in item and noise is not None:
                item["snr"] = f'{item["min-signal"]-noise}..{item["max-signal"]-noise} dB'
            yield item


def _noise(radio, iw):
    if not radio.get("frequency"):
        return None
    reply = iw(radio["interface"], "survey", "dump")
    for group in re.split(r"(?m)^Survey data from [^\n]+\n", reply):
        freq = re.search(r"(?m)^\s*frequency:\s*(\d{3,6}) MHz", group)
        noise = re.search(r"(?m)^\s*noise:\s*(-?\d+)\s+dBm", group)
        if freq and noise and freq[1] == radio["frequency"]:
            return int(noise[1])
    return None


def _signals(station, noise):
    result = {}
    rx = re.fullmatch(r"(-?\d+)(?:\s+\[([\d, -]+)\])?\s+dBm", station.get("signal", ""))
    ack = re.match(r"(-?\d+)\b", station.get("ack", ""))
    if rx:
        if noise is not None:
            result["signal-to-noise"] = int(rx[1]) - noise
        if ack:
            result["tx-rx-signal-strength"] = ack[1] + "," + rx[1]
        if rx[2]:
            levels = re.findall(r"-?\d+", rx[2])
            result["signal-strengths"] = ",".join(levels)
            chains = re.search(r"\[([\d, -]+)\]", station.get("ack", ""))
            if chains:
                for index, (a, r) in enumerate(zip(re.findall(r"-?\d+", chains[1]), levels[:4])):
                    result["tx-rx-signal-strength-ch" + str(index)] = a + "," + r
    return result


def legacy(radios, station_rows, iw):
    for radio in radios.values():
        entries = [r for r in station_rows(radio) if r.get("authorized") == "yes"]
        if not entries:
            continue
        noise = _noise(radio, iw)
        for entry in entries:
            yield {**{k:v for k,v in entry.items() if k not in ("ack", "avg-ack", "avg-signal")},
                   **_signals(entry, noise)}


def _details(station):
    rate = station.get("tx-rate", "")
    mcs = re.search(r"\bMCS\s+(\d+)", rate)
    return {"connected": station.get("authorized") == "yes", "remote-mac": station["mac-address"],
            "signal": station.get("signal", ""), "mcs": mcs[1] if mcs else ""}


def mmwave(radios, peers, station_rows, mtu, iw):
    for radio in radios.values():
        if not radio.get("frequency") or not 57000 <= int(radio["frequency"]) < 71000:
            continue
        dev = radio["interface"]
        stations = list(station_rows(radio))
        if peers:
            master = Path("/sys/class/net") / dev / "master"
            bridge = master.resolve().name if master.is_symlink() and (master / "bridge").is_dir() else ""
            for station in stations:
                if station.get("authorized") != "yes":
                    continue
                yield {".id": station[".id"], "interface": dev, "mac-address": radio["radio-mac"],
                       "mtu": mtu(dev), "put-in-bridge": bridge,
                       **_details(station), "tx-rate": station.get("tx-rate", ""), "rx-rate": station.get("rx-rate", ""),
                       **{k: station[k] for k in (*PACKET_KEYS, "uptime") if k in station}}
        else:
            name = re.search(r"(?m)^\s*ssid (.*)$", iw(dev, "info"))
            item = {".id": radio[".id"], "name": dev, "mode": radio["mode"], "frequency": radio["frequency"],
                    "mac-address": radio["radio-mac"], "mtu": mtu(dev),
                    "ssid": name[1] if name else "",
                    "connected": any(s.get("authorized") == "yes" for s in stations)}
            if len(stations) == 1:
                item.update(_details(stations[0]), **{"phy-rate": stations[0].get("tx-rate", ""),
                                                       "rssi": stations[0].get("signal", "")})
            yield item


def alignment(radios, settings, station_rows, iw):
    for radio in radios.values():
        dev = radio["interface"]
        if settings.get("interface", dev) != dev:
            continue
        name = re.search(r"(?m)^\s*ssid (.*)$", iw(dev, "info"))
        ssid = name[1] if name else ""
        if not settings.get("ssid-all", True) and ssid != settings["ssid"]:
            continue
        noise = _noise(radio, iw)
        for item in station_rows(radio):
            mac = item["mac-address"]
            if item.get("authorized") != "yes" or (not settings.get("receive-all")
                                                   and settings.get("filter-mac-address", mac).lower() != mac):
                continue
            if {"minimum-rssi", "maximum-rssi"} & settings.keys():
                signal = re.match(r"^(-?\d+)\b", item.get("signal", ""))
                if not signal or not int(settings.get("minimum-rssi", -127)) <= int(signal[1]) <= int(settings.get("maximum-rssi", 0)):
                    continue
            yield {".id": item[".id"], "interface": dev, "address": mac, "ssid": ssid,
                   "signal-to-noise": _signals(item, noise).get("signal-to-noise", ""),
                   "rx-quality": item.get("signal", ""), "avg-rx-quality": item.get("avg-signal", ""),
                   "correct": item.get("rx-packets", ""), "last-rx": item.get("last-activity", ""),
                   "tx-quality": item.get("ack", ""), "avg-tx-quality": item.get("avg-ack", ""),
                   "_uptime": item.get("uptime", ""),
                   "_bytes": (item.get("rx-bytes", ""), item.get("tx-bytes", "")),
                   **{key: item[key] for key in ("tx-packets", "tx-retries", "tx-failed") if key in item},
                   "tx-rate": item.get("tx-rate", ""), "rx-rate": item.get("rx-rate", "")}


def alignment_samples(rows, path, reset):
    try:
        marks = json.loads(path.read_text())
    except (OSError, ValueError):
        marks = {}
    now, fresh = time.monotonic(), {}
    for row in rows:
        key = row[".id"]
        values = (*row.pop("_bytes"), row.get("correct", ""), row.get("tx-packets", ""))
        uptime = re.match(r"^(\d+)", row["_uptime"])
        if not uptime or not all(str(v).isdecimal() for v in values):
            continue
        counts = list(map(int, values))
        connected = now - int(uptime[1])
        sample = fresh[key] = {"time": now, "start": connected, "counts": counts}
        old = marks.get(key)
        if (not old or key == reset or not 0 < now-old["time"] <= 60 or abs(connected-old["start"]) > 1.5
                or any(n < p for n, p in zip(counts, old["counts"]))):
            continue
        delta = [n - p for n, p in zip(counts, old["counts"])]
        row["sample-ms"] = round((now-old["time"]) * 1000)
        for i, field in enumerate(("rx-frame-size", "tx-frame-size")):
            if delta[2+i]:
                row[field] = round(delta[i]/delta[2+i], 2)
        if delta[3] or "tx" in old:
            sample["tx"] = now if delta[3] else old["tx"]
            row["last-tx"] = str(round((now-sample["tx"]) * 1000)) + " ms"
    if fresh or marks:
        atomic(path, json.dumps(fresh))


PACKET_KEYS = ("rx-bytes", "tx-bytes", "rx-packets", "tx-packets", "tx-retries", "tx-failed")
TIME_KEYS = ("active-ms", "busy-ms", "rx-ms", "tx-ms", "scan-ms", "extension-busy-ms", "rx-bss-ms")


def interval(rows, path, family, reset):
    """A reset is a baseline on one observation. Never reset a shared driver."""
    try:
        marks = json.loads(path.read_text())
    except (OSError, ValueError):
        marks = {}
    keys = TIME_KEYS if family == "survey" else (*PACKET_KEYS, "correct")
    now = time.monotonic()
    for row in rows:
        rid = row[".id"]
        uptime = re.match(r"^(\d+)", row.pop("_uptime", row.get("uptime", "")))
        if reset and reset != rid:
            continue
        if not reset and rid not in marks:
            continue
        try:
            index = int((Path("/sys/class/net") / row["interface"] / "ifindex").read_text())
        except (OSError, ValueError):
            if reset:
                raise ValueError("Missing radio identity") from None
            continue
        counters = {key: int(row[key]) for key in keys if str(row.get(key, "")).isdecimal()}
        started = now - int(uptime[1]) if uptime else None
        if reset:
            if not counters:
                raise ValueError("Driver exposes no counters for this measurement")
            marks[rid] = {"index": index, "counts": counters, "since": now, "started": started}
            atomic(path, json.dumps(dict(sorted(marks.items(), key=lambda item: item[1]["since"])[-512:])))
            return {".id": rid, "reset": True}
        mark = marks[rid]
        old = mark["counts"]
        if (mark["index"] != index or old.keys() != counters.keys()
                or any(counters[k] < old[k] for k in counters)
                or (started is None) != (mark.get("started") is None)
                or started is not None and abs(started - mark["started"]) > 2):
            continue
        row.update({k: v-old[k] for k, v in counters.items()})
        row["interval-ms"] = int((now-mark["since"])*1000)
        if family == "alignment" and row["interval-ms"] > 0:
            for key, name in (("correct", "rx"), ("tx-packets", "tx")):
                if key in counters:
                    row[name + "-packets-per-second"] = round(row[key]*1000/row["interval-ms"], 2)
        if family == "survey":
            field = "usage" if "usage" in row else "load"
            row.pop(field, None)
            if 0 <= row.get("busy-ms", -1) <= row.get("active-ms", 0) and row.get("active-ms"):
                row[field] = f'{100*row["busy-ms"]/row["active-ms"]:.1f}%'
    if reset:
        raise ValueError("The selected radio measurement is no longer available")
    return rows
