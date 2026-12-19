# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bounded Netwatch monitoring of explicitly enabled IP endpoints."""
from datetime import datetime, timezone
import hashlib
import ipaddress as ip
import json
import math
import re
import statistics
import subprocess
import syslog
import time

import openros_observer_services as services

WATCH = "tool/netwatch"
FIELDS = ("name *host type src-address interval timeout start-delay startup-delay ?ignore-initial-up "
          "up-script down-script test-script script-policy "
          "?ignore-initial-down packet-interval #packet-count #packet-size thr-max thr-avg thr-stdev "
          "thr-jitter #thr-loss-percent #thr-loss-count #ttl ?accept-icmp-time-exceeded ?early-success-detection "
          "?early-failure-detection ?disabled comment !status !since !last-check !time-exceeded-count !early-result "
          "!done-tests !failed-tests !ip-address !ipv6-address !sent-count !response-count !loss-count "
          "!loss-percent !rtt-avg !rtt-min !rtt-max !rtt-jitter !rtt-stdev !reason !last-change " + services.FIELDS)
DEFAULTS = {"type": "simple", "interval": "30s", "timeout": "2s", "start-delay": "0s",
            "startup-delay": "0s", "ignore-initial-up": False, "ignore-initial-down": False,
            "packet-count": 1, "packet-size": 56, "packet-interval": "500ms", "ttl": 64,
            "thr-loss-percent": 100, "disabled": True}
LATENCY = ("max", "avg", "jitter", "stdev")
HINT = ("Enable one authorized endpoint. Use simple, icmp, tcp-conn, http-get or https-get with an IP address. "
        "DNS requires a hostname, DNS server IP and optional A, AAAA, NS or MX record type. "
        "Timers accept ms, s, m or h. HTTPS verifies the certificate. Optional scripts use saved names only. "
        "Test Script runs after each probe. Up and Down scripts run on transitions. Default policy is read.")


def duration(text, low, high):
    clock = re.fullmatch(r"([0-9]{1,2}):([0-5][0-9]):([0-5][0-9](?:\.[0-9]{1,6})?)", text)
    if clock:
        value = int(clock[1])*3600 + int(clock[2])*60 + float(clock[3])
    else:
        units = {"us": 0.000001, "ms": 0.001, "s": 1, "m": 60, "h": 3600, "d": 86400}
        value, cursor, scale = 0, 0, 86401
        for match in re.finditer(r"([0-9]{1,10}(?:\.[0-9]{1,6})?)(us|ms|s|m|h|d)?", text):
            unit = units[match[2] or "s"]
            if cursor != match.start() or unit >= scale or (not match[2] and cursor):
                raise ValueError("Use descending duration units")
            value += float(match[1]) * unit
            cursor, scale = match.end(), unit
        if not cursor or cursor != len(text):
            raise ValueError("Invalid duration")
    if low <= value <= high:
        return value
    raise ValueError(f"Use a duration from {low}s to {high}s")


def endpoint(text):
    address = ip.ip_address(text)
    if ("%" in text or address.is_multicast or address.is_unspecified
            or address == ip.IPv4Address("255.255.255.255")
            or address.version == 6 and (address.ipv4_mapped or address.is_link_local)):
        raise ValueError("Use a unicast IP literal without a scope or prefix")
    return address


def validate(rows):
    if len(rows) > 16:
        raise ValueError("Netwatch supports at most 16 endpoints")
    seen = set()
    for row in rows:
        if row.get("script-policy","read") not in ("read","read,write"):
            raise ValueError("Use read or read,write for the Netwatch event policy")
        for field in ("test-script","up-script","down-script"):
            if row.get(field) and not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]{0,62}",row[field]):
                raise ValueError("Select a saved Netwatch script by name")
        if row["type"] in ("simple", "icmp"):
            host = endpoint(row["host"])
            if row.get("src-address") and endpoint(row["src-address"]).version != host.version:
                raise ValueError("Source and target address families differ")
            key = ("icmp", host)
        else:
            key = services.validate(row, endpoint, duration)
        if key in seen:
            raise ValueError("Only one Netwatch entry per service endpoint")
        seen.add(key)
        duration(row["interval"], 10, 86400)
        duration(row["timeout"], 0.2, 5)
        duration(row["start-delay"], 0, 86400)
        duration(row["startup-delay"], 0, 86400)
        duration(row["packet-interval"], 0.2, 1)
        count = row["packet-count"]
        if row["type"] == "simple" and count != 1:
            raise ValueError("Select simple for one echo or icmp for multiple packets")
        if not 1 <= count <= 5 or not 1 <= row["ttl"] <= 255 or not 24 <= row["packet-size"] <= 1200:
            raise ValueError("Use 1–5 packets, TTL 1–255 and a 24–1200 byte payload")
        if row["thr-loss-percent"] > 100 or row.get("thr-loss-count", 0) > count:
            raise ValueError("Invalid loss threshold")
        for metric in LATENCY:
            if row.get("thr-" + metric):
                duration(row["thr-" + metric], 0.001, 60)


def signature(row):
    data = json.dumps({k: v for k, v in row.items() if k != "comment"}, sort_keys=True)
    return hashlib.sha256(data.encode()).hexdigest()


def _ping(row):
    """No shell, DNS lookup, target list, user flags or unbounded output."""
    address = endpoint(row["host"])
    spacing = duration(row["packet-interval"], 0.2, 1)
    wait = duration(row["timeout"], 0.2, 5)
    count = row["packet-count"]
    deadline = math.ceil((count - 1) * spacing + wait)
    args = ["ping", "-" + str(address.version), "-n", "-c", "1", "-s", str(row["packet-size"]),
            "-i", str(spacing), "-W", str(wait), "-w", str(deadline), "-t", str(row["ttl"])]
    if row.get("src-address"):
        args.extend(["-I", str(endpoint(row["src-address"]))])
    sent = received = lost = exceeded = 0
    readings, pending = [], []
    due = time.monotonic()
    finish = due + deadline + 1
    threshold = min(row.get("thr-loss-count", count), int(row["thr-loss-percent"] * count / 100), count - 1)
    early = ""
    try:
        while sent < count or pending:
            now = time.monotonic()
            if now > finish:
                return {"status": "error", "reason": "Echo deadline exceeded"}
            for proc in list(pending):
                if proc.poll() is None:
                    continue
                pending.remove(proc)
                text = proc.communicate()[0][:16384].decode("ascii", errors="ignore")
                stats = re.search(r"1 packets transmitted,\s*([01]) received", text)
                ttl = bool(re.search(r"(time to live exceeded|time exceeded|hop limit exceeded)", text, re.I))
                if proc.returncode not in (0, 1) or not stats:
                    return {"status": "error", "reason": "Cannot send echo or read ping statistics"}
                if stats[1] == "1":
                    received += 1
                    reading = re.search(r"\btime[=<](\d+(?:\.\d+)?)\s*ms", text)
                    if reading:
                        readings.append(float(reading[1]))
                elif ttl and row.get("accept-icmp-time-exceeded"):
                    received += 1
                    exceeded += 1
                else:
                    lost += 1
            # Never label an outstanding response as lost. Early decisions
            # skip only unsent echoes with a mathematically settled result.
            if sent < count:
                if not pending and row.get("early-failure-detection"):
                    if lost > threshold or (readings and row.get("thr-max") and
                                            max(readings) > duration(row["thr-max"], 0.001, 60)*1000):
                        early = "failure"
                        break
                if (not pending and row.get("early-success-detection") and count - received <= threshold
                        and not any(row.get("thr-" + k) for k in LATENCY)):
                    early = "success"
                    break
                if now >= due:
                    pending.append(subprocess.Popen([*args, str(address)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                                    stderr=subprocess.DEVNULL, env={"LC_ALL": "C",
                                                    "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}))
                    sent += 1
                    due = now + spacing
            if pending or sent < count:
                time.sleep(0.02)
    finally:
        for proc in pending:
            if proc.poll() is None:
                proc.kill()
            proc.communicate()
    out = {"sent-count": sent, "response-count": received, "loss-count": lost,
           "time-exceeded-count": exceeded, "early-result": early,
           "loss-percent": round(100 * lost / sent, 3)}
    reasons = []
    if not received:
        reasons.append("no reply")
    if lost > row.get("thr-loss-count", count) or lost * 100 > row["thr-loss-percent"] * sent:
        reasons.append("loss")
    if len(readings) != received and any(row.get("thr-" + key) for key in LATENCY):
        return {**out, "status": "error", "reason": "Missing reply times"}
    if readings:
        times = {"min": min(readings), "max": max(readings), "avg": statistics.mean(readings),
                 "jitter": max(readings) - min(readings), "stdev": statistics.pstdev(readings)}
        for name, ms in times.items():
            out["rtt-" + name] = f"{ms:.3f}ms"
            if row.get("thr-" + name) and ms > 1000 * duration(row["thr-" + name], 0.001, 60):
                reasons.append("rtt-" + name)
    return {**out, "status": "down" if reasons else "up", "reason": ", ".join(reasons)}


def probe(row):
    return services.probe(row, duration) if row["type"] in services.SERVICES else _ping(row)


def completed(row, previous, result):
    """Replace all per-test fields so a failure never retains an old RTT."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    status = result["status"]
    change = status != previous.get("status")
    out = {**result, "last-check": now, "since": now if change else previous["since"],
           "last-change": previous.get("last-change", ""),
           "done-tests": previous.get("done-tests", 0) + 1,
           "failed-tests": previous.get("failed-tests", 0) + int(status != "up")}
    if change and (previous or not row.get("ignore-initial-" + status)):
        if status in ("up","down"):
            out["_transition"] = status
        message = f"Netwatch {row.get('name', row['host'])} {status}"
        out["last-change"] = now + " " + message
        syslog.syslog(syslog.LOG_NOTICE if status == "up" else syslog.LOG_WARNING, message)
        if previous:
            from openros_mail import netwatch
            netwatch(row["host"], status)
    return out
