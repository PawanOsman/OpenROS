# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bounded Netwatch monitoring of explicitly enabled endpoints."""
from datetime import datetime, timezone
import hashlib
import ipaddress as ip
import json
import re
import statistics
import time

from openros_logging import note
import openros_observer_services as services
import openros_tools_live as live

WATCH = "tool/netwatch"
FIELDS = ("name *host type src-address interval timeout start-delay startup-delay ?ignore-initial-up "
          "~up-script ~down-script ~test-script "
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
INTERVAL, WAIT, SPACING, MAX_ROWS = (1, 86400), services.WAIT, (0.02, 10), 64
HINT = ("Enable one authorized endpoint. Use simple, icmp, tcp-conn, http-get or https-get with an IP address or a host name, "
        "with %interface or @vrf where one is needed. "
        "DNS requires a hostname, DNS server IP and optional A, AAAA, NS or MX record type. "
        "Timers accept ms, s, m or h. HTTPS verifies the certificate. Scripts are the name of a saved script or inline source. "
        "Test Script runs after each probe. Up and Down scripts run on transitions.")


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


def target(text):
    """The address, or None for a host name, of an endpoint with an optional interface. Nothing is looked up here."""
    host, scoped, link = text.replace("@", "%", 1).partition("%")
    if scoped and not live.DEVICE.fullmatch(link):
        raise ValueError("Use %interface or @vrf after the address")
    try:
        address = ip.ip_address(host)
    except ValueError:
        if services._hostname(host).rpartition(".")[2].isdigit():
            raise ValueError("Use a valid IP address or host name") from None
        return None
    return address if scoped and address.version == 6 and address.is_link_local else endpoint(host)


def validate(rows):
    if len(rows) > MAX_ROWS:
        raise ValueError(f"Netwatch supports at most {MAX_ROWS} endpoints")
    for row in rows:
        for field in ("test-script","up-script","down-script"):
            if row.get(field):
                from openros_script_events import validate_lease_script
                validate_lease_script(row[field])
        if row["type"] in ("simple", "icmp"):
            host = target(row["host"])
            if row.get("src-address") and host and endpoint(row["src-address"]).version != host.version:
                raise ValueError("Source and target address families differ")
        else:
            services.validate(row, endpoint, target, duration)
        duration(row["interval"], *INTERVAL)
        duration(row["timeout"], *WAIT)
        duration(row["start-delay"], 0, 86400)
        duration(row["startup-delay"], 0, 86400)
        duration(row["packet-interval"], *SPACING)
        if not 1 <= row["packet-count"] <= 1000 or not 1 <= row["ttl"] <= 255 or not 24 <= row["packet-size"] <= 65535:
            raise ValueError("Use 1–1000 packets, TTL 1–255 and packets of 24–65535 bytes")
        if row["thr-loss-percent"] > 100:
            raise ValueError("Invalid loss threshold")
        for metric in LATENCY:
            if row.get("thr-" + metric):
                duration(row["thr-" + metric], 0.001, 60)


def signature(row):
    data = json.dumps({k: v for k, v in row.items() if k != "comment"}, sort_keys=True)
    return hashlib.sha256(data.encode()).hexdigest()


def _ping(row):
    """Send echo requests. An early decision skips only requests whose answer cannot change the result."""
    address, link = live.target(row["host"], names=True)
    spacing, wait, count = duration(row["packet-interval"], *SPACING), duration(row["timeout"], *WAIT), row["packet-count"]
    # The size of the whole packet, which holds at least the headers.
    size = max(row["packet-size"], 48 if address.version == 6 else 28)
    threshold = min(row.get("thr-loss-count", count), int(row["thr-loss-percent"] * count / 100), count - 1)
    sent = received = lost = exceeded = 0
    readings, waiting, early, refused, due = [], {}, "", "", time.monotonic()
    echo = live.Echo(address, link, row.get("src-address", ""), ttl=row["ttl"])
    try:
        while sent < count or waiting:
            now = time.monotonic()
            for seq in [seq for seq, start in waiting.items() if now - start > wait]:
                del waiting[seq]
                lost += 1
            if sent < count and not waiting:
                slow = readings and row.get("thr-max") and max(readings) > 1000 * duration(row["thr-max"], 0.001, 60)
                if row.get("early-failure-detection") and (lost > threshold or slow):
                    early = "failure"
                    break
                if (row.get("early-success-detection") and count - received <= threshold
                        and not any(row.get("thr-" + key) for key in LATENCY)):
                    early = "success"
                    break
            if sent < count and now >= due:
                refused = echo.send(sent, size)
                if refused:
                    lost += 1
                else:
                    waiting[sent] = time.monotonic()
                sent, due = sent + 1, now + spacing
            for seq, _, _, _, status in echo.receive(0.02):
                if seq not in waiting:
                    continue
                elapsed = 1000 * (time.monotonic() - waiting.pop(seq))
                if not status:
                    readings.append(elapsed)
                    received += 1
                elif status == "TTL exceeded" and row.get("accept-icmp-time-exceeded"):
                    received, exceeded = received + 1, exceeded + 1
                else:
                    lost, refused = lost + 1, status
    finally:
        echo.close()
    out = {"sent-count": sent, "response-count": received, "loss-count": lost,
           "time-exceeded-count": exceeded, "early-result": early, "loss-percent": round(100 * lost / max(1, sent), 3),
           "ip-address" if address.version == 4 else "ipv6-address": str(address)}
    reasons = []
    if not received:
        reasons.append(refused or "no reply")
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
    if row["type"] == "simple":
        # One echo, which any answer satisfies. The limits belong to the other types.
        row = {**{key: value for key, value in row.items() if not key.startswith("thr-")}, "packet-count": 1, "thr-loss-percent": 100}
    try:
        return services.probe(row, duration) if row["type"] in services.SERVICES else _ping(row)
    except ValueError as exc:
        # A name that does not resolve or an interface that is gone: the endpoint cannot be reached.
        return {"status": "down", "reason": str(exc)[:200]}


def title(row):
    """What the log and the scripts call an endpoint."""
    return row.get("name") or f"type: {row['type'].replace('-', '_')}, host: {row['host']}"


def seen(row, result):
    """The variables of the scripts. All are texts, and times are in microseconds or, as set, in hundredths of a second."""
    values = {"id": row[".id"], "name": title(row), "comment": row.get("comment", ""), "host": row["host"],
              "type": row["type"].replace("-", "_"), "status": result["status"] if result["status"] in ("up", "down") else "unknown",
              "since": f"{datetime.fromisoformat(result['since']).astimezone():%Y-%m-%d %H:%M:%S}",
              "done-tests": result["done-tests"], "failed-tests": result["failed-tests"],
              "interval": round(duration(row["interval"], *INTERVAL) * 100), "timeout": round(duration(row["timeout"], *WAIT) * 100)}
    if row["type"] == "icmp":
        values.update({key: round(result[key]) for key in ("sent-count", "response-count", "loss-count", "loss-percent") if key in result})
    names = {f"rtt-{key}": f"rtt-{key}" for key in ("avg", "min", "max", "jitter", "stdev")} if row["type"] == "icmp" else {
        "tcp-connect-time": "tcp-connect-time", **({"http-resp-time": "http-response-time"} if row["type"].startswith("http") else {})
        } if row["type"] in ("tcp-conn", "http-get", "https-get") else {}
    values.update({name: micro(result.get(key)) for name, key in names.items()})
    if row["type"].startswith("http"):
        values["http-status-code"] = result.get("http-status") or 0
    if row["type"] == "dns":
        values["ip"] = result.get("ip-address") or result.get("ipv6-address") or ""
    return {key: str(value) for key, value in values.items()}


def micro(value):
    """A time such as 1.250ms in microseconds. 0 for one that was not measured."""
    try:
        return round(float(str(value).removesuffix("ms")) * 1000)
    except ValueError:
        return 0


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
        out["last-change"] = f"{now} Netwatch {row.get('name', row['host'])} {status}"
        note("netwatch", "info", f"event {status} [ {title(row)} ]")
        if previous:
            from openros_mail import netwatch
            netwatch(row["host"], status)
    return out
