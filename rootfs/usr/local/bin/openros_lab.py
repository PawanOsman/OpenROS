# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bounded latency measurements inside a fresh, loopback-only network namespace.

No external NICs, remote endpoints, packet injection, arbitrary data, routes or
shell options are accepted. The kernel creates every UDP and IP header.
"""
from collections import defaultdict
from contextlib import ExitStack, contextmanager
import fcntl
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import socket
import stat
import struct
import subprocess
import sys
import time

import openros_provider as provider
import openros_storage as storage

BASE = "tool/traffic-generator"
PORT = BASE + "/port"
TEMPLATE = BASE + "/packet-template"
RAW = BASE + "/raw-packet-template"
STREAM = BASE + "/stream"
STATS = BASE + "/stats"
PORTS = STATS + "/ports"
DETAIL = STATS + "/raw"
HIST = STATS + "/latency-distribution"
SINGLE = {BASE}
RESULTS = ("!seq !tx-packets !tx-bytes !tx-rate !rx-packets !rx-bytes !rx-rate "
           "!rx-out-of-order-packets !lost-packets !lost-bytes !lost-rate !lost-ratio "
           "!lat-min !lat-avg !lat-max !jitter !test-id")
SCHEMAS = {
    BASE: ("set start stop clear", "#test-id #latency-distribution-max #stats-samples-to-keep "
           "!latency-distribution-samples !latency-distribution-measure-interval !state !running "
           "!started !elapsed !completed !last-test-id !error !isolation"),
    PORT: (provider.EDIT, "*name interface !first-header ?disabled !state comment"),
    TEMPLATE: (provider.EDIT, "*name *port header-stack data ?disabled comment !assumed-port !assumed-interface "
               "!assumed-src !assumed-dst !assumed-protocol !assumed-ttl"),
    RAW: (provider.EDIT, "*name *port header data !header-length !special-footer ?disabled comment"),
    STREAM: (provider.EDIT, "*name *tx-template port !default-port #id #packet-size #packet-count #pps "
             "!mbps ?disabled comment !duration"),
    STATS: ("", "!id " + RESULTS),
    PORTS: ("", "!port !rx-unknown-packets !rx-unknown-bytes !tx-unknown-rate " + RESULTS),
    DETAIL: ("", "!port !id !source-port !destination-port " + RESULTS),
    HIST: ("", "!latency !count !share !test-id"),
}
HINTS = {
    BASE: "Isolated loopback only. Start makes a fresh Linux network namespace. No external traffic. "
          "Up to four enabled streams, 100 packets/s total, 2,000 packets and 30 seconds. "
          "Latency distribution maximum in microseconds. Results are volatile. No automatic runs.",
    PORT: "Named measurement group on the private loopback interface lo. Physical ports are unavailable.",
    TEMPLATE: "Use ip,udp or ipv6,udp. Fixed loopback addresses, kernel-assigned ports. Choose zero or increment data.",
    RAW: "Choose a frame size model udp4 or udp6. Fixed padding and measurement footer only. "
         "No raw sockets, supplied headers, raw bytes or packet replay.",
    STREAM: "Choose one template, an ID of 1–65535, a complete IP packet size of 80–1200 bytes and a bounded count and rate. "
            "The port defaults to the template's local group.",
    STATS: "Cumulative measurements by stream. Rates are IP bits per second. Latency and packet-to-packet jitter are in microseconds.",
    PORTS: "Cumulative counts by local group. Unknown datagrams are measured separately.",
    DETAIL: "Per-window port and stream samples, including the actual ephemeral UDP ports.",
    HIST: "Observed one-way latency on this host in microseconds. Bins include their upper bound. The final bin contains overflow.",
}
DEFAULTS = {
    BASE: {"test-id": 1, "latency-distribution-max": 1000, "stats-samples-to-keep": 10},
    PORT: {"interface": "lo", "disabled": True},
    TEMPLATE: {"header-stack": "ip,udp", "data": "zero", "disabled": True},
    RAW: {"header": "udp4", "data": "zero", "disabled": True},
    STREAM: {"id": 1, "packet-size": 256, "packet-count": 50, "pps": 10, "disabled": True},
}
RUN = Path("/run/openros-lab")
REPORT = RUN / "report.json"
LOCK = RUN / "active"
STOP = RUN / "stop"
FOOTER = struct.Struct("!QIIQ")
BINS = 16


def _templates(t):
    return {r["name"]: r for p in (TEMPLATE, RAW) for r in t[p]}


def _v6(row):
    return row.get("header-stack") == "ipv6,udp" or row.get("header") == "udp6"


def _plans(t):
    cfg = t[BASE][0]
    if not (1 <= cfg["test-id"] <= 0xffffffff and BINS <= cfg["latency-distribution-max"] <= 1000000
            and 1 <= cfg["stats-samples-to-keep"] <= 30):
        raise ValueError("Use a positive test ID, 16–1000000 microsecond latency range and 1–30 history windows")
    if any(len(t[p]) > 32 for p in (PORT, TEMPLATE, RAW, STREAM)):
        raise ValueError("Use at most 32 entries per measurement table")
    ports = {r["name"]: r for r in t[PORT]}
    templates = _templates(t)
    if len(templates) != len(t[TEMPLATE]) + len(t[RAW]):
        raise ValueError("Template names must be unique across both lists")
    if any(r["interface"] != "lo" for r in t[PORT]):
        raise ValueError("This lab accepts only its own loopback interface")
    for template in templates.values():
        if (template["port"] not in ports or template["data"] not in ("zero", "increment")
                or template.get("header-stack", "ip,udp") not in ("ip,udp", "ipv6,udp")
                or template.get("header", "udp4") not in ("udp4", "udp6")):
            raise ValueError("Choose an existing local port, UDP over IPv4 or IPv6, and zero or increment padding")
    plans, ids = [], set()
    for stream in t[STREAM]:
        tmpl = templates.get(stream["tx-template"])
        if not tmpl:
            raise ValueError("Unknown or referenced packet template")
        port = stream.get("port") or tmpl["port"]
        if port not in ports:
            raise ValueError("Unknown stream port")
        ident, count, pps = stream["id"], stream["packet-count"], stream["pps"]
        if ident in ids or not 1 <= ident <= 65535:
            raise ValueError("Choose a distinct stream ID in 1–65535")
        ids.add(ident)
        if (not 1 <= pps <= 100 or not 1 <= count <= 2000 or count > 30 * pps
                or not 80 <= stream["packet-size"] <= 1200):
            raise ValueError("Each stream requires 1–100 packets/s, 1–2000 packets, 80–1200 bytes, and at most 30 seconds")
        if stream["disabled"]:
            continue
        if ports[port]["disabled"] or tmpl["disabled"] or ports[tmpl["port"]]["disabled"]:
            raise ValueError("Enable both the selected local port and its template first")
        plans.append({**stream, "port": port, "ipv6": _v6(tmpl), "padding": tmpl["data"]})
    if len(plans) > 4 or sum(s["packet-count"] for s in plans) > 2000 or sum(s["pps"] for s in plans) > 100:
        raise ValueError("At most four active streams, 2,000 datagrams and 100 packets per second in total")
    return plans


DB = provider.Database("lab", SCHEMAS, DEFAULTS, SINGLE, _plans)
validate_settings = DB.validate_settings


def _directory():
    RUN.mkdir(mode=0o700, exist_ok=True)
    st = RUN.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode & 0o077:
        raise ValueError("Measurement directory must be private and root owned")


def _report():
    try:
        return json.loads(storage._read(REPORT, 1048576))
    except FileNotFoundError:
        return {"state": "idle"}


def _publish(data):
    storage._write(REPORT, json.dumps(data, separators=(",", ":")).encode())


@contextmanager
def _lease():
    _directory()
    fd = os.open(LOCK, os.O_CREAT | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            yield None
        else:
            yield fd
    finally:
        os.close(fd)


def _start(fd):
    config = DB.load()
    if not _plans(config):
        raise ValueError("Enable a local port, a template and a stream first")
    unshare = shutil.which("unshare", path="/usr/bin:/bin")
    if not unshare:
        raise ValueError("Linux network namespace tooling required")
    token = secrets.token_hex(16)
    initial = {"state": "starting", "started": int(time.time()), "last-test-id": config[BASE][0]["test-id"],
               "_token": token}
    STOP.unlink(missing_ok=True)
    _publish(initial)
    try:
        subprocess.Popen([unshare, "--net", "--", sys.executable, "-B", str(Path(__file__).resolve()),
                          "--measure", str(fd), str(os.stat("/proc/self/ns/net").st_ino), token],
                         pass_fds=(fd,), start_new_session=True, umask=0o077, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    except OSError:
        _publish({**initial, "state": "failed", "error": "Unable to create a private namespace"})
        raise
    return {".id": "*1", "state": "starting", "test-id": initial["last-test-id"]}


def change(path, verb, attrs):
    with provider.locked("lab-control"), _lease() as fd:
        if path == BASE and verb in ("start", "stop", "clear"):
            if attrs and attrs != {".id": "*1"}:
                raise ValueError("Set measurement options before starting")
            if verb == "stop":
                if fd is None:
                    storage._write(STOP, b"stop")
                return {".id": "*1", "state": "stopping" if fd is None else "idle"}
            if fd is not None:
                if verb == "start":
                    return _start(fd)
                REPORT.unlink(missing_ok=True)
                STOP.unlink(missing_ok=True)
                return {".id": "*1", "state": "idle"}
        if fd is None:
            raise ValueError("Stop the active measurement before making changes")
        if path not in DEFAULTS:
            raise ValueError("Statistics are generated by the isolated lab")
        return DB.change(path, verb, attrs)


def read(path):
    tables = DB.load()
    if path == BASE:
        with _lease() as fd:
            report = _report()
            if fd is not None and report["state"] in ("starting", "running"):
                report.update(state="interrupted", error="Worker exited before completion. Check network namespace support")
            visible = {k: v for k, v in report.items() if k in (
                "state", "elapsed", "started", "last-test-id", "error", "completed", "latency-distribution-samples")}
            return [{**tables[BASE][0], **visible, "running": fd is None,
                     "isolation": "private loopback", "latency-distribution-measure-interval": "1s"}]
    if path not in DEFAULTS:
        rows = _report().get(path, [])
        return [{".id": "*" + format(i, "X"), **r} for i, r in enumerate(rows, 1)]
    result = []
    for row in tables[path]:
        item = dict(row)
        if path == PORT:
            item.update({"first-header": "ip", "state": "disabled" if row["disabled"] else "configured"})
        if path == TEMPLATE:
            addr = "::1" if _v6(row) else "127.0.0.1"
            item.update({"assumed-port": row["port"], "assumed-interface": "lo", "assumed-src": addr,
                         "assumed-dst": addr, "assumed-protocol": "udp", "assumed-ttl": 1})
        if path == RAW:
            item.update({"header-length": 48 if _v6(row) else 28, "special-footer": True})
        if path == STREAM:
            item.update({"default-port": _templates(tables)[row["tx-template"]]["port"],
                         "mbps": round(row["packet-size"] * row["pps"] * 8 / 1e6, 6),
                         "duration": "%.3fs" % (row["packet-count"] / row["pps"])})
        result.append(item)
    return result


def boot():
    DB.load()  # A reboot never starts a measurement.


def _open_pair(stack, v6):
    # Socket family, peer and protocol are constants selected by this process.
    # Both endpoints belong to this worker. No arbitrary bind/connect path.
    family = socket.AF_INET6 if v6 else socket.AF_INET
    address = "::1" if v6 else "127.0.0.1"
    tx, rx = [stack.enter_context(socket.socket(family, socket.SOCK_DGRAM)) for _ in range(2)]
    for sock in (tx, rx):
        if v6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 1)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        else:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
        sock.bind((address, 0))
        sock.setblocking(False)
    tx.connect(rx.getsockname())
    rx.connect(tx.getsockname())
    return tx, rx


class Stream:
    def __init__(self, stack, cfg):
        self.cfg = cfg
        self.tx, self.rx = _open_pair(stack, cfg["ipv6"])
        self.delay = 1 / cfg["pps"]
        self.due = 0
        self.sent = 0
        self.highest = -1
        self.stamps = {}
        self.events = []
        self.unknown = []
        self.token = secrets.randbits(64)
        length = cfg["packet-size"] - (48 if cfg["ipv6"] else 28) - FOOTER.size
        self.padding = bytes(length) if cfg["padding"] == "zero" else bytes(i % 256 for i in range(length))

    def send_due(self, now, started):
        if self.sent >= self.cfg["packet-count"] or now < self.due:
            return
        stamp = time.monotonic_ns()
        msg = self.padding + FOOTER.pack(self.token, self.cfg["id"], self.sent, stamp)
        # Pace against actual transmission time. There is no catch-up burst.
        self.due = now + self.delay
        try:
            written = self.tx.send(msg)
        except BlockingIOError:
            return
        if written != len(msg):
            raise ValueError("Incomplete local datagram")
        self.stamps[self.sent] = stamp
        self.events.append([now - started, self.cfg["packet-size"], None, False])
        self.sent += 1

    def drain(self, started):
        for _ in range(128):
            try:
                data = self.rx.recv(2048)
            except BlockingIOError:
                return
            arrived = time.monotonic_ns()
            if len(data) == len(self.padding) + FOOTER.size and data[:-FOOTER.size] == self.padding:
                token, ident, sequence, stamp = FOOTER.unpack(data[-FOOTER.size:])
                if token == self.token and ident == self.cfg["id"] and self.stamps.get(sequence) == stamp:
                    self.stamps.pop(sequence)
                    event = self.events[sequence]
                    event[2] = (arrived - stamp) / 1000
                    event[3] = sequence < self.highest
                    self.highest = max(sequence, self.highest)
                    continue
            self.unknown.append(len(data))


def _summary(events, interval, seq, test):
    total = sum(e[1] for e in events)
    accepted = [e for e in events if e[2] is not None]
    received = sum(e[1] for e in accepted)
    missing = len(events) - len(accepted)
    data = {"seq": seq, "test-id": test, "tx-packets": len(events), "tx-bytes": total,
            "tx-rate": round(total * 8 / interval), "rx-packets": len(accepted), "rx-bytes": received,
            "rx-rate": round(received * 8 / interval), "rx-out-of-order-packets": sum(e[3] for e in accepted),
            "lost-packets": missing, "lost-bytes": total - received,
            "lost-rate": round((total - received) * 8 / interval),
            "lost-ratio": "%.4f%%" % (missing * 100 / len(events)) if events else "n/a"}
    times = [e[2] for e in sorted(accepted)]
    if times:
        data.update({"lat-min": round(min(times), 3), "lat-avg": round(sum(times) / len(times), 3),
                     "lat-max": round(max(times), 3)})
    if len(times) > 1:
        data["jitter"] = round(sum(abs(a - b) for a, b in zip(times, times[1:])) / (len(times) - 1), 3)
    return data


def _snapshot(report, cfg, streams, elapsed, state):
    interval = max(0.001, elapsed)
    seq = max(1, int(elapsed) + int(elapsed != int(elapsed)))
    by_port, unknown = defaultdict(list), defaultdict(list)
    totals, ports, raw = [], [], []
    test = cfg["test-id"]
    bins = [0] * (BINS + 1)
    upper = cfg["latency-distribution-max"]
    for stream in streams:
        key, port = stream.cfg["id"], stream.cfg["port"]
        by_port[port].extend(stream.events)
        unknown[port].extend(stream.unknown)
        totals.append({"id": key, **_summary(stream.events, interval, seq, test)})
        windows = defaultdict(list)
        for event in stream.events:
            windows[int(event[0])].append(event)
            if event[2] is not None:
                # Each upper bound is inclusive. The overflow bucket is separate.
                n = next((i for i in range(BINS) if event[2] * BINS <= upper * (i + 1)), BINS)
                bins[n] += 1
        for index, events in windows.items():
            if index < seq - cfg["stats-samples-to-keep"]:
                continue
            duration = min(1.0, max(0.001, elapsed - index))
            raw.append({"id": key, "port": port, "source-port": stream.tx.getsockname()[1],
                        "destination-port": stream.rx.getsockname()[1],
                        **_summary(events, duration, index + 1, test)})
    for name, events in by_port.items():
        ports.append({"port": name, "rx-unknown-packets": len(unknown[name]),
                      "rx-unknown-bytes": sum(unknown[name]), "tx-unknown-rate": 0,
                      **_summary(events, interval, seq, test)})
    samples = sum(bins)
    histogram = [{"latency": ("<= %g us" % (upper * (i + 1) / BINS) if i < BINS else "> %g us" % upper),
                  "count": n, "share": "%.4f%%" % (100 * n / samples) if samples else "n/a", "test-id": test}
                 for i, n in enumerate(bins)]
    _publish({**report, "state": state, "elapsed": "%.3fs" % elapsed, "completed": sum(s.sent for s in streams),
              "latency-distribution-samples": samples, STATS: totals, PORTS: ports, DETAIL: raw, HIST: histogram})


def _run(report):
    tables = DB.load()
    cfg = tables[BASE][0]
    with ExitStack() as stack:
        streams = [Stream(stack, plan) for plan in _plans(tables)]
        started = time.monotonic()
        due = started + 1
        _publish({**report, "state": "running"})
        for stream in streams:
            stream.due = started
        deadline = started + 35
        while True:
            now = time.monotonic()
            if now >= deadline:
                state = "time limit"
                break
            if STOP.exists():
                state = "stopped"
                break
            for stream in streams:
                stream.send_due(now, started)
                stream.drain(started)
            if all(s.sent == s.cfg["packet-count"] and now >= s.due for s in streams):
                state = "finished"
                break
            if now >= due:
                _snapshot(report, cfg, streams, now - started, "running")
                due = now + 1
            wait = min([s.due for s in streams if s.sent < s.cfg["packet-count"] or now < s.due] + [now + .05])
            select.select([s.rx for s in streams], [], [], max(0, wait - time.monotonic()))
        for stream in streams:
            stream.drain(started)
        _snapshot(report, cfg, streams, time.monotonic() - started, state)


def _worker(fd, parent_ns, token):
    report = _report()
    if (not os.path.samestat(os.fstat(fd), LOCK.stat()) or report.get("_token") != token
            or report.get("state") != "starting"):
        raise ValueError("Unexpected measurement lease")
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    os.set_inheritable(fd, False)
    try:
        if (os.stat("/proc/self/ns/net").st_ino == parent_ns
                or os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino
                or {name for _, name in socket.if_nameindex()} != {"lo"}):
            raise ValueError("A new private loopback namespace is required")
        subprocess.run(["ip", "link", "set", "dev", "lo", "up"], check=True, timeout=2,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _run(report)
    except (ValueError, OSError, subprocess.SubprocessError):
        _publish({**report, "state": "failed", "error": "Isolated network or measurement service unavailable"})


if __name__ == "__main__":
    if len(sys.argv) != 5 or sys.argv[1] != "--measure":
        raise SystemExit("Start measurements from the traffic generator settings")
    _worker(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4])
