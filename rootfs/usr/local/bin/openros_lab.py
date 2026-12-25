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
import re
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
# The headers a template describes, and what follows them. Only what the lab can send is ever sent.
HEADERS = ("mac-src mac-dst mac-protocol vlan-priority vlan-id vlan-protocol ip-dscp ip-id ip-frag-off ip-ttl ip-src ip-dst ip-protocol "
           "ip-gateway ipv6-src ipv6-dst ipv6-next-header ipv6-traffic-class ipv6-flow-label ipv6-hop-limit ipv6-gateway udp-src-port "
           "udp-dst-port udp-checksum tcp-src-port tcp-dst-port tcp-syn tcp-ack tcp-data-offset tcp-flags tcp-window-size "
           "tcp-urgent-pointer raw-header")
CONTENT = "#data-byte random-byte-offsets-and-masks random-ranges compute-checksum-from-offset ?special-footer "
SCHEMAS = {
    BASE: ("set start stop clear", "#test-id #latency-distribution-max #stats-samples-to-keep "
           "?measure-out-of-order !latency-distribution-samples !latency-distribution-measure-interval !state !running "
           "!started !elapsed !completed !last-test-id !error !isolation stream packet-size pps"),
    PORT: (provider.EDIT, "*name interface !first-header ?disabled !state comment"),
    TEMPLATE: (provider.EDIT, "*name port interface header-stack data " + CONTENT + HEADERS + " ?disabled comment !assumed-port !assumed-interface "
               "!assumed-src !assumed-dst !assumed-protocol !assumed-ttl"),
    RAW: (provider.EDIT, "*name port header data " + CONTENT + "#ip-header-offset #ipv6-header-offset #udp-header-offset "
          "#tcp-header-offset ?udp-compute-checksum !header-length ?disabled comment"),
    STREAM: (provider.EDIT, "*name *tx-template port !default-port #id #packet-size packet-sizes #packet-count #pps "
             "#mbps cpu-core ?disabled comment !duration"),
    STATS: ("", "!id " + RESULTS),
    PORTS: ("", "!port !rx-unknown-packets !rx-unknown-bytes !tx-unknown-rate " + RESULTS),
    DETAIL: ("", "!port !id !source-port !destination-port " + RESULTS),
    HIST: ("", "!latency !count !share !test-id"),
}
HINTS = {
    BASE: "Isolated loopback only. Start makes a fresh Linux network namespace. No external traffic. "
          "Up to four enabled streams, 100 packets/s total, 2,000 packets and 30 seconds. "
          "Latency distribution maximum in microseconds. Results are volatile. No automatic runs. "
          "Start takes a test-id, a list of streams, and one packet-size or pps for all of them or one for each.",
    PORT: "Named measurement group. The generator sends on the private loopback interface lo only. Other interfaces are kept as settings.",
    TEMPLATE: "The generator sends ip,udp or ipv6,udp with addresses of its own and zero or increment data. "
              "Other headers and fields are kept as settings.",
    RAW: "The generator sends the frame size models udp4 and udp6 with fixed padding and its measurement footer. "
         "Headers in hexadecimal are kept as settings.",
    STREAM: "Choose one template. The generator sends streams with an ID of 1–65535, a complete IP packet size of 80–1200 bytes "
            "and a bounded count and rate. The port defaults to the template's local group.",
    STATS: "Cumulative measurements by stream. Rates are IP bits per second. Latency and packet-to-packet jitter are in microseconds.",
    PORTS: "Cumulative counts by local group. Unknown datagrams are measured separately.",
    DETAIL: "Per-window port and stream samples, including the actual ephemeral UDP ports.",
    HIST: "Observed one-way latency on this host in microseconds. Bins include their upper bound. The final bin contains overflow.",
}
DEFAULTS = {
    BASE: {"test-id": 0, "latency-distribution-max": 100, "stats-samples-to-keep": 100},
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
BINS = 64
# The port of a template that names none.
DYNAMIC = "dynamic0"
# The kernel puts these into every new namespace once a tunnel module is loaded. They stay down and have no address.
FALLBACK = {"tunl0", "gre0", "gretap0", "erspan0", "sit0", "ip6tnl0", "ip6gre0", "ip_vti0", "ip6_vti0"}


def _templates(t):
    return {r["name"]: r for p in (TEMPLATE, RAW) for r in t[p]}


def _v6(row):
    return "ipv6" in row.get("header-stack", "").split(",") or row.get("header") == "udp6"


def _validate(t):
    """What the settings may hold. Whether the lab can send it is asked at the start."""
    import openros_lab_frames as frames
    from openros_tools_live import DEVICE
    cfg = t[BASE][0]
    if {"stream", "packet-size", "pps"} & cfg.keys():
        raise ValueError("Streams, packet sizes and rates are only accepted by Start")
    if not (0 <= cfg["test-id"] <= 0xffffffff and 1 <= cfg["latency-distribution-max"] <= 1000000
            and 0 <= cfg["stats-samples-to-keep"] <= 100):
        raise ValueError("Use a 1–1000000 microsecond latency range and at most 100 history windows")
    if any(len(t[p]) > 32 for p in (PORT, TEMPLATE, RAW, STREAM)):
        raise ValueError("Use at most 32 entries per measurement table")
    ports = {r["name"]: r for r in t[PORT]}
    templates = _templates(t)
    if len(templates) != len(t[TEMPLATE]) + len(t[RAW]):
        raise ValueError("Template names must be unique across both lists")
    for row in [*t[PORT], *t[TEMPLATE]]:
        if row.get("interface") and not DEVICE.fullmatch(row["interface"]):
            raise ValueError("Choose an interface")
    for template in templates.values():
        if template.get("port") and template["port"] not in ports:
            raise ValueError("Choose a port of the traffic generator")
        if template["data"] not in ("zero", "increment", *frames.CONTENT):
            raise ValueError("Choose uninitialized, specific-byte, incrementing or random data")
        frames.content(template)
        if "header-stack" in template:
            frames.check(template)
        elif template["header"] not in ("udp4", "udp6") and frames.field("raw-header", template["header"]) != template["header"]:
            raise ValueError("Use udp4, udp6 or the bytes of the headers in hexadecimal")
        if any(not 0 <= value <= 65535 for key, value in template.items() if key.endswith("-header-offset")):
            raise ValueError("Use an offset up to 65535")
    for stream in t[STREAM]:
        if stream["tx-template"] not in templates:
            raise ValueError("Unknown or referenced packet template")
        if stream.get("port") and stream["port"] not in ports:
            raise ValueError("Unknown stream port")
        sizes = re.fullmatch(r"([0-9]{1,5})-([0-9]{1,5})", stream.get("packet-sizes") or "1-2")
        if (not 0 <= stream["id"] <= 65535 or not 1 <= stream["packet-size"] <= 65550 or not sizes or not 1 <= int(sizes[1]) <= int(sizes[2]) <= 65535
                or any(not 0 <= stream.get(key, 0) < 2**32 for key in ("packet-count", "pps", "mbps"))
                or not re.fullmatch(r"[0-9]{1,3}(-[0-9]{1,3})?", stream.get("cpu-core") or "0")):
            raise ValueError("Use an ID up to 65535, packets of 1–65535 bytes and whole numbers for the rates")


def _plans(t):
    """What the streams that are on send. Raises for one the lab does not send."""
    import openros_lab_frames as frames
    _validate(t)
    ports = {r["name"]: r for r in t[PORT]}
    templates = _templates(t)
    plans, ids = [], set()
    for stream in t[STREAM]:
        if stream["disabled"]:
            continue
        name, tmpl = stream["name"], templates[stream["tx-template"]]
        if (not (frames.local(tmpl) if "header-stack" in tmpl else tmpl["header"] in ("udp4", "udp6") and frames.plain(tmpl))
                or not tmpl.get("special-footer", True)):
            raise ValueError(f"Stream {name}: this router sends only UDP packets of its own, with a footer, on the loopback interface. "
                             "Use the headers ip,udp or ipv6,udp without fields")
        port = stream.get("port") or tmpl.get("port") or DYNAMIC
        if any(ports[item]["interface"] != "lo" for item in {port, tmpl.get("port") or port} & ports.keys()):
            raise ValueError(f"Stream {name}: this router sends generated traffic only on the loopback interface lo")
        ident, count, pps = stream["id"], stream["packet-count"], stream["pps"]
        if ident in ids or not 1 <= ident <= 65535:
            raise ValueError("Choose a distinct stream ID in 1–65535")
        ids.add(ident)
        if (not 1 <= pps <= 100 or not 1 <= count <= 2000 or count > 30 * pps or stream.get("mbps") or stream.get("packet-sizes")
                or not 80 <= stream["packet-size"] <= 1200):
            raise ValueError("Each stream requires 1–100 packets/s, 1–2000 packets of one size of 80–1200 bytes, no Mbps, and at most 30 seconds")
        if tmpl["disabled"] or any(ports[item]["disabled"] for item in {port, tmpl.get("port") or port} & ports.keys()):
            raise ValueError("Enable both the selected local port and its template first")
        plans.append({**stream, "port": port, "ipv6": _v6(tmpl), "padding": "increment" if tmpl["data"].startswith("increment") else "zero"})
    if len(plans) > 4 or sum(s["packet-count"] for s in plans) > 2000 or sum(s["pps"] for s in plans) > 100:
        raise ValueError("At most four active streams, 2,000 datagrams and 100 packets per second in total")
    return plans


DB = provider.Database("lab", SCHEMAS, DEFAULTS, SINGLE, _validate)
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


def _chosen(config, options):
    """The settings of one run: the saved ones, or the named streams with other rates and sizes."""
    try:
        # A client sends 0 for a test ID that nobody entered.
        config[BASE][0]["test-id"] = int(options.get("test-id") or 0) or config[BASE][0]["test-id"]
        names = [name for name in str(options.get("stream", "")).split(",") if name]
        known = {row["name"]: row for row in config[STREAM]}
        if set(names) - known.keys() or len(set(names)) != len(names):
            raise ValueError("Unknown or repeated stream")
        rows = [{**known[name], "disabled": False} for name in names] or [row for row in config[STREAM] if not row["disabled"]]
        for key in ("packet-size", "pps"):
            values = [int(value) for value in str(options.get(key, "")).split(",") if value]
            if len(values) not in (0, 1, len(rows)):
                raise ValueError("Give one value for all streams, or one for each")
            for row, value in zip(rows, values * len(rows) if len(values) == 1 else values):
                row[key] = value
                if key == "pps":
                    row["packet-count"] = min(row["packet-count"], 30 * max(1, value))
    except TypeError:
        raise ValueError("Use whole numbers") from None
    return {**config, STREAM: rows}


def _start(fd, options):
    config = _chosen(DB.load(), options)
    if not _plans(config):
        raise ValueError("Enable a local port, a template and a stream first")
    unshare = shutil.which("unshare", path="/usr/bin:/bin")
    if not unshare:
        raise ValueError("Linux network namespace tooling required")
    token = secrets.token_hex(16)
    initial = {"state": "starting", "started": int(time.time()), "last-test-id": config[BASE][0]["test-id"],
               "_token": token, "_run": {"test-id": config[BASE][0]["test-id"], "streams": config[STREAM]}}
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
            options = {key: value for key, value in attrs.items() if key != ".id" and value != ""}
            if options.keys() - ({"test-id", "stream", "packet-size", "pps"} if verb == "start" else set()):
                raise ValueError("Set measurement options before starting")
            if verb == "stop":
                if fd is None:
                    storage._write(STOP, b"stop")
                return {".id": "*1", "state": "stopping" if fd is None else "idle"}
            if fd is not None:
                if verb == "start":
                    return _start(fd, options)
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
                "state", "elapsed", "started", "last-test-id", "error", "completed")}
            return [{**tables[BASE][0], **visible, "running": fd is None,
                     "isolation": "private loopback", "latency-distribution-samples": BINS,
                     "latency-distribution-measure-interval": "0-%gus" % (tables[BASE][0]["latency-distribution-max"] / BINS)}]
    if path not in DEFAULTS:
        rows = _report().get(path, [])
        return [{".id": "*" + format(i, "X"), **r} for i, r in enumerate(rows, 1)]
    result = []
    for row in tables[path]:
        item = dict(row)
        if path == PORT:
            item.update({"first-header": "ip" if row["interface"] == "lo" else "mac",
                         "state": "disabled" if row["disabled"] else "configured"})
        if path == TEMPLATE:
            item.update({"port": "", "special-footer": True, **row})
            if row["header-stack"] in ("ip,udp", "ipv6,udp"):
                addr = "::1" if _v6(row) else "127.0.0.1"
                item.update({"assumed-port": row.get("port", ""), "assumed-interface": row.get("interface") or "lo", "assumed-src": addr,
                             "assumed-dst": addr, "assumed-protocol": "udp", "assumed-ttl": 1})
        if path == RAW:
            item.update({"port": "", "special-footer": True, **row, "header-length": {"udp4": 28, "udp6": 48}.get(
                row["header"], len(row["header"]) // 2)})
        if path == STREAM:
            item.update({"default-port": _templates(tables)[row["tx-template"]].get("port", ""),
                         "mbps": row.get("mbps") or round(row["packet-size"] * row["pps"] * 8 / 1e6, 6),
                         "duration": "%.3fs" % (row["packet-count"] / row["pps"]) if row["pps"] and row["packet-count"] else "unlimited"})
        result.append(item)
    return result


def distribution(stream=None, port=None, first=0, last=1 << 32):
    """How the latencies of one stream, one port or some windows of the last run are spread."""
    report, upper = _report(), DB.load()[BASE][0]["latency-distribution-max"]
    upper, bins = report.get("_upper", upper), [0] * (BINS + 1)
    for ident, name, seq, counts in report.get("_bins", []):
        if stream in (None, ident) and port in (None, name) and first <= seq <= last:
            bins = [a + b for a, b in zip(bins, counts)]
    return [{"latency": _bound(i, upper), "count": n, "share": 100 * n / max(1, sum(bins))} for i, n in enumerate(bins)]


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


def _bound(i, upper):
    return "<= %g us" % (upper * (i + 1) / BINS) if i < BINS else "> %g us" % upper


def _snapshot(report, cfg, streams, elapsed, state):
    interval = max(0.001, elapsed)
    seq = max(1, int(elapsed) + int(elapsed != int(elapsed)))
    by_port, unknown = defaultdict(list), defaultdict(list)
    totals, ports, raw, spread = [], [], [], []
    test = cfg["test-id"]
    bins = [0] * (BINS + 1)
    upper = cfg["latency-distribution-max"]
    for stream in streams:
        key, port = stream.cfg["id"], stream.cfg["port"]
        by_port[port].extend(stream.events)
        unknown[port].extend(stream.unknown)
        totals.append({"id": key, **_summary(stream.events, interval, seq, test)})
        windows, counts = defaultdict(list), defaultdict(lambda: [0] * (BINS + 1))
        for event in stream.events:
            windows[int(event[0])].append(event)
            if event[2] is not None:
                # Each upper bound is inclusive. The overflow bucket is separate.
                n = next((i for i in range(BINS) if event[2] * BINS <= upper * (i + 1)), BINS)
                bins[n] += 1
                counts[int(event[0])][n] += 1
        spread += [[key, port, index + 1, found] for index, found in counts.items()]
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
    histogram = [{"latency": _bound(i, upper), "count": n, "share": "%.4f%%" % (100 * n / samples) if samples else "n/a", "test-id": test}
                 for i, n in enumerate(bins)]
    _publish({**report, "state": state, "elapsed": "%.3fs" % elapsed, "completed": sum(s.sent for s in streams),
              "_bins": spread, "_upper": upper, STATS: totals, PORTS: ports, DETAIL: raw, HIST: histogram})


def _run(report):
    tables, chosen = DB.load(), report.pop("_run")
    tables[STREAM], cfg = chosen["streams"], tables[BASE][0]
    cfg["test-id"] = chosen["test-id"]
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
                or {name for _, name in socket.if_nameindex()} - FALLBACK != {"lo"}):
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
