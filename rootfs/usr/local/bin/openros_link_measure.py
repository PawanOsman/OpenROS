# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Small paired-link samples over the FigMan mutual TLS channel, and the settings of the iperf3 server."""
import ipaddress as ip
import json
from pathlib import Path
import re
import secrets
import time

import openros_figman as fig
import openros_provider as provider
import openros_storage as storage
import openros_tools_speed as speed

SERVER = "tool/bandwidth-server"
SESSION = SERVER + "/session"
BAND, PING, SPEED = "tool/bandwidth-test", "tool/ping-speed", "tool/speed-test"
SINGLE = {SERVER, BAND, PING, SPEED}
SCHEMAS = {
    SERVER: ("set", "?enabled peer-id ipv4-allowed-networks ipv6-allowed-networks !authenticate #max-sessions #port !status"),
    SESSION: ("remove", "!address !port !protocol !direction !user !bytes !tx-bytes !rx-bytes !time !duration !status "
              "!connections !packet-size !lost-packets !tx-current !tx-10-second-average !tx-total-average "
              "!rx-current !rx-10-second-average !rx-total-average"),
    BAND: ("set", "connection direction !tx-rx-current !tx-rx-10s-average !tx-rx-total-average !bytes !tx-bytes !rx-bytes !duration !local-cpu-load !status !time"),
    PING: ("set", "connection #count !current !average !minimum !maximum !duration !status !time"),
    SPEED: ("set", "connection #count !ping-min-avg-max !jitter-min-avg-max !tcp-download !tcp-upload !tx-bytes !rx-bytes !duration !status !time"),
}
HINTS = {
    SERVER: "Without a peer-id, an iperf3 server for the named networks, on one TCP and UDP port per session from 5201 on. "
            "Up to 1000 sessions. Four servers wait, and more start as tests begin while 64 MiB of memory are free. "
            "With a peer-id, one pinned FigMan peer and up to eight comma-separated private IPv4 /32 sources. One session at a time. One transfer per direction per minute.",
    SESSION: "The running iperf3 tests of the server. Remove ends one. With a peer-id, the round trips and transfers of that peer in the last minute.",
    BAND: "This page tests a paired router. Choose its outgoing FigMan connection and transmit, receive or both. One 64 KiB TLS transfer per direction. "
          "Rates include setup. Averages use up to 16 recent transfers per peer and direction in the last hour. "
          "For iperf3 with any address use /tool/bandwidth-test in the terminal.",
    PING: "This page tests a paired router. Set its outgoing FigMan connection for one to three HTTPS round trips. Times include TLS setup and server "
          "processing. For any other address use /tool/ping-speed in the terminal.",
    SPEED: "This page tests a paired router. Set its outgoing FigMan connection to measure TLS round trip, variation and 64 KiB transfers. "
           "These are short application samples, not link capacity. For iperf3 with any address use /tool/speed-test in the terminal.",
}
DEFAULTS = {SERVER: {"enabled": False, "peer-id": "", "ipv4-allowed-networks": ""}}
DATA = bytes(range(256)) * 256
BASE = Path("/run/openros-link-measure")


def _sources(c):
    nets = [ip.IPv4Network(part.strip()) for part in c["ipv4-allowed-networks"].split(",")]
    if not 1 <= len(nets) <= 8 or len(set(nets)) != len(nets) or any(
            n.prefixlen != 32 or not any(n.subnet_of(p) for p in fig.PRIVATE) for n in nets):
        raise ValueError("Choose one to eight distinct private addresses with prefix /32")
    return {n.network_address for n in nets}


def _validate(t):
    c = t[SERVER][0]
    if not 1000 <= c.get("port", speed.PORT) <= 64000:
        raise ValueError("Use a first port from 1000 to 64000")
    if not c["peer-id"]:
        speed.sessions_allowed(c)
        if not speed.networks(c) and c["enabled"]:
            raise ValueError("Name the networks that may start tests")
        return
    if not re.fullmatch("[0-9a-f]{64}", c["peer-id"]):
        raise ValueError("Enter the peer's full SHA-256 identifier")
    if c.get("ipv6-allowed-networks") or c.get("max-sessions", 1) != 1 or "port" in c:
        raise ValueError("A FigMan peer uses private IPv4 addresses, one session and the port of the web server")
    if c["enabled"] or c["ipv4-allowed-networks"]:
        _sources(c)


DB = provider.Database("link-measure", SCHEMAS, DEFAULTS, {SERVER}, _validate)
validate_settings = DB.validate_settings


def boot():
    # A FigMan peer has no listener of its own. Authorization is reloaded on every request.
    speed.serve(DB.load()[SERVER][0])


def _state(name, data=None):
    fig._secure_dir(BASE)
    path = BASE / name
    if data is not None:
        storage._write(path, json.dumps(data).encode())
        return data
    try:
        return json.loads(storage._read(path, 4096))
    except FileNotFoundError:
        return {}


def _rate(key, count):
    now = time.monotonic()
    with provider.locked("link-measure-rate"):
        times = [v for v in _state("rate-" + key).get("times", []) if now - v < 60]
        if len(times) >= count:
            raise ValueError("Wait one minute between samples")
        _state("rate-" + key, {"times": [*times, now]})


def _sessions(c, update=None):
    now = time.monotonic()
    sources = _sources(c) if c["enabled"] else set()
    with provider.locked("link-measure-history"):
        rows = [r for r in _state("sessions").get("rows",[])
                if r["user"] == c["peer-id"] and ip.IPv4Address(r["address"]) in sources
                and 0 <= now-r["stamp"] < 60]
        if update is not None:
            rows = [r for r in rows if r[".id"] != update[".id"]]
            rows.append(update)
            _state("sessions", {"rows": rows[-8:]})
    result = []
    for row in rows:
        age = now-row.pop("stamp")
        elapsed = row.pop("elapsed", age)
        if age > 10 and row["status"] == "active":
            row["status"] = "interrupted"
        result.append({**row, "duration":"%.2f ms" % (elapsed*1000)})
    return result


def receive(handler, pin):
    with provider.locked("link-measure-inbound", wait=False):
        _receive(handler, pin)


def _receive(handler, pin):
    c = DB.load()[SERVER][0]
    source = handler.client_address[0]
    if not c["enabled"] or pin != c["peer-id"] or ip.IPv4Address(source) not in _sources(c):
        raise ValueError
    op = handler.path.removeprefix("/openros/v1/measure/")
    lengths = handler.headers.get_all("Content-Length", [])
    if op == "upload" and handler.command == "PUT" and lengths == [str(len(DATA))]:
        payload = b"ok"
    elif op in ("download", "ping") and handler.command == "GET" and not lengths:
        payload = DATA if op == "download" else b"ok"
    else:
        raise ValueError
    _rate("remote-" + op, 3 if op == "ping" else 1)
    info = {".id":"*"+secrets.token_hex(4).upper(), "address": source, "port":handler.client_address[1],
            "protocol": "HTTPS", "direction": op, "user": pin, "bytes": 0, "tx-bytes":0, "rx-bytes":0,
            "time": int(time.time()), "stamp": time.monotonic(), "status": "active"}
    _sessions(c, dict(info))
    info["status"] = "interrupted"
    try:
        if op == "upload":
            received = handler.rfile.read(len(DATA))
            info["rx-bytes"] = len(received)
            if received != DATA:
                info["status"] = "rejected"
                raise ValueError
        if DB.load()[SERVER][0] != c:
            raise ValueError
        handler._respond(payload)
        info["tx-bytes"] = len(payload)
        info["status"] = "finished"
    finally:
        info["bytes"] = info["rx-bytes"] if op == "upload" else info["tx-bytes"]
        info["elapsed"] = time.monotonic() - info["stamp"]
        _sessions(c, info)


def _sample(link, op):
    t = fig.DB.load()
    if link not in t[fig.CONNECT]:
        raise ValueError("Peer connection changed")
    start = time.monotonic()
    data = fig._request(t, link, "PUT" if op == "upload" else "GET", "measure/" + op, DATA if op == "upload" else None)
    delta = time.monotonic() - start
    if data != (DATA if op == "download" else b"ok"):
        raise ValueError("Unexpected peer measurement response")
    return max(0.000001, delta)


def _stats(values):
    return "/".join("%.2f" % (s * 1000) for s in (min(values), sum(values) / len(values), max(values))) + " ms"


def _throughput(delta):
    return "%.2f Mbit/s" % (len(DATA) * 8 / delta / 1e6)


def _averages(link, timings):
    # _measure holds the client lock. Never mix measurements across peers.
    now = time.monotonic()
    key = "history-" + link["peer-id"]
    history = _state(key)
    result, short = {}, {}
    for op, delta in timings.items():
        recent = [pair for pair in history.get(op, []) if 0 <= now - pair[0] <= 3600]
        history[op] = [*recent[-15:], [now, delta]]
        result[op] = _throughput(sum(d for _, d in history[op]) / len(history[op]))
        window = [d for stamp, d in history[op] if now-stamp <= 10]
        short[op] = _throughput(sum(window)/len(window))
    _state(key, history)
    return result, short


def _cpu():
    with open("/proc/stat", encoding="ascii") as src:
        fields = list(map(int,src.readline().split()[1:9]))
    return sum(fields),sum(fields[3:5])


def _measure(path, args):
    wanted = args.get("connection")
    allowed = {"connection", "direction"} if path == BAND else {"connection", "count"}
    count = args.get("count", 3)
    if type(count) is not int or count not in (1, 2, 3):
        raise ValueError("Choose one to three round trips")
    if not wanted or args.keys() - allowed:
        raise ValueError("Specify one enabled outgoing connection")
    direction = args.get("direction", "both")
    if direction not in ("both", "transmit", "receive"):
        raise ValueError("Choose transmit, receive or both")
    link = fig._find(fig.DB.load()[fig.CONNECT], name=wanted, disabled=False)
    if not link["connect-to"]:
        raise ValueError("Choose an outgoing FigMan peer")
    _rate("client", 1)
    if path==BAND:
        start_cpu, start_idle = _cpu()
    started = time.monotonic()
    row = {".id": "*1", "connection": wanted, "time": int(time.time()), "status": "sampling"}
    key = path.split("/")[-1]
    _state(key, row)
    try:
        if path in (PING, SPEED):
            samples = [_sample(link, "ping") for _ in range(count)]
            row["count"] = count
            if path == PING:
                row.update(minimum="%.2f ms" % (min(samples)*1000), maximum="%.2f ms" % (max(samples)*1000))
                row.update(current="%.2f ms" % (samples[-1] * 1000), average="%.2f ms" % (sum(samples) * 1000 / len(samples)))
            else:
                jitter = [abs(a - b) for a, b in zip(samples, samples[1:])]
                row.update({"ping-min-avg-max": _stats(samples), "jitter-min-avg-max": _stats(jitter) if jitter else "n/a"})
        if path in (BAND, SPEED):
            timings = {}
            for op, mode in (("upload", "transmit"), ("download", "receive")):
                if direction in ("both", mode):
                    timings[op] = _sample(link, op)
            rates = {op: _throughput(delta) for op, delta in timings.items()}
            row["tx-bytes"] = len(DATA) if "upload" in rates else 0
            row["rx-bytes"] = len(DATA) if "download" in rates else 0
            if path == BAND:
                averages, short = _averages(link, timings)
                cpu, idle = _cpu()
                if cpu>start_cpu and 0<=idle-start_idle<=cpu-start_cpu:
                    row["local-cpu-load"] = round(100*(1-(idle-start_idle)/(cpu-start_cpu)))
                value = rates.get("upload", "-") + " / " + rates.get("download", "-")
                row.update({"direction": direction, "bytes": len(DATA) * len(rates),
                            "tx-rx-current": value,
                            "tx-rx-10s-average": short.get("upload", "-") + " / " + short.get("download", "-"),
                            "tx-rx-total-average": averages.get("upload", "-") + " / " + averages.get("download", "-")})
            else:
                row.update({"tcp-upload": rates["upload"], "tcp-download": rates["download"]})
    except Exception:
        _state(key, {**row, "status": "failed"})
        raise
    return _state(key, {**row, "status": "finished", "duration": "%.2f ms" % ((time.monotonic()-started)*1000)})


def change(path, verb, attrs):
    args = dict(attrs)
    if path == SESSION and verb == "remove" and args.keys() == {".id"}:
        speed.end(args[".id"])
        return {".id": args[".id"], "removed": True}
    if verb != "set" or path not in SINGLE or args.pop(".id", "*1") != "*1":
        raise ValueError("Unsupported measurement setting")
    if path == SERVER:
        result = DB.change(path, verb, args)
        speed.serve(DB.load()[SERVER][0])
        return result
    with provider.locked("link-measure-client", wait=False):
        return _measure(path, args)


def read(path):
    if path == SERVER:
        c = DB.read(path)[0]
        if not c["peer-id"]:
            return [{"max-sessions": 1, "ipv6-allowed-networks": "", "port": speed.PORT, **c, "authenticate": False,
                     "status": "disabled" if not c["enabled"] else "listening" if speed.listening(c.get("port", speed.PORT)) else "starting"}]
        listening = c["enabled"] and any(r["peer-id"] == c["peer-id"] for r in fig._listen(fig.DB.load()))
        return [{**c, "authenticate": True, "max-sessions": 1, "status": "disabled" if not c["enabled"]
                 else "listener configured" if listening else "needs enabled FigMan listener"}]
    if path == SESSION:
        c = DB.read(SERVER)[0]
        return _sessions(c) if c["peer-id"] else speed.sessions()
    return [_state(path.split("/")[-1]) or {".id": "*1", "status": "idle"}]
