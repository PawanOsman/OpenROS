# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bandwidth tests with iperf3: a client for one test, and a server that only named networks can reach.

The server is off unless an administrator enables it. Each iperf3 process serves one test at a time, so every session has a
process and a port of its own. A few of them wait, and more start when these are in use. A client tries the ports in turn."""
from collections import deque
from contextlib import suppress
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import threading
import time

import openros_provider as provider
import openros_storage as storage

SERVER = "tool/bandwidth-server"
PORT, MAX_SESSIONS = 5201, 1000
# Servers that wait for a client, and the free memory in KiB that one more needs to start.
SPARE, ROOM = 4, 64 << 10
STATE = Path("/run/openros-speed-server.json")
TABLE = "openros_speed"
ENV = {"PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
SIZES = range(64, 65536)


# ---- the client ----
class Test:
    """One run of the iperf3 client, from its own thread or process point of view a list of samples."""

    def __init__(self, address, link="", *, udp=False, direction="receive", streams=1, rate=0, size=0, random=True, duration=0, port=PORT):
        if direction not in ("send", "receive", "both"):
            raise ValueError("Choose send, receive or both")
        if not 1 <= streams <= 128:
            raise ValueError("Use 1 to 128 connections")
        self.words = ["iperf3", "-c", str(address), "-i", "1", "-t", str(duration or 86400), "-P", str(streams), "--json-stream",
                      "--forceflush", "--connect-timeout", "3000", "-6" if address.version == 6 else "-4"]
        if link:
            self.words += ["--bind-dev", link]
        if udp:
            if size and size not in SIZES:
                raise ValueError("Use UDP packets of 64 to 65535 bytes")
            self.words += ["-u", *(["-l", str(size - (48 if address.version == 6 else 28))] if size else [])]
        if udp or rate:
            # iperf3 limits each stream by itself, and limits UDP to 1 Mbit/s unless told otherwise.
            self.words += ["-b", str(max(1, rate // streams) if rate else 0)]
        if not random:
            self.words.append("--repeating-payload")
        self.words += {"send": [], "receive": ["-R"], "both": ["--bidir"]}[direction]
        self.port, self.proc, self.stopped = port, None, False

    def stop(self):
        self.stopped = True
        if self.proc and self.proc.poll() is None:
            self.proc.kill()

    def samples(self):
        """Yield {"state": "running"}, then {"tx", "rx", "lost"} once a second, and {"error": text} when the test fails."""
        for port in range(self.port, min(self.port + MAX_SESSIONS, 65536)):
            busy = False
            for item in self._run(port):
                error = item.get("error", "")
                busy = "busy" in error
                if busy:
                    break
                # The ports of a server end where nobody answers. All before it are in use.
                yield {"error": "busy"} if error and port > self.port and failure(error) == "unreachable" else item
            if not busy or self.stopped:
                return
        yield {"error": "busy"}

    def _run(self, port):
        self.proc = subprocess.Popen([*self.words, "-p", str(port)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, text=True, env=ENV)
        if self.stopped:
            self.proc.kill()
        try:
            for line in self.proc.stdout:
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                sample = reading(event.get("event"), event.get("data"))
                if sample:
                    yield sample
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
            self.proc.stdout.close()
            self.proc.wait()


def reading(event, data):
    """What one line of iperf3 output says, or None."""
    if event == "error":
        return {"error": str(data)[:200]}
    if event == "start":
        return {"state": "running"}
    if event != "interval":
        return None
    result = {"tx": 0, "rx": 0, "lost": 0}
    for key in ("sum", "sum_bidir_reverse"):
        part = data.get(key)
        if part:
            result["tx" if part.get("sender") else "rx"] += round(part.get("bits_per_second", 0))
            result["lost"] += max(0, part.get("lost_packets", 0) or 0)
    return result


def failure(text):
    """The kind of a failure: busy, closed, unreachable, refused by the other side, or other."""
    text = text.lower()
    if "busy" in text:
        return "busy"
    if "closed" in text or "terminated" in text:
        return "closed"
    if any(word in text for word in ("unable to connect", "refused", "unreachable", "no route", "timed out", "timeout")):
        return "unreachable"
    return "refused" if "auth" in text or "unsupported" in text or "unable to set" in text else "other"


class Average:
    """The mean of the last ten samples and of all of them."""

    def __init__(self):
        self.last, self.sum, self.count = deque(maxlen=10), 0, 0

    def add(self, value):
        self.last.append(value)
        self.sum, self.count = self.sum + value, self.count + 1

    def values(self):
        return sum(self.last) // max(1, len(self.last)), self.sum // max(1, self.count)


# ---- the server ----
def networks(row):
    """The networks that may start tests."""
    found = []
    for key, version in (("ipv4-allowed-networks", 4), ("ipv6-allowed-networks", 6)):
        for part in filter(None, (part.strip() for part in row.get(key, "").split(","))):
            net = ipaddress.ip_network(part, strict=False)
            if net.version != version:
                raise ValueError("Enter each network with the others of its address family")
            found.append(net)
    if len(found) > 32:
        raise ValueError("Name at most 32 networks")
    return found


def sessions_allowed(row):
    count = row.get("max-sessions", 1)
    if not 1 <= count <= MAX_SESSIONS:
        raise ValueError(f"Use 1 to {MAX_SESSIONS} sessions")
    return count


def rules(nets, count, first=PORT):
    """A table of its own that lets only the named networks reach the test ports. Loopback is always allowed."""
    ports = f"{first}-{first + count - 1}"
    lines = [f"table inet {TABLE} {{ }}", f"flush table inet {TABLE}", f"table inet {TABLE} {{", " chain input {",
             "  type filter hook input priority -10; policy accept;", '  iifname "lo" accept']
    for version, word in ((4, "ip"), (6, "ip6")):
        allowed = ", ".join(str(net) for net in ipaddress.collapse_addresses(net for net in nets if net.version == version))
        if allowed:
            lines.append(f"  meta l4proto {{ tcp, udp }} th dport {ports} {word} saddr {{ {allowed} }} accept")
    return "\n".join([*lines, f"  meta l4proto {{ tcp, udp }} th dport {ports} drop", " }", "}", ""])


def guarded():
    return subprocess.run(["nft", "list", "chain", "inet", TABLE, "input"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          env=ENV).returncode == 0


class Listener:
    """One iperf3 server. It is started again whenever it ends."""

    def __init__(self, port):
        self.port, self.session, self.active = port, None, True
        self.proc = None
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def close(self):
        self.active = False
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
        self.thread.join(3)

    def _serve(self):
        while self.active:
            self.proc = subprocess.Popen(["iperf3", "-s", "-p", str(self.port), "-i", "1", "--json-stream", "--forceflush"],
                                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env=ENV)
            for line in self.proc.stdout:
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                self.heard(event.get("event"), event.get("data") or {})
            self.session = None
            self.proc.stdout.close()
            self.proc.wait()
            if self.active:
                time.sleep(1)

    def heard(self, event, data):
        if event == "start":
            peer, test = (data.get("connected") or [{}])[0], data.get("test_start") or {}
            self.session = {".id": f"*{self.port:X}", "address": peer.get("remote_host", "").removeprefix("::ffff:"),
                            "port": peer.get("remote_port", 0), "protocol": str(test.get("protocol", "tcp")).lower(),
                            # The direction is the one this router works in.
                            "direction": "both" if test.get("bidir") else "send" if test.get("reverse") else "receive",
                            "user": "", "time": int(time.time()), "status": "active", "pid": self.proc.pid, "tx-bytes": 0, "rx-bytes": 0,
                            "connections": len(data.get("connected") or [1]), "rates": {}}
            if self.session["protocol"] == "udp":
                self.session["packet-size"] = int(test.get("blksize", 0)) + (48 if ":" in self.session["address"] else 28)
        elif event == "interval" and self.session:
            for key in ("sum", "sum_bidir_reverse"):
                part = data.get(key)
                if not part:
                    continue
                way = "tx" if part.get("sender") else "rx"
                self.session[way + "-bytes"] += part.get("bytes", 0)
                # The last ten seconds, and how many there were in all.
                rates = self.session["rates"].setdefault(way, {"last": [], "count": 0})
                rates.update(last=[*rates["last"], int(part.get("bits_per_second", 0))][-10:], count=rates["count"] + 1)
                if "lost_packets" in part:
                    self.session["lost-packets"] = self.session.get("lost-packets", 0) + part["lost_packets"]
        elif event in ("end", "error"):
            self.session = None


def _available():
    found = re.search(r"MemAvailable:\s+(\d+)", Path("/proc/meminfo").read_text())
    return int(found[1]) if found else 0


def follow(listeners, first, most):
    """Keeps a few servers free, up to the allowed sessions and as long as there is memory. The lowest ports come first."""
    free = sum(item.session is None for item in listeners)
    while free < SPARE and len(listeners) < most and (not listeners or _available() > ROOM):
        listeners.append(Listener(first + len(listeners)))
        free += 1
    while free > 2 * SPARE and listeners[-1].session is None:
        listeners.pop().close()
        free -= 1


def _speeds(row):
    """The rates of a session in bits per second: now, of the last ten seconds and of all of them."""
    found = {}
    for way, rates in row.get("rates", {}).items():
        last = rates["last"]
        found.update({f"{way}-current": last[-1], f"{way}-10-second-average": sum(last) // len(last),
                      f"{way}-total-average": row[f"{way}-bytes"] * 8 // rates["count"]})
    return found


def sessions():
    """The tests that run against this router now."""
    try:
        state = json.loads(storage._read(STATE))
    except (OSError, ValueError):
        return []
    if time.time() - state.get("at", 0) > 5:
        return []
    return [{**{key: value for key, value in row.items() if key not in ("pid", "rates")}, **_speeds(row), "bytes": row["tx-bytes"] + row["rx-bytes"],
             "duration": f"{max(0, int(time.time()) - row['time'])}s"} for row in state["sessions"]]


def end(ident):
    """Stop one running test. Its server process starts again at once."""
    state = json.loads(storage._read(STATE))
    row = next((row for row in state["sessions"] if row[".id"] == ident), None)
    if row is None:
        raise ValueError("This session has ended")
    try:
        if Path("/proc", str(row["pid"]), "comm").read_text().strip() == "iperf3":
            os.kill(row["pid"], signal.SIGKILL)
    except OSError:
        pass


def serve(row):
    """Start the server process when the settings ask for it. A running one follows the settings by itself."""
    if row["enabled"] and not row["peer-id"]:
        provider.worker(__file__, "speed-server")


def _forsaken(proc=Path("/proc")):
    """The servers of a worker that was killed. They keep the ports, and nobody hears what they say."""
    for entry in proc.glob("[0-9]*"):
        try:
            words = (entry / "cmdline").read_bytes().split(b"\0")
            if words[:3] == [b"iperf3", b"-s", b"-p"] and b"--json-stream" in words \
                    and (entry / "stat").read_text().rsplit(")", 1)[1].split()[1] == "1":
                yield int(entry.name)
        except (OSError, IndexError):
            continue


def _worker():
    from openros_link_measure import DB
    listeners, applied = [], None
    for pid in _forsaken():
        with suppress(OSError):
            os.kill(pid, signal.SIGKILL)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        while True:
            try:
                row = DB.load()[SERVER][0]
            except (OSError, ValueError):
                row = {"enabled": False, "peer-id": ""}
            wanted = (networks(row), sessions_allowed(row), row.get("port", PORT)) if row["enabled"] and not row["peer-id"] else None
            if wanted != applied or wanted and not guarded():
                # The filter comes first, so that no port is ever open to everyone.
                for listener in listeners:
                    listener.close()
                listeners, applied = [], None
                if wanted is None:
                    return
                done = subprocess.run(["nft", "-f", "-"], input=rules(*wanted), text=True, stderr=subprocess.DEVNULL, env=ENV)
                if done.returncode == 0:
                    applied = wanted
            if applied:
                follow(listeners, wanted[2], wanted[1])
            storage._write(STATE, json.dumps({"at": time.time(), "sessions": [
                item.session for item in listeners if item.session]}).encode())
            time.sleep(1)
    finally:
        for listener in listeners:
            listener.close()
        subprocess.run(["nft", "delete", "table", "inet", TABLE], stderr=subprocess.DEVNULL, env=ENV)
        STATE.unlink(missing_ok=True)


def listening(port=PORT):
    return bool(re.search(rf":{int(port)}\s", subprocess.run(["ss", "-Hltn"], capture_output=True, text=True, env=ENV).stdout))


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit("Expected --worker")
    _worker()
