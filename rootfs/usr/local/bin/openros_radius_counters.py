# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What the RADIUS servers answered since the router started, or since somebody set the counters back.

PPP and the hotspot ask through openros_hotspot_radius, which counts here. For 802.1X hostapd asks, and has counters of its
own. They are added when somebody looks.
"""
from contextlib import contextmanager, suppress
import fcntl
import json
from pathlib import Path
import time

FILE = Path("/run/openros-radius-counters.json")
HOSTAPD = Path("/run/openros-wifi")
NAMES = ("requests", "accepts", "rejects", "resends", "timeouts", "bad-replies")
THEIRS = {"AccessRequests": "requests", "AccessAccepts": "accepts", "AccessRejects": "rejects", "AccessRetransmissions": "resends",
          "Timeouts": "timeouts", "MalformedAccessResponses": "bad-replies", "BadAuthenticators": "bad-replies",
          "PendingRequests": "pending", "RoundTripTime": "rtt"}


@contextmanager
def _kept():
    with FILE.open("a+") as file:
        fcntl.flock(file, fcntl.LOCK_EX)
        file.seek(0)
        try:
            data = json.load(file)
        except ValueError:
            data = {}
        yield data
        file.seek(0)
        file.truncate()
        json.dump(data, file)


class Asked:
    """One request to a server, and what became of it. A counter that cannot be written stops nobody's sign-in."""

    def __init__(self, server, patience):
        self.server, self.patience, self.found = server, patience, dict.fromkeys(NAMES, 0)

    def __enter__(self):
        self.began = time.monotonic()
        self.until = self.began + self.patience
        self.found["requests"] = 1
        with suppress(OSError), _kept() as data:
            data.setdefault(self.server, {}).setdefault("open", []).append(self.until)
        return self

    def answered(self, code):
        self.found["rejects" if code == 3 else "accepts"] = 1
        self.rtt = round((time.monotonic() - self.began) * 1000)

    def __exit__(self, *_):
        if not self.found["accepts"] + self.found["rejects"]:
            self.found["timeouts"] = 1
        with suppress(OSError), _kept() as data:
            row = data.setdefault(self.server, {})
            row["open"] = [until for until in row.get("open", ()) if until != self.until]
            for name, count in self.found.items():
                row[name] = row.get(name, 0) + count
            row["rtt"] = getattr(self, "rtt", row.get("rtt", 0))


def _control(place):
    from openros_wifi_ports import _control as ask
    return ask(place.parent.parent, place.name, "MIB")


def hostapd():
    """{address and port of a server: what the programs that ask for 802.1X counted}"""
    found = {}
    for place in HOSTAPD.glob("**/ctrl/*"):
        row = {}
        with suppress(OSError, ValueError):
            for line in _control(place):
                key, _, value = line.partition("=")
                if key == "radiusAuthServerAddress":
                    row = {"address": value}
                elif key == "radiusAuthClientServerPortNumber" and row:
                    row = found.setdefault(f"{row['address']} {value}", {})
                elif (name := THEIRS.get(key.removeprefix("radiusAuthClient"))) and value.isdecimal():
                    # Their time is in hundredths of a second.
                    row[name] = int(value) * 10 if name == "rtt" else row.get(name, 0) + int(value)
    return found


def read(server, address, port, theirs=None):
    """The counters of one server, the time of its last answer in milliseconds and the requests on their way."""
    with _kept() as data:
        ours = data.get(server, {})
        zero = data.get("zero", {}).get(f"{address} {port}", {})
    seen = (hostapd() if theirs is None else theirs).get(f"{address} {port}", {})
    if any(seen.get(name, 0) < count for name, count in zero.items()):
        zero = {}  # hostapd started again and counts from the beginning.
    result = {name: ours.get(name, 0) + seen.get(name, 0) - zero.get(name, 0) for name in NAMES}
    waiting = sum(until > time.monotonic() for until in ours.get("open", ()))
    return {"pending": waiting + seen.get("pending", 0), **result, "rtt": ours.get("rtt", 0) or bool(result["requests"]) * seen.get("rtt", 0)}


def reset():
    seen = hostapd()
    with _kept() as data:
        waiting = {server: {"open": row["open"]} for server, row in data.items() if server != "zero" and row.get("open")}
        data.clear()
        data.update(waiting, zero={server: {name: row.get(name, 0) for name in NAMES} for server, row in seen.items()})
