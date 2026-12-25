# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Rate limits of single stations: tc drops what exceeds them at the edge of the wireless interface."""
import json
import re
import subprocess
from contextlib import contextmanager

from openros_network import atomic

PREFERENCE = "30100"
HOOKS = (("egress", "dst_mac"), ("ingress", "src_mac"))
IFNAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")


def _tc(*args):
    done = subprocess.run(["tc", *map(str, args)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
    return not done.returncode


@contextmanager
def closed(name):
    """Let no frame through an interface while its place in a bridge is not settled."""
    own = _tc("qdisc", "add", "dev", name, "clsact")
    try:
        if not all([_tc("filter", "add", "dev", name, hook, "protocol", "all", "pref", "1", "matchall", "action", "drop")
                    for hook in ("ingress", "egress")]):
            raise ValueError("The kernel cannot keep the interface closed while its VLAN is set up")
        yield
    finally:
        for hook in ("ingress", "egress"):
            _tc("filter", "del", "dev", name, hook, "pref", "1")
        if own:
            _tc("qdisc", "del", "dev", name, "clsact")


def _state(directory):
    try:
        return json.loads((directory / "limits").read_text())
    except FileNotFoundError:
        return {}


def rule(name, hook, key, address, number, rate):
    """One policer. The burst is what the rate carries in 200 ms, and two segments of TCP at least, which the kernel cuts later."""
    return ("filter", "replace", "dev", name, hook, "pref", PREFERENCE, "handle", number, "protocol", "all",
            "flower", key, address, "action", "police", "rate", f"{rate}bit", "burst", max(131072, rate // 40),
            "mtu", 65536, "conform-exceed", "drop/continue")


def apply(name, directory, wanted):
    """wanted: {address: (bits per second to the station, from the station)}, None for no limit."""
    state = _state(directory)
    if not state and not wanted:
        return
    if not IFNAME.fullmatch(name) or any(not MAC.fullmatch(address) for address in wanted):
        raise ValueError("Invalid station limit")
    state = state or {"dev": name, "own": _tc("qdisc", "add", "dev", name, "clsact"), "stations": {}}
    stations = state["stations"]
    if {address: list(rates) for address, rates in wanted.items()} == {a: s["rates"] for a, s in stations.items()}:
        return
    for address in list(stations):
        if address not in wanted or stations[address]["rates"] != list(wanted[address]):
            number = stations.pop(address)["number"]
            for hook, _ in HOOKS:
                _tc("filter", "del", "dev", name, hook, "pref", PREFERENCE, "handle", number, "protocol", "all", "flower")
    failed = False
    for address, rates in wanted.items():
        if address in stations:
            continue
        number = min(set(range(1, len(stations) + 2)) - {s["number"] for s in stations.values()})
        stations[address] = {"rates": list(rates), "number": number}
        for (hook, key), rate in zip(HOOKS, rates):
            if rate:
                failed |= not _tc(*rule(name, hook, key, address, number, rate))
    if wanted:
        atomic(directory / "limits", json.dumps(state))
    else:
        release(directory)
    if failed:
        raise ValueError("The kernel did not take a station limit")


def release(directory):
    state = _state(directory)
    if not state:
        return
    if state["own"]:
        _tc("qdisc", "del", "dev", state["dev"], "clsact")
    else:
        for hook, _ in HOOKS:
            _tc("filter", "del", "dev", state["dev"], hook, "pref", PREFERENCE)
    (directory / "limits").unlink(missing_ok=True)
