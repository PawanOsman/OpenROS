# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Which stations a wireless network lets in, and what it allows them.

hostapd decides by address when a station connects. What an address does not tell, such as the strength of the
signal, is checked here every second for the stations that are connected.
"""
import re
import time

from openros_firewall_rules import seconds
from openros_script import ScriptError, safe_match

DAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")
# Rules that hold only for some stations of a network, or some of the time.
CONDITIONS = {"signal-range", "allow-signal-out-of-range", "time", "ssid-regexp"}
LIMITS = ("ap-tx-limit", "client-tx-limit")
ACTIONS = ("accept", "reject", "query-radius")
BLOCK = 10


def signal_range(value):
    match = re.fullmatch(r"(-?\d{1,3})\.\.(-?\d{1,3})", value) if isinstance(value, str) else None
    if not match or not -120 <= int(match[1]) <= int(match[2]) <= 120:
        raise ValueError("Write a signal range as -75..120, in dBm")
    return int(match[1]), int(match[2])


def grace(value):
    """How long a station may be out of its signal range. None is for ever."""
    if value == "always":
        return None
    try:
        limit = seconds(value)
    except ValueError:
        limit = -1
    if not 0 <= limit <= 86400:
        raise ValueError("Give the time a signal may be out of range, up to a day, or always")
    return limit


def hours(value):
    """8h-17h,mon,tue as the first second, the last second and the days."""
    span, *days = value.split(",") if isinstance(value, str) else ("",)
    first, dash, last = span.partition("-")
    try:
        limits = seconds(first), seconds(last)
    except ValueError:
        limits = -1, -1
    if not dash or not 0 <= limits[0] <= limits[1] <= 86400 or set(days) - set(DAYS) or len(days) != len(set(days)):
        raise ValueError("Write the time of a rule as 8h-17h,mon,tue")
    return *limits, {DAYS.index(day) for day in days or DAYS}


def validate(rule):
    """The parts of a rule that go beyond an address and an action."""
    if rule.get("action") not in ACTIONS:
        raise ValueError("Use accept, reject or query-radius for a WiFi access rule")
    if rule["action"] == "query-radius" and (rule.get("mac-address") or "signal-range" in rule):
        raise ValueError("The RADIUS server decides about all stations that no rule before it names. "
                         "Use query-radius without a MAC address or signal range")
    if "signal-range" in rule:
        signal_range(rule["signal-range"])
    if "allow-signal-out-of-range" in rule:
        if "signal-range" not in rule:
            raise ValueError("Set a signal range before the time a signal may be out of it")
        grace(rule["allow-signal-out-of-range"])
    if "time" in rule:
        hours(rule["time"])
    if "ssid-regexp" in rule:
        pattern = rule["ssid-regexp"]
        try:
            if not isinstance(pattern, str) or len(pattern) > 128:
                raise ScriptError("too long")
            safe_match("", pattern)
        except ScriptError:
            raise ValueError("Invalid expression for the network name") from None
    if "passphrase" in rule:
        if not isinstance(rule["passphrase"], str) or not re.fullmatch(r"[ -~]{12,63}", rule["passphrase"]):
            raise ValueError("A passphrase of 12–63 printable ASCII characters is required")
        if "signal-range" in rule or "time" in rule or rule["action"] == "reject":
            raise ValueError("A passphrase belongs to a rule that accepts stations at any time and with any signal")
    for key in LIMITS:
        if key in rule and (type(rule[key]) is not int or not 8000 <= rule[key] <= 10 ** 10):
            raise ValueError(f"Give {key} in bits per second, from 8000")
    if "forwarding" in rule and CONDITIONS & rule.keys() - {"ssid-regexp"}:
        raise ValueError("Client isolation is set for a whole network. Use a rule without a time or signal range")


# ---- which rule ----
def covers(rule, mac):
    """Whether a rule is about an address. None stands for a station no rule names."""
    own = rule.get("mac-address")
    if not own or mac is None:
        return not own
    mask = int(rule.get("mac-address-mask", "ff:ff:ff:ff:ff:ff").replace(":", ""), 16)
    return not (int(own.replace(":", ""), 16) ^ int(mac.replace(":", ""), 16)) & mask


def applicable(rules, name, ssid, now=None):
    """The rules for one network at this time, in order."""
    now = time.localtime() if now is None else now
    clock, day = now.tm_hour * 3600 + now.tm_min * 60 + now.tm_sec, (now.tm_wday + 1) % 7
    result = []
    for rule in rules:
        if rule.get("disabled") or rule["interface"] not in ("all", name):
            continue
        if "time" in rule:
            first, last, days = hours(rule["time"])
            if not first <= clock < last or day not in days:
                continue
        if "ssid-regexp" not in rule or safe_match(ssid, rule["ssid-regexp"]):
            result.append(rule)
    return result


def in_force(rules, mac, signal=None):
    """The rule for a station. Without a signal, only rules that do not ask for one count."""
    for rule in rules:
        if covers(rule, mac):
            if "signal-range" not in rule:
                return rule
            low, high = signal_range(rule["signal-range"])
            if signal is not None and low <= signal <= high:
                return rule
    return None


def outcome(rules, mac):
    """What a station gets before its signal is known. It is let in when one of the rules may accept it."""
    for rule in rules:
        if covers(rule, mac):
            if "signal-range" not in rule:
                return rule["action"]
            if rule["action"] == "accept":
                return "accept"
    return "accept"


def admission(rules, addresses):
    """The answer for unknown stations, and the addresses that are accepted or rejected unlike them."""
    default, accepted, denied = outcome(rules, None), [], []
    for mac in sorted({mac for rule in rules if rule.get("mac-address") for mac in addresses(rule)}):
        answer = outcome(rules, mac)
        if answer != default:
            (accepted if answer == "accept" else denied).append(mac)
    return default, accepted, denied


def keys(rules, addresses):
    """The passphrases of single stations, and the one that replaces that of the network."""
    own, common = {}, None
    for mac in sorted({mac for rule in rules if rule.get("mac-address") for mac in addresses(rule)}):
        rule = in_force(rules, mac)
        if rule and rule.get("passphrase"):
            own[mac] = rule["passphrase"]
    rule = in_force(rules, None)
    return own, rule.get("passphrase") if rule else None


# ---- while they are connected ----
class Watch:
    """What is known about the stations of one network between two looks."""

    def __init__(self):
        self.rules, self.known, self.blocked = None, {}, {}

    def look(self, rules, stations, now):
        """stations: {address: signal}. Returns the ones to disconnect, to keep out and to let in again."""
        if rules != self.rules:
            self.rules, self.known = rules, {}
        end, stop = [], []
        for mac in self.known.keys() - stations.keys():
            del self.known[mac]
        for mac, signal in stations.items():
            entry = self.known.get(mac)
            if entry is None:
                rule = in_force(rules, mac, signal)
                if rule and rule["action"] == "reject":
                    stop.append(mac)
                    self.blocked[mac] = now + BLOCK
                    continue
                self.known[mac] = entry = {"rule": rule, "out": None}
            rule = entry["rule"]
            if rule is None or "signal-range" not in rule:
                continue
            low, high = signal_range(rule["signal-range"])
            if signal is None or low <= signal <= high:
                entry["out"] = None
                continue
            entry["out"] = now if entry["out"] is None else entry["out"]
            limit = grace(rule.get("allow-signal-out-of-range", "10s"))
            if limit is not None and now - entry["out"] >= limit:
                end.append(mac)
        free = [mac for mac, until in self.blocked.items() if until <= now]
        for mac in free:
            del self.blocked[mac]
        return end, stop, free
