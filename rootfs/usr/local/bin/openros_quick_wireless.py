# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Quick Set for a router with radios: an access point for a home, and a client of somebody else's access point.

The wired half of these forms is the one of openros_quick_ethernet. The radio is changed after it, and all of it goes
back when a step fails.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from pathlib import Path
import threading
import time

import openros_quick_ethernet as quick
from openros_quick_ethernet import _do, _on, _rows

BASE, FILTER = "interface/wifi", "interface/bridge/filter"
GUEST_NOTE = "Quick Set: guest network"
SHARED = "wpa2-psk,wpa3-psk"
# Channels that do not overlap, and need no waiting for radar.
CHOICE = {"2ghz": (2412, 2437, 2462), "5ghz": (5180, 5745, 5220, 5785)}
SERVICES = {
    "upnp": ("ip/upnp", lambda rows: _on(rows[0]["enabled"]), "Turn UPnP on or off under IP, UPnP, where its interfaces are chosen"),
    "discovery": ("ip/neighbor/discovery-settings", lambda rows: rows[0]["discovery-interface-list"] != "none",
                  "Choose the interfaces for discovery under IP, Neighbors"),
    "firewall": ("ip/firewall/filter", lambda rows: any(row.get("chain") == "input" and row.get("action") in ("drop", "reject")
                                                        and not _on(row.get("disabled")) for row in rows),
                 "Set up the firewall of the router under IP, Firewall"),
}
OWN = {"ssid", "ssid-5", "country", "passphrase", "guest-ssid", "guest-passphrase"}


# ---- reading ----
def _access_points(now):
    return [row for row in now["radios"] if not row.get("master-interface") and row.get("mode") != "station"]


def _heard(row):
    """The bands of a radio and the channels it may use as an access point now."""
    channels = [part.partition("/") for part in str(row.get("current-channels", "")).split(",") if part]
    return {"bands": str(row.get("bands", "")).split(","), "channels": [int(number) for number, _, flags in channels if not flags]}


def _abilities():
    return {row["interface"]: _heard(row) for row in _rows(BASE + "/radio")}


def pair(rows, able):
    """The radios for 2.4 and 5 GHz, or None. A radio that can do both takes what the other one cannot."""
    choices = [(low["name"], high["name"]) for low in rows for high in rows
               if low is not high and "2ghz" in able[low["name"]]["bands"] and "5ghz" in able[high["name"]]["bands"]]
    return min(choices, key=lambda names: sum(len(able[name]["bands"]) - 1 for name in names), default=None) if choices else None


def _chosen(now, mode):
    """The rows of the radios a form is about."""
    named = {row["name"]: row for row in now["radios"]}
    if mode == "cpe":
        main = [row for row in now["radios"] if not row.get("master-interface")]
        order = sorted(main, key=lambda row: (row.get("mode") != "station", bool(row.get("ssid")), main.index(row)))
        if not order:
            raise ValueError("Quick Set needs a radio for this mode")
        return order[:1]
    rows = _access_points(now)
    if mode == "dual":
        names = pair(rows, _abilities())
        if not names:
            raise ValueError("This mode needs one radio for 2.4 GHz and another one for 5 GHz")
        return [named[name] for name in names]
    if not rows:
        raise ValueError("Every radio of this router is a client of another access point")
    # The radio that is in use, or else the first one.
    return sorted(rows, key=lambda row: (not row.get("ssid"), rows.index(row)))[:1]


def _state(mode):
    now = quick._state()
    chosen = _chosen(now, mode)
    if mode == "cpe":
        radio = chosen[0]
        now.update(uplink=radio["name"], ports=[radio["name"], *now["ports"]],
                   links=[{"name": radio["name"], "mac-address": radio["mac-address"]}, *now["links"]])
    return now, chosen


def _bridge(now):
    """The bridge of the local network, or None while there is none."""
    wan = quick._uplink(now)
    lan = quick._master(now, wan) or quick._lan(now, wan)
    return None if lan in now["ports"] or any(row["name"] == lan for row in now["radios"]) else lan


def _guest(now, radio):
    """The guest network of a radio: one that a rule keeps away from the local network."""
    kept = {row.get("in-interface") for row in now["rules"] if row.get("chain") == "forward" and row.get("action") == "drop"
            and not _on(row.get("disabled"))}
    return next((row for row in now["radios"] if row.get("master-interface") == radio["name"] and row["name"] in kept), None)


def _services():
    def ask(menu, find):
        try:
            return "yes" if find(_rows(menu)) else "no"
        except (ValueError, LookupError):
            return "no"
    with ThreadPoolExecutor(len(SERVICES)) as pool:
        asked = {key: pool.submit(copy_context().run, ask, menu, find) for key, (menu, find, _) in SERVICES.items()}
        return {key: reply.result() for key, reply in asked.items()}


def _describe(now, chosen, mode):
    row = quick.describe(now)
    first, last = chosen[0], chosen[-1]
    row["wlan-mac"] = first["mac-address"]
    if mode == "cpe":
        station = first.get("mode") == "station"
        row.update({"cpe": "1" if station and not _on(first.get("disabled")) else "0", "ssid": first.get("ssid", "") if station else ""})
        return row
    now["rules"] = _rows(FILTER)
    guest, lan = _guest(now, first), _bridge(now)
    used = [one for one in chosen if one.get("ssid") and not _on(one.get("disabled"))]
    row.update({"ssid": first.get("ssid", "") if first in used else "", "country": first.get("country", ""),
                "secured": "yes" if _on(first.get("has-passphrase")) and first in used else "no",
                "guest-ssid": guest["ssid"] if guest else "", "guest-secured": "yes" if guest and _on(guest.get("has-passphrase")) else "no",
                "wireless": "yes" if lan and all(one.get("bridge") == lan for one in chosen) else "no"})
    if mode == "dual":
        row["ssid-5"] = last.get("ssid", "") if last in used else ""
    return row


def read(mode):
    now, chosen = _state(mode)
    row = _describe(now, chosen, mode)
    row.update(link(chosen[0]) if mode == "cpe" else _services())
    return row


def link(radio):
    """What the connection of a client is like now."""
    if radio.get("mode") != "station" or _on(radio.get("disabled")):
        return {}
    peer = next((row for row in _rows(BASE + "/registration-table") if row.get("interface") == radio["name"]), None)
    if peer is None or str(peer.get("authorized", "yes")) != "yes":
        return {"link": "searching for network", "link-ssid": radio.get("ssid", "")}
    level = str(peer.get("signal", "")).split(" ")[0]
    return {"link": "connected to ess", "link-ssid": radio.get("ssid", ""), "link-mac": peer["mac-address"],
            "link-signal": level or None, "link-protocol": "802.11"}


# ---- changing ----
class _Radio:
    """The steps on the radios. Rules that keep guests apart belong to another file, so they have an undo of their own."""

    def __init__(self, now, lan):
        self.now, self.lan, self.undo = now, lan, []

    def put(self, row, wanted):
        """Set what is different on one interface."""
        values = {key: value for key, value in wanted.items() if key == "passphrase" or str(row.get(key, "")).lower() != str(value).lower()}
        if values:
            _do(BASE + "/set", id_=row[".id"], **values)

    def channel(self, row, band, country):
        """The quietest of the usual channels, for a radio that has none in this band yet."""
        if str(row.get("frequency", "")) and (int(row["frequency"]) < 4900) == (band == "2ghz"):
            return {}
        import openros_wifi as wifi
        if country:
            # The channels that are allowed depend on it.
            wifi._country(country, row["name"])
        able = _abilities()[row["name"]]
        free = [number for number in CHOICE[band] if number in able["channels"]]
        if not free:
            raise ValueError("Choose the country first. Without one a radio may not open a network on 5 GHz" if band == "5ghz" and not country
                             else "This radio may not open a network on any usual channel of this band")
        heard = [int(one["frequency"]) for one in _survey(row["name"]) if str(one["frequency"]).isdecimal()]
        best = min(free, key=lambda number: (sum(abs(one - number) < (25 if band == "2ghz" else 80) for one in heard), free.index(number)))
        wide = band == "5ghz" and "vht" in self.hardware(row)
        return {"frequency": best, "band": band + ("-ac" if wide else "-n"), "channel-width": "80mhz" if wide else "20mhz",
                "secondary-frequency": ""}

    def hardware(self, row):
        return next((str(one.get("hw-caps", "")).split(",") for one in _rows(BASE + "/radio") if one["interface"] == row["name"]), [])

    def secured(self, attrs, key, row):
        """The settings of a password. An empty one opens the network, and none leaves it as it is."""
        if key not in attrs:
            return {}
        if not attrs[key]:
            return {"security": "", "passphrase": "", "authentication-types": "", "management-protection": ""}
        known = str(row.get("authentication-types", ""))
        return {"passphrase": attrs[key], **({} if "psk" in known else {"authentication-types": SHARED})}

    def access_point(self, row, band, ssid, attrs, country):
        if not ssid:
            self.put(row, {"disabled": "yes"})
            return
        self.put(row, {**self.channel(row, band, country), **({"country": country} if "country" in attrs else {}), "ssid": ssid, "bridge": self.lan,
                       **self.secured(attrs, "passphrase", row), "disabled": "no"})

    def rule(self, **values):
        made = _do(FILTER + "/add", chain="forward", action="drop", comment=GUEST_NOTE, **values)
        self.undo.append(lambda: _do(FILTER + "/remove", id_=made[".id"]))

    def unrule(self, name):
        for row in self.now["rules"]:
            if row.get("chain") == "forward" and row.get("action") == "drop" and name in (row.get("in-interface"), row.get("out-interface")):
                _do(FILTER + "/remove", id_=row[".id"])
                self.undo.append(lambda row=row: _do(FILTER + "/add", chain="forward", action="drop", comment=row.get("comment", ""), **{
                    key.replace("-", "_"): row[key] for key in ("in-interface", "out-interface") if row.get(key)}))

    def guest(self, radio, ssid, attrs):
        there = _guest(self.now, radio)
        if not ssid:
            if there:
                self.unrule(there["name"])
                _do(BASE + "/remove", id_=there[".id"])
            return
        wanted = {"ssid": ssid, "bridge": self.lan, "client-isolation": "yes", "disabled": "no", **self.secured(attrs, "guest-passphrase", there or {})}
        if there:
            self.put(there, wanted)
            return
        name = quick._free("guest", {"guest", *(row["name"] for row in _rows("interface"))})
        # The rules come first, so guests are never in the local network, not even for a moment.
        self.rule(in_interface=name)
        self.rule(out_interface=name)
        _do(BASE + "/add", name=name, master_interface=radio["name"], comment=GUEST_NOTE, **{key: value for key, value in wanted.items() if value != ""})

    def back(self):
        for step in reversed(self.undo):
            step()


def _survey(name):
    """The networks around a radio. One that is off goes on for this. Nothing is heard on one that is busy."""
    from openros_network import command
    import openros_wireless_status as status
    until, off = time.monotonic() + 15, not int(Path(f"/sys/class/net/{name}/flags").read_text(), 16) & 1
    try:
        if off:
            command("ip", "link", "set", "dev", name, "up")
        return list({row["address"]: row for rows in status.survey(name, lambda: time.monotonic() > until) for row in rows}.values())
    except (ValueError, OSError):
        return []
    finally:
        if off:
            command("ip", "link", "set", "dev", name, "down")


def _check(old, attrs, mode):
    for key, (_, _, text) in SERVICES.items():
        if _on(attrs.pop(key, old.get(key))) != _on(old.get(key)):
            raise ValueError(text)
    for key in ("ssid", "ssid-5", "guest-ssid"):
        if len(attrs.get(key, "").encode()) > 32:
            raise ValueError("A network name has up to 32 bytes")
    if mode == "cpe":
        if attrs.get("mode", "router") != "router":
            raise ValueError("A client of an access point cannot join its network to a bridge here. Use Router")
        if attrs.keys() & OWN:
            raise ValueError("Use Connect to choose the network")
        return
    wanted = {**old, **attrs}
    if not wanted["ssid"] and not wanted.get("ssid-5"):
        raise ValueError("Enter a network name")
    if wanted["guest-ssid"] and not wanted["ssid"]:
        raise ValueError("A guest network needs the network of the radio itself")
    for key, name, there in (("passphrase", "ssid", "secured"), ("guest-passphrase", "guest-ssid", "guest-secured")):
        if attrs.get(key) and not 8 <= len(attrs[key]) <= 63:
            raise ValueError("A WiFi password has 8 to 63 characters")
        if attrs.get(key) and not wanted[name]:
            raise ValueError("Enter the name of the network for this password")


def change(mode, attrs):
    import openros_wifi as wifi
    now, chosen = _state(mode)
    old = _describe(now, chosen, mode)
    if mode != "cpe":
        old.update(_services())
    attrs = {key: value for key, value in attrs.items() if key in ("passphrase", "guest-passphrase") or old.get(key, "") != value}
    for key, there in ("passphrase", "secured"), ("guest-passphrase", "guest-secured"):
        if attrs.get(key) == "" and old.get(there) != "yes":
            del attrs[key]
    _check(old, attrs, mode)
    mine = {key: attrs.pop(key) for key in OWN & attrs.keys()}
    if mode == "cpe":
        quick.change(attrs, now)
        return
    if old["wireless"] == "no":
        attrs["wireless"] = "yes"
    if not attrs and not mine:
        return

    def radios(lan):
        with quick._writing():
            fresh, rows = _state(mode)
            fresh["rules"] = _rows(FILTER)
            work, want = _Radio(fresh, lan), {**old, **mine}
            bands = ("2ghz", "5ghz")
            if mode == "home" and (int(rows[0].get("frequency") or 0) > 4900 or "2ghz" not in _abilities()[rows[0]["name"]]["bands"]):
                bands = ("5ghz",)
            try:
                for row, band, key in zip(rows, bands, ("ssid", "ssid-5")):
                    work.access_point(row, band, want[key], mine, want["country"])
                fresh["radios"] = _rows(BASE)
                for row, key in zip(rows, ("ssid", "ssid-5")):
                    if {"guest-ssid", "guest-passphrase"} & mine.keys() or "wireless" in attrs and want["guest-ssid"]:
                        work.guest(row, want["guest-ssid"] if want[key] else "", mine)
            except BaseException:
                work.back()
                raise
    with wifi.undoing():
        quick.change(attrs, now, radios)


# ---- a client of an access point ----
def connect(ssid, password, private):
    import openros_wifi as wifi
    if not ssid:
        raise ValueError("Enter the name of the network")
    if private and not password:
        raise ValueError("Enter the password of the network")
    radio = _state("cpe")[1][0]
    values = {"mode": "station", "ssid": ssid, "bridge": "", "configuration": "", "security": "", "passphrase": password or "",
              "authentication-types": SHARED if password else "", "disabled": "no"}
    with quick._writing(), wifi.undoing():
        _do(BASE + "/set", id_=radio[".id"], **values)


def disconnect():
    radio = _state("cpe")[1][0]
    if radio.get("mode") != "station" or _on(radio.get("disabled")):
        raise ValueError("The radio is not connected to a network")
    with quick._writing():
        _do(BASE + "/disable", id_=radio[".id"])


class _Around:
    """The networks around the radio of a client. The list is asked for all the time, and a scan takes some seconds."""

    def __init__(self):
        self.lock, self.rows, self.since, self.busy = threading.Lock(), [], 0, False

    def look(self, name):
        rows = []
        try:
            rows = _survey(name)
        finally:
            with self.lock:
                self.rows, self.since, self.busy = rows, time.monotonic(), False

    def read(self):
        rows = [row for row in _rows(BASE) if not row.get("master-interface")]
        if not rows:
            return []
        radio = _chosen({"radios": rows}, "cpe")[0]
        with self.lock:
            # A radio in service stays on its channel.
            if not self.busy and time.monotonic() - self.since > 10 and _on(radio.get("disabled")):
                self.busy = True
                threading.Thread(target=copy_context().run, args=(self.look, radio["name"]), daemon=True).start()
            return self.rows


AROUND = _Around()


def modes():
    """{form: its radios are there}"""
    from openros_ports import radios
    if not radios():
        return []
    try:
        rows = _rows(BASE)
        points = _access_points({"radios": rows})
        able = _abilities() if len(points) > 1 else {}
    except (ValueError, OSError):
        return []
    return ["cpe", *(["home"] if points else []), *(["dual"] if able and pair(points, able) else [])]
