#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Names of the Ethernet ports, ether1, ether2 and so on, and of the radios, wifi1, wifi2, as on the reference.

The kernel numbers ports from eth0 in the order it finds them, and radios from wlan0. They get their names early at
boot, before anything uses them. A port keeps its name when another card is added, because the store remembers where
each port sits. Configurations saved before this naming are brought in step when the data volume is opened."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

NET = Path("/sys/class/net")
STORE = Path("/etc/openros/ports.json")
SAVED = "openros/ports.json"
KERNEL = re.compile(r"eth(\d{1,3})|en[opsx]\w+")
# What the store calls the naming of each kind, what the kernel calls the first of them, and the names here.
KINDS = {"style": ("eth", "ether", KERNEL), "radios": ("wlan", "wifi", re.compile(r"wlan(\d{1,3})|wl[opsx]\w+"))}
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
# A port's old name standing on its own, also right after a line break written as \n in a JSON string.
WORD = re.compile(r"(?:(?<=\\[nrt])|(?<![\w.:/\\-]))(eth|wlan)(\d{1,3})(?![\w-])")
# The network name of an access point is a free text as well.
SECRET = re.compile(r"pass|secret|psk|token|private|key$|hash|salt|verifier|ssid", re.IGNORECASE)
TEXTS = re.compile(r"(?:frr|snmp|wireguard|dnsmasq\.d)/.+\.conf|openros/management\.conf")


def ports():
    """[(place, name)] of the physical Ethernet ports in kernel order. Radios and virtual devices are not ports."""
    found = []
    for item in NET.iterdir():
        try:
            if (not (item / "device").exists() or (item / "phy80211").exists() or (item / "wireless").exists()
                    or (item / "type").read_text().strip() != "1"):
                continue
            port = item / "dev_port"
            place = os.path.realpath(item / "device").removeprefix("/sys/devices/")
            place += "#" + (port.read_text().strip() if port.exists() else "0")
            index = int((item / "ifindex").read_text())
        except (OSError, ValueError):
            continue
        number = KERNEL.fullmatch(item.name)
        found.append((int(number[1]) if number and number[1] else 1000 + index, place, item.name))
    return [(place, name) for _, place, name in sorted(found)]


def radios():
    """[(place, name)] of the radios in the order of the kernel, by the first interface of each."""
    found, count = {}, {}
    for item in NET.iterdir():
        try:
            if not (item / "phy80211").exists() or not (item / "device").exists() or (item / "type").read_text().strip() != "1":
                continue
            row = (int((item / "phy80211/index").read_text()), int((item / "ifindex").read_text()),
                   os.path.realpath(item / "device").removeprefix("/sys/devices/"), item.name)
        except (OSError, ValueError):
            continue
        # The interfaces of further networks on a radio come after its own.
        found[row[0]] = min(row, found.get(row[0], row))
    result = []
    for _, _, place, name in sorted(found.values()):
        # One device can carry several radios.
        count[place] = count.get(place, -1) + 1
        result.append((f"{place}#{count[place]}", name))
    return result


def reserved(file, key):
    """Names of saved interfaces that are not made yet when the ports get theirs."""
    try:
        rows = json.loads((STORE.parent / file).read_text())[key]
        return set(rows) if isinstance(rows, dict) else {row["name"] for row in rows if "master" in row}
    except (OSError, ValueError, KeyError, TypeError):
        return set()


def assign(present, saved, taken=(), kind="style"):
    """The name of each port: the one it had, or else its place in the kernel's order, or the next free number.

    taken holds the first names of ports that a user has given another one."""
    names, (_, word, kernel) = {}, KINDS[kind]
    for place, name in present:
        kept = saved.get(place)
        if kept and NAME.fullmatch(kept) and kept not in names.values():
            names[place] = kept
        elif not kernel.fullmatch(name):
            # A port with a name of its own, given by a driver or an earlier run, keeps it.
            names[place] = name
    for place, name in present:
        if place not in names:
            number, used = kernel.fullmatch(name)[1], {*names.values(), *taken}
            first = [int(number) + 1] if number else []
            names[place] = next(f"{word}{n}" for n in (*first, *range(1, 1000)) if f"{word}{n}" not in used)
    return names


def load():
    try:
        data = json.loads(STORE.read_text())
        if isinstance(data, dict) and isinstance(data.get("ports"), dict):
            return data
    except (OSError, ValueError):
        pass
    return {"style": "ether", "radios": "wifi", "ports": {}}


def save(data):
    handle, temporary = tempfile.mkstemp(dir=STORE.parent)
    with os.fdopen(handle, "w") as file:
        json.dump(data, file, sort_keys=True)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())
    os.replace(temporary, STORE)


def moved(data, old, new):
    """The store after the interface called old got another name. It keeps what its number is made from, and the name that
    a port had first."""
    data = {**data, "ports": dict(data["ports"]), "first": dict(data.get("first", {})), "numbers": dict(data.get("numbers", {}))}
    number = data["numbers"].pop(old, old)
    data["numbers"].pop(new, None)
    if number != new:
        data["numbers"][new] = number
    for place, name in (*ports(), *radios()):
        if name == old:
            data["ports"][place] = new
            if data["first"].setdefault(place, old) == new:
                del data["first"][place]
    return {key: value for key, value in data.items() if value or key == "ports"}


def defaults():
    """{name: name the port had before anyone gave it another one}"""
    first = load().get("first", {})
    return {name: first.get(place, name) for place, name in (*ports(), *radios())}


def numbered():
    """A function that gives what the item number of an interface is made from. It stays when the name changes."""
    numbers = load().get("numbers", {})
    taken = set(numbers.values())
    return lambda name: numbers.get(name) or (name + "/" if name in taken else name)


def physical():
    """The hardware interfaces. The Ethernet ports come first and then the radios, in the order of the kernel, whatever
    they are called."""
    names = [name for _, name in (*ports(), *radios())]
    return names + sorted(item.name for item in NET.iterdir() if (item / "device").exists() and item.name not in names)


def boot():
    data, found = load(), {"style": ports(), "radios": radios()}
    present, names, stays = [*found["style"], *found["radios"]], {}, set()
    further = reserved("wifi.json", "interfaces")
    used = {*data.get("first", {}).values(), *reserved("network.json", "links"), *further}
    for kind, rows in found.items():
        # A store without a word about the radios is older than their names, and nothing brought its files in step.
        if data.get(kind, "ether" if kind == "style" else "kernel") == "kernel":
            fresh = {place: data["ports"].get(place, name) for place, name in rows}
            stays |= fresh.keys() - data["ports"].keys()
        else:
            others = {data["ports"].get(place) for place, _ in present} - {data["ports"].get(place) for place, _ in rows}
            fresh = assign(rows, data["ports"], used | others | set(names.values()), kind)
        names.update(fresh)
    now = dict(present)

    def give(place, name):
        subprocess.run(["ip", "link", "set", "dev", now[place], "name", name], check=True, timeout=10)
        now[place] = name

    for place, _ in present:
        name = names[place]
        if now[place] == name:
            continue
        holder = next((other for other in now if now[other] == name), None)
        if holder and names[holder] != name:
            # Another port got this name from the kernel, and its own comes in this loop.
            give(holder, "port" + str(1 + list(now).index(holder)))
        elif (NET / name).exists():
            print("OpenROS: the name", name, "is taken, the port stays", now[place], file=sys.stderr)
            names[place] = now[place]
            continue
        give(place, name)
    # A port that is not there today keeps its entry unless another port has its name now.
    kept = {place: name for place, name in data["ports"].items() if place not in names and name not in names.values()}
    fresh = {**data, "ports": {**kept, **{place: name for place, name in names.items() if place not in stays}}}
    if "renaming" in data:
        from openros_rename import finish
        finish(*data["renaming"])
        fresh = {key: value for key, value in fresh.items() if key != "renaming"}
    if fresh != data or not STORE.exists():
        save(fresh)
    if further:
        # Addresses and bridges can refer to the further networks of a radio, and they come next.
        from openros_wifi import make_virtual
        make_virtual()


# ---- saved configurations ----
def renamed(text, words):
    """words: {what the kernel calls the first port: the name here}"""
    return WORD.sub(lambda found: f"{words[found[1]]}{int(found[2]) + 1}" if found[1] in words else found[0], text)


def walk(value, words, key=""):
    if isinstance(value, dict):
        return {renamed(name, words): walk(item, words, name) for name, item in value.items()}
    if isinstance(value, list):
        return [walk(item, words, key) for item in value]
    return renamed(value, words) if isinstance(value, str) and not SECRET.search(key) else value


def settle(network):
    """Write down the values that an older configuration left out because they were the defaults then."""
    clients = network.setdefault("dhcp-clients", {})
    ports, first = set(network.get("dhcp") or ()), "eth0"
    used = {row[0] for row in network.get("addresses") or () if ":" not in row[1]}
    if not any(first in names for names in (used, *(network.get(key) or () for key in (
            "servers", "ports", "dhcp-client-removed")))):
        # It had a client of its own, without an entry.
        ports.add(first)
    for port in sorted(ports):
        clients[port] = {"use-peer-dns": False, "use-peer-ntp": False, "default-route-distance": 100, "dhcp-options": "",
                         **clients.get(port, {})}
    # Bridged frames went through the IP firewall unless it was turned off.
    network.setdefault("options", {}).setdefault("bridge/firewall", {}).setdefault("use-ip-firewall", "true")
    if "servers" not in network.setdefault("dns", {}) and not any(row.get("use-peer-dns") for row in clients.values()):
        network["dns"]["servers"] = ["1.1.1.1", "9.9.9.9"]


def taken(value, word):
    """Whether something in a saved configuration is already called ether1 or the like."""
    if isinstance(value, dict):
        return any(re.fullmatch(word + r"\d+", str(name)) or name == "name" and re.fullmatch(word + r"\d+", str(item))
                   or taken(item, word) for name, item in value.items())
    return isinstance(value, list) and any(taken(item, word) for item in value)


def migrate(files):
    """Bring the files of a data volume or a backup from before this naming in step. Others pass unchanged."""
    try:
        store = json.loads(files[SAVED]) if SAVED in files else {"ports": {}}
    except ValueError:
        return files
    # The radios got their names later than the ports.
    kinds = [kind for kind in KINDS if kind not in store and (kind == "radios" or SAVED not in files)]
    if not kinds:
        return files
    result, parsed = dict(files), {}
    for name, raw in files.items():
        if name.startswith("openros/") and name.endswith(".json") and name not in ("openros/winbox-users.json", SAVED):
            parsed[name] = json.loads(raw)
    if "style" in kinds and "openros/network.json" in parsed:
        settle(parsed["openros/network.json"])
        result["openros/network.json"] = (json.dumps(parsed["openros/network.json"]) + "\n").encode()
    words = {}
    for kind in kinds:
        old, new, _ = KINDS[kind]
        # Two things cannot share a name. This router keeps the names it has. A profile called wifi1 is no interface.
        busy = any(taken(data.get("interfaces") if kind == "radios" and name == "openros/wifi.json" else data, new)
                   for name, data in parsed.items())
        store[kind] = "kernel" if busy else new
        if not busy:
            words[old] = new
    for name, data in parsed.items():
        fresh = walk(data, words)
        if fresh != data:
            result[name] = (json.dumps(fresh) + "\n").encode()
    for name, raw in files.items():
        if TEXTS.fullmatch(name):
            try:
                fresh = renamed(raw.decode(), words).encode()
            except UnicodeDecodeError:
                continue
            del result[name]
            # The DHCP service names a file after its interface.
            result[re.sub(r"(?<=/dhcp-)(eth|wlan)\d+(?=\.conf$)", lambda found: renamed(found[0], words), name)] = fresh
    # Stamped together with the change, so a power cut before the ports are named does not repeat it.
    result[SAVED] = (json.dumps(store, sort_keys=True) + "\n").encode()
    return result


if __name__ == "__main__":
    try:
        if sys.argv[1:] != ["boot"]:
            raise ValueError("expected boot")
        boot()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit(f"OpenROS ports: {exc}")
