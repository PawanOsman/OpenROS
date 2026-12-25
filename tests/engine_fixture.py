# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""A router in memory for the command engine's tests.

It has the engine, the rules of every menu and a store in memory in place of each backend. Its
system looks like the reference lab: ether1 with a leased address, lo, and the connected route.
"""
import contextlib
import datetime
import ipaddress
from pathlib import Path
import re
import shutil
from unittest.mock import patch
import weakref
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_engine as engine
import openros_engine_menus as menus
import openros_script as language
import openros_scripts as scripts

POLICY = "ftp,reboot,read,write,policy,test,password,sniff,sensitive,romon"


class Lab:
    def __init__(self):
        self.links = {"ether1": {"mac": "52:54:00:12:34:56", "mtu": "1500", "running": True, "l2mtu": ""},
                      "lo": {"mac": "00:00:00:00:00:00", "mtu": "65536", "running": True, "l2mtu": ""}}

    def interfaces(self):
        return self.links

    def now(self):
        return datetime.datetime(2026, 12, 23, 13, 51, 49)


class Addresses(menus.AddressRules, engine.Memory):
    owned = None


class Pools(menus.PoolRules, engine.Memory):
    owned = None


class Routes(menus.RouteRules, engine.Memory):
    owned = None

    def derive(self, row):
        super().derive(row)
        if row.get("dynamic") == "true":
            return
        disabled, gateway, hop = row.get("disabled") == "true", row.get("gateway", ""), None
        if gateway in self.system.interfaces():
            hop = gateway
        elif gateway and int(row.get("target-scope", "10")) >= 10:
            # A gateway is looked up among connected networks, which have scope 10.
            for address in self.engine.stores["ip/address"].rows():
                if (address.get("disabled") != "true"
                        and ipaddress.ip_address(gateway) in ipaddress.ip_interface(address["address"]).network):
                    hop = f"{gateway}%{address['interface']}"
        active = not disabled and (hop is not None or row.get("blackhole") == "true")
        row.update({"static": "true", "dynamic": "false", "active": menus.flag(active),
                    "inactive": menus.flag(not active and not disabled)})
        if hop is not None and active:
            row["immediate-gw"] = hop
        self.settle(row)


class Filter(menus.FilterRules, engine.Memory):
    owned = None
    move = engine.Memory.move

    def derive(self, row):
        super().derive(row)
        # What the lab marked as invalid, as far as its listings show: every rule but an accept in
        # input and a drop in forward, and those too when they match on a connection state. The lab
        # also marked an accept of one TCP port in input, so this is not the whole rule.
        plain = (row.get("chain"), row.get("action")) in (("input", "accept"), ("forward", "drop"))
        row.update({"bytes": "0", "packets": "0",
                    "invalid": menus.flag(row.get("disabled") != "true"
                                          and not (plain and "connection-state" not in row))})


class AddressList(menus.AddressListRules, engine.Memory):
    owned = None

    def rows(self):
        rows = super().rows()
        return rows + self.named(rows)

    def found(self, name):
        # This router answers a name from its own DNS table and has no other resolver.
        return [row["address"] for row in self.engine.stores["ip/dns/static"].rows()
                if row.get("name") == name.lower() and row.get("disabled") != "true" and row.get("address")
                ], self.system.now()

    def remove(self, key):
        if "/" not in key:
            super().remove(key)


class Links(engine.Memory):
    owned = None

    def link(self, values):
        mtu = values.get("mtu", "")
        return {"mac": "EA:36:7D:9B:70:21", "mtu": mtu if mtu.isdecimal() else "1500", "running": True,
                "bridge": True, "l2mtu": "65535"}

    def add(self, values):
        self.system.links[values["name"]] = self.link(values)
        return super().add(values)

    def set(self, key, values, changed):
        link = self.system.links[values["name"]] = self.system.links.pop(self.items[key]["name"])
        if "mtu" in changed:
            link["mtu"] = values["mtu"] if values.get("mtu", "").isdecimal() else "1500"
        return super().set(key, values, changed)

    def remove(self, key):
        del self.system.links[self.items[key]["name"]]
        super().remove(key)


class Bridges(menus.BridgeRules, Links):
    owned = None


class Vlans(menus.VlanRules, Links):
    owned = None

    def link(self, values):
        parent = self.system.links[values["interface"]]
        up = values.get("disabled") != "true" and parent["running"]
        return {"mac": parent["mac"] if up else "", "mtu": values.get("mtu", "1500"), "running": up,
                "l2mtu": str(int(parent["l2mtu"]) - 4) if parent["l2mtu"] else ""}


class Lists(menus.ListRules, engine.Memory):
    owned = None

    def rows(self):
        return self.builtin() + super().rows()

    def drop(self, row):
        # The router's own table does the same: members stay and name the number of the list that is gone.
        for member in self.engine.stores["interface/list/member"].items.values():
            if member["list"] == row["name"]:
                member["list"] = row[".id"]
        self.remove(row["_key"])


class Members(menus.MemberRules, engine.Memory):
    owned = None


class Services(menus.ServiceRules, engine.Memory):
    """Three services as a new reference router has them, and a session on one of them."""
    owned = None

    def __init__(self):
        super().__init__()
        for number, name, port, more in (("*4", "ssh", "22", {}), ("*39", "ssh", "22", {"connection": "true"}),
                                         ("*6", "www-ssl", "443", {"certificate": "none", "tls-version": "any"}),
                                         ("*8", "winbox", "8291", {})):
            row = {"_id": number, "name": name, "port": port, "proto": "tcp", "invalid": "false"}
            if more.get("connection"):
                self.add({**row, **more, "dynamic": "true", "local": "10.0.2.15", "remote": "10.0.2.2:38136"})
                continue
            usual = {"port": port, "available-from": "", "vrf": "main", "max-sessions": "20",
                     "disabled": "true" if more else "false", **more}
            self.add({**row, **usual, "dynamic": "false", "_usual": usual})

    def derive(self, row):
        for key, value in row.get("_usual", {}).items():
            row.setdefault(key, value)

    def set(self, key, values, changed):
        # What identifies a service is not set by anyone and stays.
        fixed = {name: self.items[key][name] for name in ("name", "proto", "invalid", "dynamic")}
        return super().set(key, {**fixed, **values}, changed)


class Scripts(engine.Memory):
    owned = None

    def prepare(self, wanted, row, given):
        return {"owner": "admin", "policy": POLICY, **wanted}


# The day and the time of day at which this router makes a schedule that names no start.
NOW = ("2026-12-23", "17:25:00")


class Schedules(menus.SchedulerRules, engine.Memory):
    owned = None

    def prepare(self, wanted, row, given):
        if row is None and "start-time" not in wanted:
            # A new schedule starts now.
            wanted = {"start-date": NOW[0], "start-time": NOW[1], **wanted}
        return super().prepare({"policy": POLICY, **wanted}, row, given)

    def derive(self, row):
        row["owner"] = "admin"
        self.listed(row)
        # A schedule that starts with the router runs again only when it has an interval. So does one that
        # was made to start at once: its only run is behind it.
        once = row.get("interval", "0s") == "0s"
        if not once or row.get("start-time") != "startup" and row.get("start-date") != NOW[0]:
            row["next-run"] = "2027-04-13 07:04:14"


def text(value):
    """Drop what the recording of the reference drops."""
    lines = (line.rstrip() for line in value.replace("\r", "").split("\n"))
    return "\n".join(line for line in lines if not line.startswith("#")).strip("\n")


def mask(value):
    """Hide what differs between any two runs: hardware addresses, clocks and live counters."""
    value = re.sub(r"\b(?:[0-9A-F]{2}:){5}[0-9A-F]{2}\b", "<mac>", value)
    value = re.sub(r"\b\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\b", "<time>", value)
    value = re.sub(r"start-date=\d{4}-\d\d-\d\d start-time=\d\d:\d\d:\d\d", "start-date=<date> start-time=<clock>", value)
    value = re.sub(r"\*20[0-9A-F]{6}\b", "<dynamic>", value)
    return re.sub(r"(cache-used[:=] ?)\d+", r"\1<count>", value)


def private(case, folder):
    """Keep what the engine saves for itself inside a test's folder: never on the machine that runs the tests."""
    folder = Path(folder)
    mock = patch.multiple(engine, STORE=folder / "engine.json", LOCK=folder / "engine.lock",
                          NUMBERS=folder / "numbers", _live=None)
    mock.start()
    case.addCleanup(mock.stop)


@contextlib.contextmanager
def recorded():
    """The recorded router calls itself x86 out of the box, so that name is its default here."""
    prop = engine.menus()["system/identity"]["props"]["name"]
    usual = prop.get("d")
    prop["d"] = "x86"
    try:
        yield
    finally:
        prop["d"] = usual


def router():
    """Return run(line) -> (output, failed) on a new router."""
    lab = Lab()
    stores = {
        "system/identity": engine.Settings({"name": "x86"}),
        "ip/dns": engine.Settings({"cache-used": "44", "dynamic-servers": ""}),
        "ip/dns/static": engine.Memory(),
        "ip/address": Addresses([{"address": "10.0.2.15/24", "interface": "ether1", "dynamic": "true"}]),
        "ip/pool": Pools(),
        "ip/pool/used": engine.Memory(),
        "ip/service": Services(),
        "ip/ssh": engine.Settings(),
        "ip/route": Routes([{"dst-address": "10.0.2.0/24", "gateway": "ether1", "immediate-gw": "ether1",
                             "distance": "0", "scope": "10", "target-scope": "5", "dynamic": "true",
                             "active": "true", "inactive": "false", "connect": "true",
                             "local-address": "10.0.2.15%ether1", "_id": "*20183010"}]),
        "ip/firewall/filter": Filter(),
        "ip/firewall/address-list": AddressList(),
        "interface/bridge": Bridges(),
        "interface/bridge/settings": engine.Settings(),
        "interface/vlan": Vlans(),
        "interface/list": Lists(),
        "interface/list/member": Members(),
        "system/script": Scripts(),
        "system/scheduler": Schedules(),
    }
    for store in stores.values():
        store.system = lab
    folder = tempfile.mkdtemp()
    machine = engine.Engine(stores, path=Path(folder) / "engine.json", version="RouterOS 7.24.8")
    machine.software = "G353-EXPG"
    # The folder goes when the router does.
    weakref.finalize(machine, shutil.rmtree, folder, True)
    shared = {}

    files = {}

    def command(words):
        if words[0] == ":output-file":
            # As the router keeps a listing: under a heading, and after what the file holds when it is appended.
            lines = "".join(line + "\n" for line in machine.heading() + ([words[2]] if words[2] else []))
            files[words[1]] = (files.get(words[1], "") if words[3] == "listing-append" else "") + lines
            return None
        if words[0].strip("/") == "file" and words[1:2] == ["get"] and words[2] in files:
            return {"size": len(files[words[2]]), "contents": files[words[2]]}[words[3]]
        if not engine.split(words):
            raise ValueError("this fixture has no such menu or command")
        return machine.command(words)

    command.look = scripts.look
    command.properties = scripts.properties

    def run(line):
        out = []
        try:
            language.run(line, command, shared, output=lambda value="": out.append(str(value)), console=True)
        except ValueError as exc:
            return text("\n".join(out + [str(exc)])), True
        return text("\n".join(out)), False

    run.engine = machine
    return run
