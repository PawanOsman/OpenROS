# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Stores of the command engine for routing, MPLS, OpenFlow, VRFs and IPv6 routes.

FRR runs the routing protocols. A row it cannot run yet waits in the backend, for a value or for a row that it names,
and is listed as inactive with the reason. A value that FRR could never run is refused.
"""
import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import struct
import time
import zlib

from openros_engine import EngineError, Incomplete, compact, menus, nanoseconds, unsupported
from openros_engine_menus import Live, Routes, flag, management
from openros_engine_sections import FOREIGN, Section, plain
import openros_network as network
import openros_routing as routing
import openros_routing_commands as commands
import openros_routing_policy as policy
import openros_routing_views as views
import openros_rsvp as rsvp
from openros_script import Rendered
import openros_winbox_routing_data as windows
import openros_winbox_vpn_mpls as bindings
import openros_winbox_vpn_openflow as flows
import openros_winbox_vpn_te as tunnels

SECOND, MILLISECOND = 10**9, 10**6


def reasoned(waiting, names):
    """Why a row waits, with the names of the reference in it."""
    back, found, _ = waiting.partition(" is not set")
    return next((key for key, value in names.items() if value == back), back) + found if found else waiting


class Table(Section):
    """A menu that lists what was set on an item, and nothing that was not. A value that is the usual one of the backend
    is listed once somebody gave it."""
    usual = {}

    def __init__(self, name, spec, page):
        super().__init__(name, spec, page)
        self.own(self.owned)

    def own(self, names):
        """Let the menu take these properties. The engine remembers which of them somebody gave."""
        self.owned = frozenset(self.owned | names & self.spec["props"].keys())
        self.spec["explicit"] = sorted({*self.owned, *self.spec.get("stored", ())})
        # The value a new item has is left out of an export, also when it was given. Any other is what somebody chose.
        self.spec.setdefault("export", {})["given"] = [key for key in self.spec["explicit"] if "d" not in self.spec["props"][key]]

    def derive(self, row):
        for key, value in {"disabled": "false", **self.usual}.items():
            if key in row and row[key] == value and key not in row.get("_explicit", ()) and "d" not in self.spec["props"].get(key, {}):
                del row[key]


def reasons(**texts):
    """Why a property is refused, whatever its value: {property: end of the refusal}. _ stands for - and __ for a dot."""
    return {key.replace("__", ".").replace("_", "-"): ": " + text for key, text in texts.items()}


class Protocol(Table):
    """A menu that FRR runs. unit: what one is of the numbers the backend keeps for a time."""
    unit = SECOND
    # Values that say no more than what FRR does anyway, and what is wrong with any other: {property: (values, reason)}.
    fixed = {}
    strict = True
    # The reference tells an item of this menu that works by the absence of a mark.
    quiet = False
    # What only the backend has and another property already tells.
    merged = ()
    # Settings that make no difference to FRR. The engine remembers them.
    kept = ()
    # A reason to wait that is plain without a word about it.
    unsaid = None

    def __init__(self, name, spec, page):
        super().__init__(name, spec, page)
        without(self, self.merged)
        spec["stored"] = [key for key in self.kept if key in spec["props"]]
        self.own(set(self.fixed))
        usual = {key: self.listed(key, value) for key, value in self.plain_defaults().items() if key in spec["props"]}
        self.usual = {**usual, **{key: values[0] for key, (values, _) in self.fixed.items()}, **self.usual}
        self.references = {key: policy.REFERENCES[self.base, back] for key, back in self.names.items()
                           if (self.base, back) in policy.REFERENCES}

    def plain_defaults(self):
        names = {back: key for key, back in self.names.items()}
        return {names[back]: value for back, value in policy.DEFAULTS.get(self.base, {}).items() if back in names}

    def listed(self, key, value):
        """A value of the backend in the spelling of the reference. None for one that says nothing."""
        prop = self.spec["props"][key]
        if prop["k"] == "time" and isinstance(value, int) and not isinstance(value, bool):
            return compact(value * self.unit)
        return plain(prop, value)

    def read(self, row):
        """The backend's row as far as its names are those of the reference."""
        item, props = {}, self.spec["props"]
        for key, back in self.names.items():
            if back in self.secret or key not in props:
                continue
            value = self.listed(key, row.get(back))
            if value is not None and not (props[key].get("own") and value in ("no", "false", "0", props[key]["usual"])):
                item[key] = value
            elif "d" in props[key] and key in self.owned:
                # The usual value of the reference would be a guess.
                item[key] = ""
        for key, (values, _) in self.fixed.items():
            if key in props:
                item[key] = values[0]
        return item

    def raw(self):
        """The rows of the backend."""
        return management().rows_for(self.base)

    def secrets(self, row):
        """The keys of an item, for the history of changes."""
        import openros_routing as routing
        found = routing.secrets_of(self.base, row["_key"])
        return found and {name: found[back] for name, back in self.names.items() if back in found}

    def rows(self):
        result = []
        for row in self.raw():
            item = {"_key": row[".id"], **self.read(row)}
            waiting = row.get("waiting")
            if row.get("dynamic") in (True, "true") and "add" in self.verbs:
                # The number of an item of the router is away from those the engine gives.
                item["_id"] = f"*{FOREIGN | zlib.crc32(str(row['.id']).encode()) >> 4:X}"
            plainly = self.unsaid and re.search(self.unsaid, waiting or "")
            if waiting and not plainly and (".about" in self.spec["props"] or not waiting.endswith("is not set")):
                item[".about"] = reasoned(waiting, self.names)
            if "inactive" in self.spec["props"] and (waiting or not self.quiet):
                item["inactive"] = flag(row.get("disabled") or waiting and self.strict)
            result.append(item)
        return result

    def attributes(self, values, names):
        attrs = {}
        for key in names:
            value = values.get(key, "")
            if value and self.spec["props"][key]["k"] == "time" and self.unit != SECOND:
                value = str(nanoseconds(value) // self.unit)
            if key == "disabled":
                value = value or "false"  # a reset takes the mark away
            attrs[self.names.get(key, key)] = {"true": "yes", "false": "no"}.get(value, value)
        return attrs

    def prepare(self, wanted, row, given):
        for key, (values, reason) in self.fixed.items():
            if given.get(key, values[0]) not in values:
                raise unsupported(key, given[key], f": {reason}")
            wanted.pop(key, None)
        for key, target in self.references.items():
            for name in filter(None, given.get(key, "").split(",")):
                if re.match("[A-Za-z_]", name) and (target, name) not in (
                        (policy.ID, "main"), (policy.TEMPLATE, "default")) and target != policy.CHAIN and not any(
                        other.get("name") == name for other in windows.configured()[target]):
                    raise EngineError(f"input does not match any value of {key}")
        if given.get("vrf") and "vrf" in self.names and given["vrf"] not in vrfs():
            raise EngineError("input does not match any value of vrf")
        self.check(wanted, row, given)
        return wanted

    def check(self, wanted, row, given):
        """What else can be told about a change before the backend has it."""

    def call(self, verb, attrs):
        with routing.patience():
            return super().call(verb, attrs)

    def filled(self, values, names):
        """The values with the usual ones that a listing shows for the rest of these names. Those of FRR can be others."""
        props = self.spec["props"]
        return {**{key: props[key]["d"] for key in names
                   if "d" in props[key] and key in self.owned and key in self.names and key != "disabled"}, **values}

    def add(self, values):
        self.known()
        values = self.filled(values, self.spec["props"])
        return self.call("add", self.attributes(values, values))[".id"]

    def set(self, key, values, changed):
        changed = set(changed) - self.fixed.keys()
        if changed:
            self.call("set", {".id": key, **self.attributes(self.filled(values, changed), sorted(changed))})
        return key


def vrfs():
    """The names a VRF can be chosen by."""
    from openros_network import load
    return {"main", *(name for name, link in load()["links"].items() if link.get("kind") == "vrf")}


class Scoped(Protocol):
    """An instance of a protocol, whose routes go to the table of its VRF."""
    usual = {"vrf": "main"}

    def read(self, row):
        item = super().read(row)
        place = windows.scope(row)
        if "vrf" in self.spec["props"]:
            item["vrf"] = "main" if place["vrf"] == "default" else place["vrf"]
        if "routing-table" in self.spec["props"]:
            item["routing-table"] = place["table"]
        return item

    def derive(self, row):
        self.usual = {**self.usual, "routing-table": row.get("vrf", "main")}
        super().derive(row)

    def __init__(self, name, spec, page):
        super().__init__(name, spec, page)
        self.own({"routing-table"})

    def check(self, wanted, row, given):
        table = given.get("routing-table") or ("routing-table" in (row or {}).get("_explicit", ()) and row.get("routing-table"))
        if table and table != wanted.get("vrf", "main"):
            raise EngineError("the routes of a VRF go to the table of that VRF on OpenROS")
        wanted.pop("routing-table", None)

    def set(self, key, values, changed):
        return super().set(key, values, set(changed) - {"routing-table"})


# ---- BGP ----
class Instance(Scoped):
    # An instance without a number of its own is listed as working on the reference too.
    strict = False


class Peer(Scoped):
    """What a template and a connection have in common."""
    refused = reasons(save_to="FRR writes no file of packets. Use /tool/sniffer")
    # FRR can always tell what it sent, and never stops a comparison of routes early, whatever these say.
    kept = ("output.keep-sent-attributes", "output.no-early-cut")
    fixed = {
        "listen": (("true",), "FRR takes connections from the peers it knows"),
        "cisco-vpls-nlri-len-fmt": (("auto-bits",), "FRR has no such option"),
        "input.attr-error-handling": (("default",), "FRR handles errors as RFC 7606 says"),
        "input.affinity": (("main",), "FRR runs BGP in one process"),
        "output.affinity": (("main",), "FRR runs BGP in one process"),
        "local.port": (("179",), "FRR has one port for all connections"),
    }

    def read(self, row):
        item = super().read(row)
        for key in ("hold-time", "keepalive-time"):
            if row.get(key) == 0:
                item[key] = "infinity"
        ttl = windows.hops(row)
        item.pop("multihop", None)
        if ttl["multihop"]:
            item["multihop"] = "true"
            if ttl["tx-ttl"] and "local.ttl" in self.spec["props"]:
                item["local.ttl"] = str(ttl["tx-ttl"])
        return item

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if {"multihop", "local.ttl"} & set(names):
            attrs.pop("local.ttl", None)
            ttl, on = values.get("local.ttl"), values.get("multihop")
            attrs["multihop"] = "" if on == "false" or not on and ttl in (None, "", "1") else ttl or "255"
        return attrs


def linked(address):
    """An address without a mask, and the interface it names."""
    address, _, device = address.partition("%")
    return re.sub(r"/(32|128)$", "", address), device


class Template(Peer):
    quiet = True
    fixed = {**Peer.fixed, **{key: (("main",), "a connection has the VRF of its instance") for key in ("vrf", "routing-table")}}

    def read(self, row):
        return {**super().read(row), "vrf": "main", "routing-table": "main"}

    def rows(self):
        # The reference never says of a template that it is inactive. The connections that take it say so.
        rows = [{key: value for key, value in row.items() if key != "inactive"} for row in super().rows()]
        return [{**row, **({"default": "true"} if row.get("name") == "default" else {})} for row in rows]


class Connection(Peer):
    usual = {"vrf": "main", "connect": "true"}
    merged = ("interface", "template")

    def __init__(self, name, spec, page):
        super().__init__(name, spec, page)
        self.own({"vrf", "local.ttl"})
        for key in ("as", "routing-table"):
            # These follow from the instance. A new connection has no usual one.
            spec["props"][key].pop("d", None)

    def read(self, row):
        item = super().read(row)
        instances = {found["name"]: found for found in windows.configured()[policy.INSTANCE]}
        main = next((found["name"] for found in instances.values() if "vrf" not in found), None)
        item["instance"] = row.get("instance") or main or ""
        home = instances.get(item["instance"], {})
        place = windows.scope(home)
        item.update({"vrf": "main" if place["vrf"] == "default" else place["vrf"], "routing-table": place["table"]})
        if row.get("template") and not row.get("templates"):
            item["templates"] = row["template"]
        if row.get("interface") and row.get("remote-address"):
            item["remote.address"] = row["remote-address"] + "%" + row["interface"]
        if "as" not in row and home.get("as"):
            item["as"] = str(home["as"])
        item["_inherited"] = "as" not in row
        if "local-role" not in row and row.get("remote-as"):
            item["local.role"] = "ibgp" if row["remote-as"] == (row.get("as") or home.get("as")) else "ebgp"
        if not row.get("disabled") and not row.get("waiting") and not row.get("local-address"):
            item["local.default-address"] = self.speaker(row, place["vrf"])
        return item

    def raw(self):
        self.spoken = {}
        return super().raw()

    def speaker(self, row, vrf):
        """The address that this router speaks to a peer from, when none was chosen: the one on the way to it."""
        peer = row.get("remote-address") or ""
        if not peer or "/" in peer:
            return None
        if (peer, vrf) not in self.spoken:
            way = [*(["vrf", vrf] if vrf != "default" else []), *(["dev", row["interface"]] if row.get("interface") else [])]
            said = windows.quiet(lambda: json.loads(network.command("ip", "-j", "route", "get", peer, *way)), [])
            self.spoken[peer, vrf] = said[0].get("prefsrc") if said else None
        return self.spoken[peer, vrf]

    def derive(self, row):
        table = row.get("routing-table")
        super().derive(row)
        if table:
            row["routing-table"] = table
        if "as" in row and "as" not in row.get("_explicit", ()):
            row["_derived"] = ("as", "routing-table")
        else:
            row["_derived"] = ("routing-table",)

    def check(self, wanted, row, given):
        home = next((found for found in windows.configured()[policy.INSTANCE] if found["name"] == wanted.get("instance")), {})
        place = windows.scope(home)
        for key, own in (("vrf", "main" if place["vrf"] == "default" else place["vrf"]), ("routing-table", place["table"])):
            if given.get(key, own) != own:
                raise EngineError(f"a connection uses the {key} of its instance on OpenROS")
            wanted.pop(key, None)

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if "remote-address" in attrs:
            attrs["remote-address"], attrs["interface"] = linked(attrs["remote-address"])
        if attrs.get("local-address"):
            attrs["local-address"] = linked(attrs["local-address"])[0]
        if "templates" in attrs:
            attrs["template"] = ""
        return attrs

    def set(self, key, values, changed):
        return super().set(key, values, set(changed) - {"vrf"})


class Vpn(Protocol):
    quiet = True
    fixed = {"label-allocation-policy": (("per-vrf",), "FRR has one label for each VRF")}

    def rows(self):
        rows = super().rows()
        for number, row in enumerate(rows, 1):
            # One of an older release has no name.
            row.setdefault("name", f"bgp-mpls-vpn-{number}")
        return rows


class Evpn(Scoped):
    quiet = True


# ---- OSPF ----
class Area(Protocol):
    usual = {"no-summaries": "false"}

    def check(self, wanted, row, given):
        key = (row or {}).get("_key")
        if any(other.get("instance") == wanted.get("instance") and other.get("area-id") == wanted.get("area-id") and other[".id"] != key
               for other in self.raw()):
            raise EngineError("the instance already has an area with this area-id")


class OspfInstance(Scoped):
    merged = ("mpls-te",)
    fixed = {"use-dn": (("false",), "FRR neither sets nor reads the DN bit")}
    refused = reasons(domain_id="FRR has no such option")

    def read(self, row):
        item = super().read(row)
        item["router-id"] = item.get("router-id") or "main"
        return item

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        windows.ospf_router(attrs, None)
        return attrs


class StaticNeighbor(Protocol):
    merged = ("interface",)

    def read(self, row):
        item = super().read(row)
        if row.get("interface") and row.get("address"):
            item["address"] = row["address"] + "%" + row["interface"]
        return item

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if "address" in attrs:
            attrs["address"], attrs["interface"] = linked(attrs["address"])
        return attrs


# ---- RIP, BFD and filters ----
class Families(Scoped):
    """A menu whose backend calls the address family ip by the name ipv4."""

    def read(self, row):
        item = super().read(row)
        if item.get("afi") == "ipv4":
            item["afi"] = "ip"
        return item

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if attrs.get("afi") == "ip":
            attrs["afi"] = "ipv4"
        return attrs


class RipInstance(Families):
    usual = {"vrf": "main", "afi": "ip"}


class RipTemplate(Protocol):
    ranked = True
    refused = reasons(source_addresses="FRR speaks from every address of the interface")


class SelectRule(Protocol):
    refused = dict.fromkeys(("do-jump", "do-take", "do-group-num", "do-group-prfx", "do-select-num", "do-select-prfx"),
                            ": FRR only picks the routes that the chain of do-where accepts")

    def derive(self, row):
        super().derive(row)
        row.setdefault("disabled", "false")  # listed as such by the reference, unlike in the other menus


class RipKey(Protocol):
    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        for key in ("valid-from", "valid-till"):
            if attrs.get(key, "").isdecimal() and len(attrs[key]) < 11:
                attrs[key] = datetime.datetime.fromtimestamp(int(attrs[key]), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        return attrs

    def read(self, row):
        item = super().read(row)
        return {key: value.replace("T", " ") if key.startswith("valid-") else value for key, value in item.items()}


class Bfd(Scoped):
    unit = MILLISECOND


class FilterRule(Protocol):
    """The place in the list is the order. The backend also numbers the rules of a chain."""
    merged = ("sequence",)


class Communities(Protocol):
    merged = ("type",)

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if {"regexp", "communities"} & set(names):
            attrs["type"] = "regexp" if values.get("regexp") else "communities"
        return attrs


# ---- multicast ----
class PimInstance(Families):
    usual = {"vrf": "main", "afi": "ip", "switch-to-spt": "true"}
    fixed = {"rp-static-override": (("true",), "FRR prefers a rendezvous point that is set to one that it learned"),
             "switch-to-spt-bytes": (("0",), "FRR takes the shortest path with the first packet or never"),
             "bsm-forward-back": (("false",), "FRR has no such option"),
             "crp-advertise-contained": (("false",), "FRR has no such option")}
    refused = reasons(rp_hash_mask_length="FRR takes the length that the bootstrap router tells",
                      switch_to_spt_interval="FRR takes the shortest path with the first packet or never")

    def read(self, row):
        return {**super().read(row), "switch-to-spt": flag(row["switch-to-spt"] == "immediately")}

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if "switch-to-spt" in attrs:
            attrs["switch-to-spt"] = "never" if attrs["switch-to-spt"] == "no" else "immediately"
        return attrs


class PimTemplate(Protocol):
    # What FRR says in its hello messages, and how long it waits for the first of them.
    fixed = {"hello-delay": (("5s",), "FRR has no such option"), "override-interval": (("2s500ms",), "FRR has no such option"),
             "propagation-delay": (("500ms",), "FRR has no such option"),
             "join-tracking-support": (("false",), "FRR does not track the joins of each neighbor")}

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if "instance" in names:
            # An interface with PIM also asks for group members, as on the reference.
            other = windows._afi(values.get("instance")) == "ipv6"
            attrs.update({**{key: "yes" if (key == "mld") == other else "no" for key in ("igmp", "mld") if key not in names}})
        return attrs

    def derive(self, row):
        super().derive(row)
        own = "mld" if windows._afi(row.get("instance")) == "ipv6" else "igmp"
        if own not in row:
            row[own] = "no"
        elif own not in row.get("_explicit", ()):
            del row[own]


class Join(Protocol):
    """The backend finds the VRF by the interfaces, so nobody is asked for it."""
    merged = ("vrf",)


class Isis(Scoped):
    fixed = {"areas-max": (("3",), "FRR takes up to three areas")}


class IsisTemplate(Protocol):
    fixed = {
        **{f"bcast.{level}.hello-interval-dr": (("",), "FRR sends all hellos at hello-interval") for level in ("l1", "l2")},
        **{f"ptp.{level}.csnp-interval": (("",), "FRR sends a CSNP on such a link only when the neighbor comes up") for level in ("l1", "l2")},
    }


class Elected(Protocol):
    """What a PIM instance announces. Without one there is nothing to wait for."""

    def add(self, values):
        if not values.get("instance"):
            raise EngineError("instance must be specified")
        return super().add(values)

    def check(self, wanted, row, given):
        device = given.get("address", "").partition("%")[2]
        if device and device not in self.system.interfaces():
            raise EngineError("invalid interface value")


class Candidate(Elected):
    refused = {**reasons(hash_mask_length="FRR has no such option"),
               **dict.fromkeys(("scope4", "scope6"), ": FRR has one bootstrap router for all groups")}

    def read(self, row):
        return {key: value for key, value in super().read(row).items() if key != "state"}


class Rendezvous(Elected):
    """Without a group, a rendezvous point serves all of them."""
    usual = {"holdtime": "151s"}
    ALL = ("224.0.0.0/4", "ff00::/8")

    def derive(self, row):
        super().derive(row)
        if row.get("group") in self.ALL and "group" not in row.get("_explicit", ()):
            del row["group"]

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if "instance" in names and not values.get("group") or attrs.get("group") == "":
            attrs["group"] = self.ALL[windows._afi(values.get("instance")) == "ipv6"]
        return attrs


class RouterId(Protocol):
    usual = {"select-from-vrf": "main"}

    def derive(self, row):
        if row.get("dynamic") != "true":
            super().derive(row)

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if attrs.get("select-from-vrf") == "main":
            attrs["select-from-vrf"] = ""  # where an ID comes from when nothing is said
        return attrs

    def rows(self):
        rows = super().rows()
        found = {row[".id"]: row for row in windows.id_rows()}
        for row in rows:
            row.setdefault("select-from-vrf", "main")
            if "id" in row:
                row.pop("dynamic-id", None)
        main = found.get("*0")
        if main:
            rows.insert(0, {"_key": "*0", "_id": "*0", "name": "main", "dynamic": "true", "inactive": flag(main["invalid"]),
                            **({"dynamic-id": main["dynamic-id"]} if main.get("dynamic-id") else {}),
                            "select-dynamic-id": "only-vrf", "select-from-vrf": "main"})
        return rows


# ---- tables and rules ----
class Tables(Table):
    def rows(self):
        rows = []
        for row in management().rows_for(self.base):
            dynamic, off = bool(row.get("dynamic")), bool(row.get("disabled"))
            item = {"_key": row[".id"], "name": row["name"], "invalid": flag(off), "disabled": flag(off)}
            if row.get("fib"):
                item["fib"] = "true"
            if row.get("comment"):
                item["comment"] = row["comment"]
            if dynamic:
                item.update({"dynamic": "true", "_id": row[".id"]})
            rows.append(item)
        return rows

    def add(self, values):
        return self.call("add", self.attributes({"fib": "false", **values}, {"fib": 1, **values}))[".id"]

    def set(self, key, values, changed):
        self.call("set", {".id": key, **self.attributes(values, sorted(changed))})
        return key


class Rules(Table):
    """The rules that choose a table. One that says nothing about its action, and names no table, does nothing."""

    def add(self, values):
        return super().add(values or {"disabled": "false"})

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if attrs.get("vrf") == "":
            attrs["vrf"] = "no"
        return attrs

    def rows(self):
        import openros_sections
        saved = {row[".id"]: row for row in openros_sections._load()["tables"].get(self.base, [])}
        rows = []
        for row in management().rows_for(self.base):
            item = {"_key": row[".id"], "inactive": flag(row.get("inactive")), "disabled": flag(row.get("disabled"))}
            for key, back in self.names.items():
                if key in self.owned and key != "disabled":
                    value = plain(self.spec["props"][key], row.get(back))
                    if value is not None:
                        item[key] = value
            said = row.get("about")
            if "action" not in saved.get(row[".id"], {}) and not row.get("table"):
                item.pop("action", None)
                said = "" if row.get("disabled") else "no action chosen"
            if said:
                item[".about"] = said
            if item.get("action") in ("drop", "unreachable"):
                # Such a rule looks nothing up.
                for key in ("table", "realm"):
                    item.pop(key, None)
            rows.append(item)
        return rows


# ---- label distribution ----
class Ldp(Protocol):
    unsaid = "requires an? .*LDP instance"
    usual = {"vrf": "main", "afi": "ip"}
    fixed = {"vrf": (("main",), "LDP runs in the main routing table"),
             "loop-detect": (("false",), "FRR has no such option"),
             "distribute-for-default": (("false",), "FRR has no such option"),
             "accept-dynamic-neighbors": (("true",), "FRR takes every neighbor on the link")}
    refused = reasons(hop_limit="FRR does not look for loops", path_vector_limit="FRR does not look for loops",
                      transport_addresses="FRR has one transport address for all interfaces. Set it in /mpls/ldp")

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if attrs.get("lsr-id") and not values.get("transport-addresses"):
            # LDP speaks from the LSR ID unless it is given an address.
            attrs["transport-addresses"] = attrs["lsr-id"]
        if attrs.get("neighbor"):
            attrs["neighbor"] = re.sub(r"/(32|128)$", "", attrs["neighbor"])
        return attrs

    def derive(self, row):
        super().derive(row)
        if row.get("transport-addresses") == row.get("lsr-id") and "transport-addresses" not in row.get("_explicit", ()):
            row.pop("transport-addresses", None)


class LdpNeighbor(Ldp):
    """The peers that were set and those that LDP found by itself, with what became of them."""

    def read(self, row):
        item = super().read(row)
        if not row.get("session-state"):
            item.pop("peer", None)
            return item
        wires = {wire.get("remote-peer") for wire in windows.configured()[policy.VPLS] if not wire.get("disabled")}
        item.update({"peer": row["peer"] + ":0", "path-vector-limit": "0", "on-demand": "false", "inactive": "false",
                     "sending-targeted-hello": flag(row.get("send-targeted")), "vpls": flag(row["peer"] in wires),
                     **{key: flag(row.get(key)) for key in ("operational", "passive")}})
        if row.get("dynamic"):
            item.pop("send-targeted", None)
        return item


class LdpInterface(Ldp):
    """The first entry that fits an interface decides about it. An entry names the interface or a list."""
    # No command moves an entry here. One that undo brings back still goes to the place it had.
    ranked = True

    def rows(self):
        here = {name for _, name in socket.if_nameindex()}
        late = {row[".id"] for row in self.raw() if row.get("matched") == "" and not row.get("disabled") and row["interface"] in here}
        return [{**row, **({".about": "an earlier entry has this interface"} if row["_key"] in late else {})} for row in super().rows()]

    def check(self, wanted, row, given):
        import openros_mpls as mpls
        if given.get("interface") and not mpls.known(given["interface"]):
            raise EngineError("input does not match any value of interface")


class LdpFilter(Ldp):
    """The place in the list is the order. The backend also numbers the rules."""
    merged = ("sequence",)


# ---- menus that another part of the router runs ----
class Service(Protocol):
    """A menu whose backend knows no rows that wait. The engine keeps those until a change completes them."""
    defaults = {}

    def plain_defaults(self):
        names = {back: key for key, back in self.names.items()}
        return {names[back]: value for back, value in self.defaults.items() if back in names}

    def derive(self, row):
        super().derive(row)
        if "inactive" in self.spec["props"]:
            row.setdefault("inactive", "true")  # one that the engine keeps

    def ready(self, values):
        """Raise Incomplete for an item that cannot run yet."""

    def add(self, values):
        values = self.complete(values)
        self.ready(values)
        return super().add(values)


class LabelInterface(Service):
    """The first entry that fits an interface counts. It names the interface or a list."""
    defaults = {"input": True}

    def raw(self):
        # The backend also has every interface that nobody added.
        return [row for row in super().raw() if row.get("managed")]

    def rows(self):
        notes = {row[".id"]: row["limited"] for row in self.raw() if row.get("limited")}
        return [{**row, **({".about": notes[row["_key"]]} if row["_key"] in notes else {})} for row in super().rows()]

    def check(self, wanted, row, given):
        import openros_mpls as mpls
        if given.get("interface") and not mpls.known(given["interface"]):
            raise EngineError("input does not match any value of interface")


class LabelSettings(Section):
    """The range of the labels says the size of the table too."""
    refused = reasons(allow_fast_path="Linux has one path for labelled packets")

    def __init__(self, name, spec, page):
        super().__init__(name, spec, page)
        without(self, ("platform-labels", "first-label"))

    def rows(self):
        # Linux has no path beside the ordinary one, so nothing takes it.
        return [{**row, "mpls-fast-path-packets": "0", "mpls-fast-path-bytes": "0"} for row in super().rows()]


def wires(side):
    """The labels that LDP has agreed on for pseudowires. side: whose label it is."""
    if not routing._running("ldpd"):
        return []
    said, rows = windows.quiet(lambda: json.loads(routing._vty("ldpd", "show l2vpn atom binding json") or "{}"), {}), []
    for found in said.values() if isinstance(said, dict) else ():
        label, peer = found.get(side + "Label"), found.get("destination")
        if not isinstance(label, int) or not peer:
            continue
        # The element of RFC 8077 for a wire with a number: its kind, that of the wire, the group, the number and the MTU.
        kind = {"Ethernet": 5, "Ethernet Tagged": 4}.get(found.get(side + "VcType"), 5)
        element = struct.pack("!BHBIIBBH", 128, kind, 8, found.get(side + "GroupID") or 0, found["vcId"], 1, 4, found.get(side + "IfMtu") or 0)
        rows.append({".id": f"wire {peer} {found['vcId']}", "label": str(label), "peer": peer, "dynamic": True, "vpls": True,
                     "pw-fec": element.hex().upper(), "inactive": not isinstance(found.get("remoteLabel"), int)})
    return rows


def alone(prefix):
    """A network of one address as the reference writes it."""
    return re.sub(r"(?<=\.\d)/32$|(?<=\.\d\d)/32$|(?<=\.\d\d\d)/32$|(?<=[0-9a-f:])/128$", "", prefix or "")


class Mapping(Service):
    """The static labels of a prefix, and those LDP has agreed on with its peers."""
    usual = {"vrf": "main"}
    # FRR looks for no loops, so it tells nobody a path.
    LEARNED = {"adv-path": "(empty)"}
    merged = ("interface", "nexthop", "out-labels")
    quiet = True  # read() knows it

    def raw(self):
        return bindings.local_rows() + wires("local")

    def derive(self, row):
        if row.get("dynamic") != "true":
            super().derive(row)

    def read(self, row):
        item = super().read(row)
        item["inactive"] = flag(row.get("inactive"))
        if row.get("vpls"):
            item.update({"dynamic": "true", "vpls": "true", "pw-fec": row["pw-fec"]})
            for key in ("dst-address", "disabled"):
                item.pop(key, None)
        else:
            item.setdefault("vrf", "main")
        if row.get("dynamic") and not row.get("vpls"):
            item.pop("disabled", None)
            item.update(dynamic="true", **self.LEARNED)
            item["dst-address"] = alone(item["dst-address"])
            item.update({key: "true" for key in ("egress", "local", "gateway") if row.get(key)})
        if row.get("peer") and bindings.spaces(row):
            item["peers" if "peers" in self.spec["props"] else "peer"] = bindings.spaces(row)
        else:
            item.pop("peer", None)
        return item

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        bindings.label_of(attrs)
        if attrs.get("vrf") == "main":
            del attrs["vrf"]
        return attrs


class RemoteMapping(Mapping):
    LEARNED = {"path": "(empty)"}
    merged = ("interface", "additional-labels")

    def raw(self):
        return bindings.remote_rows() + wires("remote")

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if attrs.get("nexthop") and "%" in attrs["nexthop"]:
            attrs["nexthop"], attrs["interface"] = linked(attrs["nexthop"])
        return attrs

    def ready(self, values):
        try:
            hop = ipaddress.ip_address(linked(values["nexthop"])[0])
        except ValueError:
            raise Incomplete("the next hop has to be an address") from None
        import openros_network as net
        if not any(hop in ipaddress.ip_network(route["dst"], strict=False) for route in net._kernel_routes(hop.version)
                   if not route.get("gateway") and route.get("dev") not in (None, "lo") and "/" in route.get("dst", "")):
            raise Incomplete("the next hop is not on a connected network")


class Mangle(Service):
    merged = ("interface",)

    def __init__(self, name, spec, page):
        super().__init__(name, spec, page)
        self.commands = {"reset-counters": self.action("reset-counters", "numbers"), "reset-counters-all": self.action("reset-counters-all")}


def without(store, keys):
    """Take what only the backend has out of a menu, when another property of the reference says it already."""
    for key in keys:
        if store.names.pop(key, None):
            store.owned -= {key}
            del store.spec["props"][key]
            for names in (store.spec["order"], store.spec["set"], store.spec.get("add", [])):
                if key in names:
                    names.remove(key)


# ---- traffic engineering ----
class Reserved(Service):
    """The links, paths and tunnels of RSVP. The backend writes a rate with a unit, and a new item starts off."""
    RATES, TIMES = ("bandwidth",), ("refresh-time", "primary-retry-interval", "reoptimize-interval",
                                    "auto-bandwidth-avg-interval", "auto-bandwidth-update-interval")
    LINES = ()

    def read(self, row):
        row = dict(row)
        for key in self.RATES:
            if row.get(key):
                row[key] = str(rsvp.rate(str(row[key])))
        for key in self.TIMES:
            if row.get(key):
                row[key] = compact(rsvp.timer(str(row[key]), 0) * SECOND)
        item = super().read(row)
        if "invalid" in self.spec["props"]:
            item["invalid"] = flag(row.get("invalid"))
        return item

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        for key in self.TIMES:
            if attrs.get(key):
                attrs[key] = str(nanoseconds(attrs[key]) // SECOND)
        return attrs

    def add(self, values):
        return super().add({"disabled": "false", **values})

    def derive(self, row):
        super().derive(row)
        for key in self.LINES:
            # What the backend worked out itself is no setting of the user.
            if key not in row.get("_explicit", ()):
                row.pop(key, None)


class ReservedLink(Reserved):
    defaults = {**rsvp.DEFAULTS[rsvp.PORT], "refresh-time": "30s"}
    LINES = ("peer-address",)
    refused = dict.fromkeys(("down-flood-thresholds", "up-flood-thresholds", "igp-flood-period"),
                            ": OSPF tells the bandwidth that is set, not what is left of it")

    def raw(self):
        return tunnels.links()

    def read(self, row):
        item = super().read(row)
        if row.get("resource-class") not in (None, "", 0):
            item["resource-class"] = f"0x{int(row['resource-class']):x}"
        return item

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if attrs.get("resource-class"):
            attrs["resource-class"] = str(int(attrs["resource-class"], 0))
        return attrs

    def check(self, wanted, row, given):
        if given.get("resource-class"):
            try:
                wanted["resource-class"] = f"0x{int(given['resource-class'], 0):x}"
            except ValueError:
                raise EngineError("resource-class takes a number") from None

    def ready(self, values):
        if not values.get("peer-address"):
            try:
                rsvp.link_ends(values["interface"])
            except ValueError as error:
                raise Incomplete(str(error)) from None

    def complete(self, values):
        if not values.get("bandwidth"):
            raise Incomplete("missing value(s) of argument(s) bandwidth")
        return super().complete(values)


class ReservedPath(Reserved):
    defaults = rsvp.DEFAULTS[rsvp.PATH]
    LINES = ("topology-source", "egress-hop")

    def read(self, row):
        item = super().read(row)
        if row.get("hops"):
            item["hops"] = tunnels.stated(row)
        else:
            item.pop("hops", None)
        return item

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if "hops" in attrs:
            tunnels.stops(",".join(hop if "/" in hop else hop + "/strict" for hop in attrs["hops"].split(",") if hop), attrs)
        old = {} if len(names) == len(values) else {**values, "use-cspf": None}
        tunnels.way("set" if old else "add", attrs, old)
        return attrs

    def ready(self, values):
        if not values.get("hops") and values.get("use-cspf") != "true":
            raise Incomplete("the path has no hops, and use-cspf is off")


class Tunnel(Reserved):
    defaults = {**rsvp.DEFAULTS[rsvp.TUNNEL], "bandwidth": "0"}
    usual = {"vrf": "main"}
    fixed = {"vrf": (("main",), "a tunnel runs in the main routing table")}
    LINES = ("from-address", "tunnel-id", "role", "make-before-break", "dst-address")

    def raw(self):
        return tunnels.tunnels()

    def ready(self, values):
        import openros_network as net
        if values.get("from-address") == values["to-address"]:
            raise Incomplete("the tunnel ends where it starts")
        if not values.get("from-address"):
            try:
                net.command("ip", "-j", "-4", "route", "get", rsvp.address(values["to-address"]))
            except ValueError as error:
                if "RTNETLINK" not in str(error):
                    raise
                raise Incomplete("there is no route to the other end") from None

    def read(self, row):
        item = super().read({**row, "bandwidth-limit": tunnels.share(row), "auto-bandwidth-reserve": tunnels.headroom(row),
                             "auto-bandwidth-range": (tunnels.span(row) or "").replace(",", "/")})
        if row.get("about"):
            item[".about"] = row["about"]
        return item

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if attrs.get("bandwidth-limit"):
            tunnels.limit(attrs["bandwidth-limit"], attrs)
        if attrs.get("auto-bandwidth-reserve"):
            tunnels.reserve(attrs["auto-bandwidth-reserve"], attrs)
        if attrs.get("auto-bandwidth-range"):
            low, _, high = attrs["auto-bandwidth-range"].replace("-", "/").partition("/")
            attrs["auto-bandwidth-range"] = f"{low}-{high or low}"
        tunnels.tunnel("set", attrs, None)
        return attrs


# ---- OpenFlow ----
class Switch(Service):
    """A new switch and a new port are off until somebody turns them on, as on the reference."""
    defaults = {}
    fixed = {"isolate-controllers": (("false",), "Open vSwitch talks to all controllers alike")}

    def raw(self):
        return flows.switches()

    def read(self, row):
        item = super().read(row)
        item.update({"certificate": row.get("certificate") or "none", "verify-peer": row.get("verify-peer") or "if-cert-present",
                     "passive-port": str(row.get("passive-port") or "disabled"), "version": str(row.get("version") or "default"),
                     "datapath-id": (row.get("datapath-id") or "").replace("auto", "") or None, "openflow-fast-path-packets": "0", "openflow-fast-path-bytes": "0"})
        if item.get("controllers") == "none":
            del item["controllers"]
        return {key: value for key, value in item.items() if value is not None}

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if attrs.get("passive-port") in ("disabled", ""):
            attrs["passive-port"] = "0"
        if attrs.get("certificate") == "none":
            attrs["certificate"] = ""
        if attrs.get("controllers") == "":
            attrs["controllers"] = "none"
        return attrs

    def add(self, values):
        return super().add({"disabled": "true", **values})

    def derive(self, row):
        row.setdefault("disabled", "false")
        if row.get("passive-address") == "127.0.0.1" and "passive-address" not in row.get("_explicit", ()):
            del row["passive-address"]


class SwitchPort(Switch):
    def raw(self):
        return flows.ports()

    def read(self, row):
        item = Protocol.read(self, row)
        item.update({"inactive": flag(row.get("invalid")), "dynamic": flag(row.get("dynamic"))})
        return item

    def call(self, verb, attrs):
        row = next((row for row in self.raw() if row[".id"] == attrs.get(".id")), None)
        return flows.port(verb, {key: value for key, value in attrs.items() if key != ".id"}, row)


# ---- VRFs and IPv6 routes ----
class Vrf(Section):
    """The main table is a VRF of its own on the reference."""

    def rows(self):
        return [*({"_key": row[".id"], "name": row["name"], "disabled": flag(row.get("disabled")),
                   "interfaces": row.get("interfaces") or "none", "comment": row.get("comment") or None}
                  for row in management().rows_for(self.base)),
                {"_key": "*0", "_id": "*0", "name": "main", "builtin": "true", "disabled": "false", "interfaces": "all"}]

    def move(self, key, before):
        if key == "*0":
            raise EngineError("cannot change a dynamic or built-in item")
        super().move(key, None if before == "*0" else before)

    def add(self, values):
        if "interfaces" not in values:
            raise EngineError("missing value(s) of argument(s) interfaces")
        return super().add(values)

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if attrs.get("interfaces") == "":
            # A VRF without interfaces says so, as on the reference.
            raise EngineError("interfaces must be specified")
        if attrs.get("interfaces") == "none":
            attrs["interfaces"] = ""
        return attrs

    def remove(self, key):
        row = next(row for row in management().rows_for(self.base) if row[".id"] == key)
        if row.get("interfaces"):
            self.call("set", {".id": key, "interfaces": ""})
        try:
            super().remove(key)
        except Exception:
            if row.get("interfaces"):
                self.call("set", {".id": key, "interfaces": row["interfaces"]})
            raise


def delegated(prefix):
    """The interface whose DHCPv6 client got a prefix, as a property of the route that ends what is not used of it."""
    from openros_dhcp_edge import CLIENT, _load, _status
    try:
        return next(({"vrf-interface": row["interface"]} for row in _load()["tables"][CLIENT] if _status(row).get("prefix") == prefix), {})
    except (OSError, ValueError):
        return {}


class SixRoutes(Routes):
    """IPv6 routes. Linux counts its own metrics for connected ones, and has the route to itself in no table."""
    base = "ipv6/route"

    def rows(self):
        rows = super().rows()
        for row in rows:
            if row.get("connect") == "true":
                row["distance"] = "0"
            if row.get("blackhole") == "true" and (row.get("gateway") or "lo") == "lo":
                row.pop("gateway", None)  # Linux gives such a route to this interface.
                if row.get("dhcp") == "true":
                    row.update({"distance": "1", "immediate-gw": "", "_empty": ("immediate-gw",)}, **delegated(row["dst-address"]))
        if not any(row["dst-address"] == "::1/128" for row in rows):
            rows.append({"_key": "*lo", "_id": "*20000001", "dst-address": "::1/128", "dynamic": "true", "active": "true",
                         "inactive": "false", "connect": "true", "routing-table": "main", "distance": "0", "gateway": "lo",
                         "immediate-gw": "lo", "scope": "10", "target-scope": "5"})

        def place(row):
            network = ipaddress.ip_network(row["dst-address"], strict=False)
            return row.get("disabled") != "true", int(network.network_address), network.prefixlen
        return sorted(rows, key=place)

    def prepare(self, wanted, row, given):
        wanted.setdefault("dst-address", "::/0")
        if ":" not in wanted["dst-address"]:
            raise EngineError("an IPv4 route belongs in /ip route")
        return super().prepare(wanted, row, given)


# ---- live tables ----
def number(first, *words):
    """An id that stays the same as long as the thing it stands for."""
    return f"*{first | zlib.crc32(repr(words).encode()) >> 4:X}"


class View(Live):
    """A table that nobody can change. source: a function that gives rows in the names of the reference, each with the
    .id of the backend. What is not known, or not so, is left out."""
    owned = frozenset()

    def __init__(self, spec, source):
        super().__init__()
        self.spec, self.source = spec, source
        self.known = {*spec["props"], *(key for view in spec.get("views", {}).values() for key in view.get("order", ())),
                      *(key for group in spec.get("flags", ()) for _, key in group["f"])}

    def rows(self):
        result = []
        for row in self.source():
            item = {"_key": str(row[".id"]), "_id": row.get("_id") or number(FOREIGN, row[".id"])}
            for name, value in row.items():
                if name == "_empty" or name in row.get("_empty", ()):
                    item[name] = value
                elif name in self.known and value not in (None, "") and value is not False:
                    item[name] = plain(self.spec["props"].get(name, {}), "true" if value is True else value)
            result.append({name: value for name, value in item.items() if value is not None})
        return result


class Elsewhere(View):
    """A menu whose items are made in another one, or that nothing on this router can do. words: where, or why not."""

    def __init__(self, spec, source, words):
        super().__init__(spec, source)
        self.owned, self.words = frozenset(spec["props"]), words

    def add(self, values):
        raise EngineError(self.words)

    def set(self, key, values, changed):
        raise EngineError(self.words)


def renamed(rows, **names):
    """Rows with some of their properties under the name of the reference. _ stands for - and __ for a dot."""
    names = {new.replace("__", ".").replace("_", "-"): old for new, old in names.items()}
    return [{**row, **{new: old(row) if callable(old) else row.get(old) for new, old in names.items()}} for row in rows]


def own(prefix, device):
    """The IPv6 address of this router that a connected network belongs to, with its interface."""
    prefix = ipaddress.ip_network(re.sub("%[^/]*", "", prefix), strict=False)
    try:
        said = json.loads(network.command("ip", "-j", "-6", "addr", "show", "dev", device))
    except ValueError:
        return None
    return next((f"{address['local']}%{device}" for link in said for address in link.get("addr_info", ())
                 if ipaddress.ip_address(address["local"]) in prefix), None)


class RouteList(View):
    """The routes of all families, those that wait behind a better one too, and the interfaces."""
    owned = frozenset({"comment", "disabled"})
    SOURCES = ("static", *(name for name, _ in Routes.LEARNED.values()), "dhcp", "vpn")

    def __init__(self, spec):
        super().__init__(spec, self.listed)
        self.stores, self.owners, self.told = {"ip": Routes(), "ipv6": SixRoutes()}, {}, {}

    def listed(self):
        rows, self.owners = [], owners()
        self.told = {family: views.heard(routing._show, family) for family in self.stores
                     if any(key[:2] == ("bgp", family) for key in self.owners)}
        for family, store in self.stores.items():
            for route in store.rows():
                if route.get("connect") != "true" and not any(route.get(key) == "true" for key in self.SOURCES):
                    route["_other"] = "true"  # Something else on this router put it into the table of Linux.
                rows.append(self.item(family, store, route))
        def place(row):
            network = ipaddress.ip_network(re.sub("%[^/]*", "", row["dst-address"]), strict=False)
            return "disabled" not in row, network.version, int(network.network_address), network.prefixlen, int(row.get("distance") or 0)
        rows.sort(key=place)
        for row in rows:
            if row.get("connect") and row["afi"] == "ipv6":
                row["local-address"] = own(row["dst-address"], row["gateway"])
        live = up()
        for index, name in sorted(socket.if_nameindex()):
            if name in live and not re.match("pim6?reg", name):  # what the kernel makes for PIM is nobody's interface
                rows.append({".id": "link " + name, "_id": f"*{0x20180000 | index * 16:X}", "afi": "link", "active": "true",
                             "belongs-to": "interface", "contribution": "active", "distance": "0", "dst-address": name,
                             "routing-table": "main"})
        return rows

    def item(self, family, store, route):
        off = route.get("disabled") == "true"
        full = {".id": family + " " + route["_key"], "_id": route.get("_id"), "contribution": "(unknown)",
                **{key: route[key] for key in ("dst-address", "gateway", "comment", "disabled", "static") if route.get(key)}}
        if off:
            return full
        store.derive(route)
        active, way = route.get("active") == "true", route.get("immediate-gw")
        drop = route.get("blackhole") == "true"
        full.update({key: value for key, value in route.items() if key not in ("dynamic", "inactive", "_key", "_other", "is-is", "_label", "_derived")})
        full["_label"] = route.get("_label")
        full["isis"] = route.get("is-is")
        source = next((key for key in self.SOURCES if route.get(key) == "true"), "")
        source = {"is-is": "isis"}.get(source, source)
        full["belongs-to"] = "connected" if route.get("connect") else self.owners.get(
            (source, family, route.get("routing-table") or "main")) or source or "kernel"
        if source == "bgp":
            full.update(self.path(family, route))
        full.update({"afi": family, "contribution": "active" if active else "best-candidate" if way or drop else "unreachable"})
        if not active and not way and not drop:
            full["unreachable"] = "true"
        if not way:
            full.update({"immediate-gw": "", "_empty": ("immediate-gw",)})
        if route.get("static") == "true" and not drop:
            full.setdefault("scope", "30")
            full.setdefault("target-scope", "10")
        if route["dst-address"] == "fe80::/64" and route.get("gateway"):
            full["dst-address"] = f"fe80::%{route['gateway']}/64"
        if route.get("gateway") or drop:
            full["nexthop-id"] = number(0x20000000, "way", family, route["_key"])
            full["debug.fwp-ptr"] = "0x" + full["nexthop-id"][1:]
        return full

    def path(self, family, route):
        """What a peer said about a route, and which peer it was."""
        place = route.get("routing-table") or "main", route["dst-address"], (route.get("gateway") or "").partition("%")[0]
        for (*where, peer), path in self.told.get(family, {}).items():
            if (*where,) == place and ("bgp", family, place[0], peer) in self.owners:
                name, session = self.owners["bgp", family, place[0], peer]
                inner = path.get("pathFrom") == "internal"
                return {"belongs-to": name, "bgp.session": session, "bgp.as-path": path.get("path") or None,
                        "bgp.origin": str(path.get("origin") or "").lower(), "bgp.med": path.get("metric") or None,
                        "bgp.local-pref": path.get("locPrf") if inner else None}
        return {}

    def set(self, key, values, changed):
        family, _, ident = key.partition(" ")
        store = self.stores.get(family)
        route = next((row for row in store.rows() if row["_key"] == ident), {}) if store else {}
        if route.get("static") != "true":
            raise EngineError("only the routes of /ip/route and /ipv6/route can be changed")
        store.set(ident, values, changed)
        return key


# Where routes come from, with the number the reference has for it, and the place of a family in its counts.
ORIGINS = {"connected": 2, "interface": 11, "static": 3, "dhcp": 10, "vpn": 9, "modem": 20, "slaac": 25, "other": 22,
           "vpls-interface": 17, "rsvp-interface": 19, "cisco-bgp-vpls": 23, "bgp-vpls": 24}
PROTOCOLS = {"ospf": 6, "ldp": 13, "rip": 4, "isis": 26, "bgp": 8, "output": 7}
SYNTHETIC = {"interface", "vpls-interface", "rsvp-interface", "cisco-bgp-vpls", "bgp-vpls"}
PLACES = {"ip": 1, "ipv6": 2, "link": 9, "vpls": 10}


def owners():
    """What brings routes, under the name the reference lists them with: {(protocol, family, table): name}, and for BGP
    {(protocol, family, table, address of the peer): (name, session)}."""
    found, data = {}, windows.configured()
    for menu, protocol in ((policy.ROUTER, "ospf"), (policy.RIP_INSTANCE, "rip"), (policy.isis.INSTANCE, "isis")):
        for row in data.get(menu, ()):
            if row.get("disabled"):
                continue
            chosen = str(row.get("version") or row.get("afi") or "")
            for family in {"2": ("ip",), "3": ("ipv6",), "ipv4": ("ip",), "ipv6": ("ipv6",)}.get(chosen, ("ip", "ipv6")):
                found[protocol, family, windows.scope(row)["table"]] = row["name"]
    if any(not row.get("disabled") for row in data[policy.BGP]):
        for row in windows.session_rows():
            for family in str(row.get("local-afi") or "").split(",") if row["established"] else ():
                if family in ("ip", "ipv6"):
                    peer = row["remote-address"].partition("%")[0]
                    found["bgp", family, row["table"], peer] = f"bgp-{'IP' if family == 'ip' else 'IPv6'}-{peer}", row["name"]
    return found


def origins():
    """How many routes each source has, those that wait behind a better one included."""
    sources = [(name, name, number) for name, number in ORIGINS.items()]
    for key, name in owners().items():
        name = name[0] if key[0] == "bgp" else name
        if name not in (known for _, known, _ in sources):
            sources.append((name, name, PROTOCOLS[key[0]]))
        if key[0] == "bgp":
            # What goes out to the peer is a source of its own, which has no routes to offer.
            sources.append(("output " + name, "bgp-output-" + key[3], PROTOCOLS["output"]))
    counts = {key: [0] * 15 for key, _, _ in sources}
    for route in RouteList(menus()["routing/route"]).listed():
        if "afi" in route:
            counts.get(route["belongs-to"], counts["other"])[PLACES[route["afi"]]] += 1
    counts["vpls-interface"][PLACES["vpls"]] = sum(not row.get("disabled") for row in windows.configured()[policy.VPLS])
    labels = [row for row in bindings.remote_rows() if row.get("dynamic")]
    if labels:
        sources.append(("ldp-mapping", "ldp-mapping", PROTOCOLS["ldp"]))
        counts["ldp-mapping"] = [0, len(labels), *[0] * 13]
    never = dict.fromkeys(("abandoned", "attrs-merge", "attrs-updated", "hold", "stopping"), "false")
    return [{".id": key, "_id": f"*{0x20040000 + place:X}", "name": name, "instance-id": "1" if kind == PROTOCOLS["bgp"] else "0",
             "route-type": str(kind), "pid": "main", "publisher-idx": str(place), "route-count": ",".join(map(str, counts[key])),
             "total-route-count": str(sum(counts[key])), **never, "terminal": flag(name == "interface"),
             "synthetic": flag(name in SYNTHETIC or kind in (PROTOCOLS["ldp"], PROTOCOLS["output"]))}
            for place, (key, name, kind) in enumerate(sources)]


def memory():
    """What the routing programs keep, by the kind of object. FRR takes its memory from the C library, so it knows of no
    pages and of nothing that is set aside."""
    rows = []
    for row in {row["id"]: row for row in processes()}.values():  # ldpd has three, of which one answers
        said = windows.quiet(lambda: routing._vty(row["id"], "show memory"), "")
        for name, objects, size, used in re.findall(r"(?m)^(\S.*?)\s*:\s+(\d+)\s+(variable|\d+)\s+(\d+)\s+\d+\s+\d+\s*$", said):
            if objects != "0":
                rows.append({".id": (row["id"], name), "_id": f"*{len(rows) + 1:X}", "procid": row["id"], "name": name, "used": used, "objects": objects,
                             "object-size": size if size.isdecimal() else None})
    return rows


def up():
    """The interfaces that are on and have a link."""
    said = json.loads(network.command("ip", "-j", "link", "show", "up"))
    return {link["ifname"] for link in said if link.get("operstate") in ("UP", "UNKNOWN")}


def fallen(name):
    try:
        return Path("/sys/class/net", name, "carrier_down_count").read_text().strip()
    except OSError:
        return None


def nexthops():
    """The way out of every route, one for each."""
    numbers = {name: str(index) for index, name in socket.if_nameindex()}
    # How often each interface lost its link.
    flaps = {name: fallen(name) for name in numbers}
    seen, rows = {row["address"]: row for row in windows.nexthop_rows()}, []
    for route in RouteList(menus()["routing/route"]).listed():
        if "nexthop-id" not in route:
            continue
        gateway, way, drop = route.get("gateway") or "", route.get("immediate-gw") or "", route.get("blackhole") == "true"
        check, reachable = seen.get(gateway, {}), "unreachable" not in route
        row = {".id": route["nexthop-id"], "_id": route["nexthop-id"], "address": gateway, "bgp-vpn": "false",
               "afi": "bad" if drop else "link" if gateway in numbers else route["afi"],
               "check-gateway": check.get("check-gateway") or route.get("check-gateway") or "none",
               "gw-check-ok": flag(check.get("gateway-check-ok", True)), "interface-ok": flag(check.get("interface-ok", True)),
               "reachable": flag(reachable), "unresolved": "false",
               "scope": route.get("scope") or "30", "target-scope": route.get("target-scope") or "10"}
        if reachable:
            row.update({"immediate-gw.address": way, "immediate-gw.weight": "1", "immediate-gw.blackhole": flag(drop),
                        "immediate-gw.interface-idx": numbers.get(way.rpartition("%")[2]),
                        "immediate-gw.flap-count": flaps.get(way.rpartition("%")[2]), "immediate-gw.mpls-peer-id": "0",
                        # The reference writes the largest number for a way without a label.
                        "immediate-gw.mpls-label": route.get("_label") or str(2**32 - 1)})
        rows.append(row)
    return rows


def when(seconds):
    """A moment as the reference writes it, by the clock of the router."""
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(seconds)) if seconds else None


def sessions():
    """The BGP sessions, each value at the end it belongs to. A peer that never answered has none."""
    same = ("name", "instance", "established", "ibgp", "ebgp", "stopped", "limit-exceeded", "multihop", "use-bfd", "prefix-count",
            "hold-time", "keepalive-time")
    ends = {f"{end}.{key}": f"{end}-{key}" for end in ("local", "remote")
            for key in ("address", "as", "id", "afi", "capabilities", "eor", "gr-time")}
    other = {"local.messages": "tx-messages", "remote.messages": "rx-messages", "routing-table": "table",
             "input.filter": "input-filter", "input.allow-as": "allow-as-in", "output.filter-chain": "output-filter",
             "output.filter-select": "output-selection-policy", "output.network": "output-network",
             "output.default-originate": "default-originate", "output.default-prepend": "default-prepend",
             "output.remove-private-as": "remove-private-as"}
    known = [row for row in windows.session_rows() if row["met"] or row["stopped"] or row["limit-exceeded"]]
    process = next((row["pid"] for row in processes() if row["id"] == "bgpd"), None) if known else None
    moved = views.traffic(process) if any(row["established"] for row in known) else {}
    rows = []
    for row in known:
        found = {".id": row[".id"], **{key: row.get(key) for key in same}, **{new: row.get(old) for new, old in {**ends, **other}.items()}}
        if row["vrf"] == "default":
            found["routing-table"] = None
        else:
            found["vrf"] = row["vrf"]
        found["local.role"] = None if row["local-role"] in ("ibgp", "ebgp") else row["local-role"]
        found["local.cluster-id"] = row.get("cluster-id") or row.get("local-id")
        found["last-started"] = when(row.get("last-started"))
        found["last-stopped"] = when(time.time() - row["last-stopped"] / 1000) if row.get("last-stopped") else None
        if row["established"]:
            sent, came = moved.get(row.get("ends"), (None, None))
            found.update({"uptime": since("uptime")(row), "input.procid": process, "output.procid": process,
                          "local.bytes": sent, "remote.bytes": came})
        rows.append(found)
    return rows


def told(path):
    """An AS path in the words of the reference: runs of numbers in order, and sets of numbers that have none."""
    parts = []
    for ordered, mixed in re.findall(r"([^{}]+)|\{([^}]*)\}", path):
        numbers = re.findall(r"\d+(?:\.\d+)?", ordered or mixed)
        if numbers:
            parts.append(" ".join(("sequence" if ordered else "set", *numbers)))
    return " ".join(parts)


def advertisements():
    """What FRR sends to each peer with an established session."""
    rows = []
    for peer in windows.session_rows():
        for afi, words in (("ip", "ipv4 unicast"), ("ipv6", "ipv6 unicast")):
            if not peer.get("established") or afi not in str(peer.get("local-afi") or "").split(","):
                continue
            where, address = windows._peer(peer)
            said = windows.quiet(lambda: routing._show("bgpd", f"show bgp {where}{words} neighbors {address} advertised-routes json"), {})
            for prefix, route in ((said or {}).get("advertisedRoutes") or {}).items():
                if isinstance(route, dict):
                    # FRR lists the path as it has it, and puts the own number in front on the way to another AS.
                    path = " ".join(filter(None, (str(peer["local-as"]) if peer["ebgp"] else "", str(route.get("path") or ""))))
                    rows.append({".id": (peer["name"], prefix), "peer": peer["name"], "dst": alone(prefix), "afi": afi,
                                 # An unspecified next hop is this router itself.
                                 "nexthop": next((hop for hop in (route.get("nextHopGlobal"), route.get("nextHop"))
                                                  if hop and hop not in ("0.0.0.0", "::")), peer.get("local-address")),
                                 "as-path": told(path), "local-pref": None if peer["ebgp"] else route.get("locPrf"),
                                 "med": route.get("metric") or None,
                                 "origin": {"igp": "0", "egp": "1"}.get(str(route.get("origin") or "").lower(), "2")})
    return rows


def forwarding():
    """What the kernel does with a label. The way out is one text on the reference."""
    from openros_mpls import FORWARD
    rows = []
    for row in management().rows_for(FORWARD):
        label = str(row.get("out-label") or "").split("/")[0]
        label = {"": "impl-null", "0": "expl-null", "2": "expl-null"}.get(label, label)
        way = [f"label={label}", *([f"nh={row['nexthops']}"] if row.get("nexthops") else []), f"interface={row.get('interface')}"]
        rows.append({**row, "prefix": alone(row.get("prefix")), "ldp": row.get("type") == "ldp", "vpls": row.get("type") == "vpls",
                     "nexthops": "{ " + "; ".join(way) + " }", "interface": None})
    rows += [{".id": row[".id"], "label": row["label"], "type": "vpls", "vpls": True} for row in wires("local") if not row["inactive"]]
    return rows


def chains():
    names = dict.fromkeys(row["chain"] for row in windows.configured()[policy.FILTER] if not row.get("disabled"))
    return [{".id": name, "name": name, "dynamic": True} for name in names]


def lasting(key, unit=MILLISECOND):
    return lambda row: compact(int(row[key]) * unit) if str(row.get(key) or "").isdecimal() else None


def agreed(key):
    """A delay of PIM: the one agreed with the neighbors, or the own one as long as there are none."""
    def read(row):
        value = str(row.get("effective-" + key) or row.get(key) or "").removesuffix("ms")
        return compact(int(value) * MILLISECOND) if value.isdecimal() else None
    return read


def since(key):
    return lambda row: compact(windows._seconds(row[key]) * SECOND) if row.get(key) not in (None, "") else None


def located(key):
    return lambda row: windows.at(row, key)


def pim(path, **names):
    return lambda: renamed(routing.read(policy.multicast.BASE + "/" + path), **names)


def announced():
    """The rendezvous points that a bootstrap router told."""
    rows = [row for row in routing.read(policy.multicast.BASE + "/rp-set") if row.get("rp-priority") is not None]
    return renamed(rows, rp__address="rp-address", rp__priority="rp-priority", rp__timeout=since("rp-timeout"))


DELAYS = {"propagation_delay": agreed("propagation-delay"), "override_interval": agreed("override-interval")}
def processes():
    """The programs that do the routing. Linux counts their memory and their time."""
    rows, tick = [], os.sysconf("SC_CLK_TCK")
    for entry in Path("/proc").iterdir():
        try:
            program = Path(os.readlink(entry / "exe")).name if entry.name.isdecimal() else ""
            if program not in commands.PROGRAMS:
                continue
            spent = (entry / "stat").read_text().rpartition(")")[2].split()
            sizes = {line.split(":")[0]: int(line.split()[1]) * 1024 for line in (entry / "smaps_rollup").read_text().splitlines()[1:]}
        except (OSError, ValueError, IndexError):
            continue  # It ended meanwhile.
        rows.append({".id": program + entry.name, "_id": f"*{int(entry.name):X}", "tasks": commands.PROGRAMS[program], "id": program, "pid": entry.name,
                     "rpid": spent[1], "vms": spent[20], "pss": sizes["Pss"], "rss": sizes["Rss"],
                     "private-mem-blocks": sizes["Private_Clean"] + sizes["Private_Dirty"],
                     "shared-mem-blocks": sizes["Shared_Clean"] + sizes["Shared_Dirty"],
                     "process-time": compact(int(spent[11]) * SECOND // tick), "kernel-time": compact(int(spent[12]) * SECOND // tick)})
    return sorted(rows, key=lambda row: int(row["pid"]))


def database():
    """The OSPF link states, with their contents in lines of name=value."""
    def hexadecimal(key, digits=0):
        return lambda row: f"0x{int(row[key]):0{digits}X}" if str(row.get(key) or "").isdecimal() else row.get(key)
    rows = renamed(windows.lsa_rows(), self_originated="self", checksum=hexadecimal("checksum"), sequence=hexadecimal("sequence", 8))
    return [{key: value for key, value in row.items() if key not in ("flushing", "link-instance-id")} for row in rows]


def listeners():
    """The RIP neighbors. ripd counts what was wrong with their packets, and not how many came."""
    rows = windows.rip_neighbor_rows()
    said = json.loads(network.command("ip", "-j", "addr", "show", "up")) if rows else []
    nets = [(ipaddress.ip_interface(f"{address['local']}/{address['prefixlen']}").network, link["ifname"])
            for link in said for address in link.get("addr_info", ()) if address.get("local")]

    def placed(address):
        """An address with the interface it is on. Every interface has the network of the link-local ones."""
        found = [name for net, name in nets if ipaddress.ip_address(address) in net]
        return f"{address}%{found[0]}" if len(found) == 1 else address
    return [{key: value for key, value in {**row, "address": placed(row["address"]), "last-update": since("last-update")(row)}.items()
             if value or not key.endswith("-bad")} for row in rows]


def joined():
    """The groups with a shared tree. Of one whose rendezvous point is this router, nothing else is to be told."""
    rows = routing.read(policy.multicast.BASE + "/uib-g")
    said = json.loads(network.command("ip", "-j", "addr", "show")) if rows else []
    here = {address.get("local") for link in said for address in link.get("addr_info", ())}
    return [{**row, "rp-local": True, "rp": None, "rpf": None} if row.get("rp") in here else {**row, "rpf": windows.at(row, "rib-next-hop")}
            for row in rows]


def adjacencies():
    """The OSPF neighbors. Lists with nothing in them are not shown."""
    lists = ("ls-retransmits", "ls-requests", "db-summaries")
    return [{key: value for key, value in {
        **row, "address": row["address"].partition("%")[0], "adjacency": since("adjacency")(row), "timeout": since("timeout")(row),
        **{key: row.get(key + "-address") or row.get(key) for key in ("dr", "bdr")}}.items() if value or key not in lists}
        for row in windows.ospf_neighbor_rows()]


def live_isis(name):
    """What isisd knows, with the names of the levels in front as the reference has them."""
    def rows():
        return [{"dynamic": True, **{re.sub(r"^(l[12])-", r"\1.", key): value for key, value in row.items()},
                 **({"inactive": flag(row["inactive"])} if name == "lsp" else {})} for row in routing.read("routing/isis/" + name)]
    return rows


VIEWS = {
    "routing/nexthop": nexthops, "routing/filter/chain": chains, "routing/stats/process": processes, "routing/stats/origin": origins,
    "routing/stats/memory": memory,
    "routing/bgp/session": sessions, "routing/bgp/advertisements": advertisements,
    "routing/ospf/neighbor": adjacencies,
    "routing/ospf/lsa": database,
    "mpls/forwarding-table": forwarding,
    "routing/rip/neighbor": listeners,
    "routing/bfd/session": lambda: renamed(
        windows.bfd_rows(), multihop=lambda row: flag(row.get("multihop")), uptime=since("uptime"), desired_tx_interval=lasting("desired-tx"), actual_tx_interval=lasting("actual-tx"),
        required_min_rx=lasting("required-rx"), remote_min_rx=lasting("remote-rx"), remote_min_tx=lasting("remote-tx"),
        hold_time=lasting("hold-time")),
    "routing/rpki/session": windows.rpki_rows,
    **{f"routing/isis/{name}": live_isis(name) for name in ("interface", "neighbor", "lsp")},
    "routing/pimsm/interface": pim("interface", designated_router="dr", priority=lambda row: None, dynamic=lambda row: True, **DELAYS),
    "routing/pimsm/neighbor": pim("neighbor", address=located("address"), timeout=since("timeout"), **DELAYS),
    "routing/pimsm/uib-g": joined,
    "routing/pimsm/uib-sg": pim("uib-sg", rpf=located("rib-next-hop"), spt_bit="spt",
                                keepalive=lambda row: bool(windows._seconds(row.get("keepalive-timer")))),
    "routing/pimsm/bsr": pim("bsr", dynamic=lambda row: True, state=lambda row: str(
        row.get("state") or "").lower().removeprefix("bsr_").replace("_", "-")),
    "routing/pimsm/bsr/rp-set": announced,
}


class RoutingSettings(Section):
    refused = reasons(connected_in_chain="Linux makes the connected routes itself",
                      dynamic_in_chain="the routes of DHCP and PPP do not go through FRR")

    def __init__(self, name, spec, page):
        super().__init__(name, spec, page)
        self.owned |= {"policy-rules"}

    def rows(self):
        row, = windows.settings_rows()
        return [{"_key": "", "policy-rules": row["order"], "single-process": "false",
                 **{key: str(row[key]) for key in self.names if key.startswith("check-gateway") and row.get(key) not in (None, "")}}]

    def set(self, key, values, changed):
        names = {"policy-rules": "order"}
        if "policy-rules" in changed and {*filter(None, values.get("policy-rules", "").split(","))} - {*windows.chains()}:
            raise EngineError("input does not match any value of chain")
        windows.settings_change("set", {names.get(name, name): values.get(name, "") for name in changed}, None)
        return ""


class ProxySettings(Section):
    refused = reasons(query_interval="igmpproxy asks every 125 seconds",
                      query_response_interval="igmpproxy waits 10 seconds for an answer")


class ProxyInterface(Protocol):
    """The proxy works as soon as one interface leads to the source and another one to the listeners."""

    def raw(self):
        return windows.proxy_rows()

    def rows(self):
        found = {row[".id"] for row in self.raw() if row.get("dynamic")}
        return [{"alternative-subnets": "", "_empty": ("alternative-subnets",), "_verbose": ("alternative-subnets",), **row,
                 **({"dynamic": "true"} if row["_key"] in found else {})} for row in super().rows()]

    def call(self, verb, attrs):
        row = next((row for row in self.raw() if row[".id"] == attrs.get(".id")), None)
        return windows.proxy_change(verb, {key: value for key, value in attrs.items() if key != ".id"}, row)


def graph(values, rows):
    text = commands.dot(nexthops())
    return [{"dot": text}] if values.get("as-value") else Rendered(text)


ELSEWHERE = {
    "routing/fantasy": (list, "FRR does not make up routes"),
    "routing/igmp-proxy/mfc": (lambda: [{**row, "dynamic": True} for row in management().rows_for("routing/igmp-proxy/mfc")],
                               "the proxy learns these routes from the listeners and takes none by hand"),
    "routing/ospf/interface": (windows.ospf_interface_rows, "FRR runs OSPF where /routing/ospf/interface-template says"),
}
ITEMS = ("numbers",)
COMMANDS = {
    "routing": {"discourse": (commands.discourse, (), ("as-value", "chain", "dsts", "raw", "select"))},
    "routing/bgp/session": {
        "refresh": (commands.again("in"), ITEMS), "resend": (commands.again("out"), ITEMS),
        "stop": (commands.stop, ITEMS), "clear": (commands.clear, ITEMS),
        "dump-saved-advertisements": (commands.save_told, ITEMS)},
    "routing/filter": {
        "sync": (commands.sync, (), ("as-value",)),
        "test-as-path-regexp": (commands.test_path, (), ("as-path", "as-value", "regexp")),
        "filter-wizard": (commands.wizard, (), commands.WIZARD)},
    "routing/nexthop": {"dump-dot": (graph, ())},
    "routing/rpki": {"rpki-check": (commands.rpki_check, ()), "rpki-query": (commands.rpki_query, ())},
    "routing/stats/process": {"kill": (commands.kill, ITEMS)},
    "mpls/traffic-eng/tunnel": {"reoptimize": (commands.reoptimize, ())},
}
STORES = {
    "routing/settings": RoutingSettings, "routing/igmp-proxy": ProxySettings, "routing/igmp-proxy/interface": ProxyInterface,
    "ip/vrf": Vrf, "routing/table": Tables, "routing/rule": Rules, "routing/id": RouterId,
    "routing/bgp/instance": Instance, "routing/bgp/template": Template, "routing/bgp/connection": Connection,
    "routing/bgp/vpn": Vpn, "routing/bgp/evpn": Evpn,
    "routing/ospf/instance": OspfInstance, "routing/ospf/area": Area, "routing/ospf/area/range": Protocol,
    "routing/ospf/interface-template": Protocol, "routing/ospf/static-neighbor": StaticNeighbor,
    "routing/rip/instance": RipInstance, "routing/rip/interface-template": RipTemplate, "routing/rip/static-neighbor": Protocol,
    "routing/rip/keys": RipKey,
    "routing/bfd/configuration": Bfd,
    "routing/filter/rule": FilterRule, "routing/filter/select-rule": SelectRule, "routing/filter/num-list": Protocol,
    "routing/filter/community-list": Communities, "routing/filter/community-ext-list": Communities,
    "routing/filter/community-large-list": Communities,
    "routing/rpki": Scoped,
    "routing/isis/instance": Isis, "routing/isis/interface-template": IsisTemplate,
    "routing/pimsm/instance": PimInstance, "routing/pimsm/interface-template": PimTemplate, "routing/pimsm/static-rp": Rendezvous,
    "routing/pimsm/bsr/candidate": Candidate, "routing/pimsm/bsr/rp-candidate": Rendezvous, "routing/gmp": Join,
    "mpls/ldp": Ldp, "mpls/ldp/interface": LdpInterface, "mpls/ldp/neighbor": LdpNeighbor,
    "mpls/ldp/accept-filter": LdpFilter, "mpls/ldp/advertise-filter": LdpFilter,
    "mpls/ldp/local-mapping": Mapping, "mpls/ldp/remote-mapping": RemoteMapping,
    "mpls/interface": LabelInterface, "mpls/settings": LabelSettings, "mpls/mangle": Mangle,
    "mpls/traffic-eng/interface": ReservedLink, "mpls/traffic-eng/path": ReservedPath, "mpls/traffic-eng/tunnel": Tunnel,
    "openflow": Switch, "openflow/port": SwitchPort,
}


def stores():
    registry, known = management().sections.registry(), menus()
    return {"ipv6/route": SixRoutes(), "routing/route": RouteList(known["routing/route"]),
            **{name: View(known[name], source) for name, source in VIEWS.items()},
            **{name: Elsewhere(known[name], *what) for name, what in ELSEWHERE.items()},
            **{name: kind(name, known[name], registry[known[name].get("backend", {}).get("menu", name)])
               for name, kind in STORES.items()}}
