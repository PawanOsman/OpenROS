# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The menus the command engine serves.

Each menu has rules: what a row derives from the system and what is checked before a row is kept.
A live store joins the rules to the OpenROS backend that keeps the rows, and names the properties
that backend owns. The engine refuses any other property that is set to more than its default.
"""
import datetime
from functools import lru_cache
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import zlib

from openros_engine import HELD, EngineError, Incomplete, compact, menus, parse, unsupported
from openros_script import nanoseconds


def flag(value):
    return "true" if value in (True, "true", "yes") else "false"


class System:
    """What the running system reports. The unit tests put a fixed one in its place."""

    def interfaces(self):
        seen = getattr(HELD, "seen", None)
        if seen is None:
            return self.look()
        if "interfaces" not in seen:
            seen["interfaces"] = self.look()
        return seen["interfaces"]

    def look(self):
        found = {}
        for path in sorted(Path("/sys/class/net").iterdir()):
            def read(name, path=path):
                try:
                    return (path / name).read_text().strip()
                except OSError:
                    return ""
            bridge = (path / "bridge").is_dir()
            up = int(read("flags") or "0", 16) & 1
            found[path.name] = {"mac": read("address").upper(), "mtu": read("mtu"), "bridge": bridge,
                                "running": bool(up and (read("carrier") == "1" or bridge)),
                                "master": os.path.basename(os.path.realpath(path / "master"))
                                if (path / "master").exists() else ""}
            if bridge:
                found[path.name].update({name: read("bridge/" + name) for name in (
                    "stp_state", "vlan_filtering", "multicast_snooping", "ageing_time")})
        import openros_vrrp
        for row in openros_vrrp.rows():
            if openros_vrrp.own(row):
                # It has a device only while keepalived runs it.
                found.setdefault(row["name"], {"mac": openros_vrrp.mac(row), "mtu": "1500", "bridge": False, "running": False, "master": ""})
        from openros_interfaces import wires
        from openros_mpls_pw import _port_mac
        for row in wires().values():
            # Nor has a wire one before both of its ends agree on the labels.
            found.setdefault(row["name"], {"mac": _port_mac(row).upper(), "mtu": str(row["mtu"]), "bridge": False, "running": False, "master": ""})
        from openros_ppp_follow import dialed
        for name in dialed():
            # And none for a link that is not connected.
            found.setdefault(name, {"mac": "", "mtu": "", "bridge": False, "running": False, "master": ""})
        return found

    def now(self):
        return datetime.datetime.now()


# Rules, the same for a live store and for a store in memory.

class Rules:
    engine, system = None, None
    owned = frozenset()

    def derive(self, row):
        pass

    def prepare(self, wanted, row, given):
        return wanted

    def others(self, row):
        return [item for item in self.rows() if row is None or item["_key"] != row["_key"]]

    def drop(self, row):
        self.remove(row["_key"])

    def move(self, key, before):
        raise EngineError("this menu keeps no order")


class AddressRules(Rules):
    def derive(self, row):
        face = ipaddress.ip_interface(row["address"])
        row.setdefault("network", str(face.network.network_address))
        if row.get("disabled") == "true":
            row["netmask"] = str(face.netmask)
        links = self.system.interfaces()
        row.setdefault("actual-interface", links.get(row["interface"], {}).get("master") or row["interface"])
        if row.get("disabled") != "true" and not links.get(row["actual-interface"], {}).get("running", True):
            row["invalid"] = "true"

    def prepare(self, wanted, row, given):
        face = ipaddress.ip_interface(wanted.get("address") or "0.0.0.0")
        if "netmask" in given and (row is None or "address" in given) and face.network.prefixlen == face.max_prefixlen:
            face = ipaddress.ip_interface(f"{face.ip}/{given['netmask']}")
            wanted["address"] = str(face)
        if "address" in wanted and face.version != 4:
            raise EngineError("an IPv6 address belongs in /ipv6 address")
        if face.network.prefixlen < 32 or not wanted.get("network"):
            # Only an address without a network of its own can name the other end of a link.
            wanted["network"] = str(face.network.network_address)
        for key in ("netmask", "broadcast"):
            wanted.pop(key, None)
        if wanted.get("interface") and wanted["interface"] not in self.system.interfaces():
            raise EngineError(f"input does not match any value of interface ({wanted['interface']})")
        if any(item["address"] == wanted.get("address") and item["interface"] == wanted.get("interface")
               for item in self.others(row)):
            raise EngineError("this address is already on the interface")
        return wanted


class PoolRules(Rules):
    def derive(self, row):
        total = 0
        for part in filter(None, row.get("ranges", "").split(",")):
            low, high = self.bounds(part)
            total += high - low + 1
        used = int(row.get("used", "0"))
        row.update({"total": str(total), "used": str(used), "available": str(total - used)})

    @staticmethod
    def bounds(part):
        if "/" in part:
            network = ipaddress.ip_network(part)
            return int(network.network_address), int(network.broadcast_address)
        low, _, high = part.partition("-")
        return int(ipaddress.ip_address(low)), int(ipaddress.ip_address(high or low))

    def prepare(self, wanted, row, given):
        last = None
        for low, high in sorted(map(self.bounds, filter(None, wanted.get("ranges", "").split(",")))):
            if last is not None and low <= last:
                raise EngineError("the ranges of a pool cannot overlap")
            last = high
        # A pool may name itself. The name it had before the change does not count.
        name = wanted.get("name") if row else None
        if name and "next-pool" not in given and wanted.get("next-pool") == row["name"]:
            wanted["next-pool"] = name
        names = {item["name"] for item in self.others(row)} | {name}
        if wanted.get("next-pool") == "none":
            del wanted["next-pool"]
        elif "next-pool" in wanted and wanted["next-pool"] not in names:
            raise EngineError(f"input does not match any value of next-pool ({wanted['next-pool']})")
        return wanted


class RouteRules(Rules):
    COMPUTED = (("routing-table", "main"), ("distance", "1"), ("scope", "30"), ("target-scope", "10"))

    def derive(self, row):
        # A disabled route is not in any table, so it lists only what was set on it.
        given = row.get("_explicit", ())
        if row.get("disabled") == "true":
            for key, value in self.COMPUTED:
                if row.get(key) == value and key not in given:
                    del row[key]
        elif "disabled" in given:
            row["disabled"] = "false"
        if row.get("dst-address") in ("0.0.0.0/0", "::/0") and "dst-address" not in given:
            # An export leaves out what nobody typed.
            row["_derived"] = [*row.get("_derived", ()), "dst-address"]
        self.settle(row)

    @staticmethod
    def settle(row):
        """How the reference lists a route of the user's that is in no table, and one that drops packets."""
        if row.get("static") != "true" or row.get("disabled") == "true":
            return
        if row.get("blackhole") == "true":
            row.update({"immediate-gw": "", "_empty": ("immediate-gw",)})
            for key in ("scope", "target-scope"):
                row.pop(key, None)
        elif row.get("inactive") == "true":
            row.pop("active", None)
            row.update({"immediate-gw": "", "gateway": row.get("gateway", ""), "_empty": ("gateway", "immediate-gw")})

    def prepare(self, wanted, row, given):
        wanted.setdefault("dst-address", "0.0.0.0/0")
        gateway = wanted.get("gateway", "")
        if gateway and gateway.rpartition("%")[2] not in self.system.interfaces():
            try:
                ipaddress.ip_address(gateway)
            except ValueError:
                raise EngineError(f"input does not match any value of gateway ({gateway})") from None
        if wanted.get("blackhole") == "false":
            del wanted["blackhole"]
        if wanted.get("disabled") == "false":
            del wanted["disabled"]
        return wanted


class FilterRules(Rules):
    def derive(self, row):
        # A rule reports disabled when it is, or when the property was set on it.
        if "disabled" in row.get("_explicit", ()):
            row.setdefault("disabled", "false")
        elif row.get("disabled") == "false":
            del row["disabled"]

    def prepare(self, wanted, row, given):
        if wanted.get("disabled") == "false":
            del wanted["disabled"]
        if wanted.get("layer7-protocol"):
            # OpenROS has no layer 7 patterns, so no name can match one.
            raise EngineError(f"input does not match any value of layer7-protocol ({wanted['layer7-protocol']})")
        if wanted.get("tls-host") and wanted.get("protocol") != "tcp":
            raise EngineError("tls-host needs protocol tcp")
        if wanted.get("action") == "jump" and not wanted.get("jump-target"):
            raise EngineError("action=jump needs a jump-target")
        if given.get("nth") and re.fullmatch(r"\d+(,0)?", given["nth"].removeprefix("!")):
            raise EngineError("failure: nth_every and nth_packet must be > 0")
        if wanted.get("reject-with") == "tcp-reset" and wanted.get("protocol") != "tcp" and wanted.get("action") == "reject":
            raise EngineError("failure: can do reject with tcp reset only on tcp protocol")
        if any(key in wanted for key in ("src-port", "dst-port", "port")) and \
                wanted.get("protocol") not in ("tcp", "udp", "sctp", "dccp", "udp-lite"):
            raise EngineError("failure: ports can be specified if proto is tcp,udp,udp-lite,dccp,sctp")
        for key in ("src-address", "dst-address"):
            value = wanted.get(key, "").removeprefix("!")
            try:
                for part in filter(None, value.split("-")):
                    ipaddress.ip_network(part, strict=False)
            except ValueError:
                raise EngineError(f"invalid value for argument {key}") from None
        return wanted


class AddressListRules(Rules):
    NAME = re.compile(r"(?=.{1,253}$)[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63})*\.?")

    @staticmethod
    def written(value):
        """An address as the router keeps it: 10.0.0.0/24 for 10.0.0.5/24 and for the whole range. Others as they are."""
        first, dash, last = value.partition("-")
        try:
            if not dash:
                return str(ipaddress.IPv4Network(value, strict=False)).removesuffix("/32")
            nets = list(ipaddress.summarize_address_range(ipaddress.IPv4Address(first), ipaddress.IPv4Address(last)))
        except ValueError:
            return value
        return str(nets[0]).removesuffix("/32") if len(nets) == 1 else value

    @staticmethod
    @lru_cache(65536)
    def kind(value):
        """What an entry holds: a network, a range of addresses or a DNS name. None when it is none of them."""
        try:
            ipaddress.IPv4Network(value)
            return "network"
        except ValueError:
            pass
        first, dash, last = value.partition("-")
        if dash:
            try:
                ipaddress.IPv4Address(first), ipaddress.IPv4Address(last)
                return "range"
            except ValueError:
                pass
        return "name" if AddressListRules.NAME.fullmatch(value) else None

    @staticmethod
    def mark(row):
        return row.get("list"), row.get("address", "").lower()

    def taken(self, wanted, row):
        """Whether the list has another entry with this address."""
        return any(self.mark(other) == self.mark(wanted) and "/" not in other["_key"] for other in self.others(row))

    def found(self, name):
        """The addresses the router last found for a DNS name, and when."""
        return [], self.system.now()

    def named(self, rows):
        """The entries the router adds itself: one for each address a DNS name of an enabled entry stands for."""
        extra = []
        for row in rows:
            if row.get("disabled") != "true" and self.kind(row.get("address", "")) == "name":
                addresses, when = self.found(row["address"])
                extra += [{"_key": f"{row['_key']}/{address}", "list": row["list"], "address": address,
                           "comment": row["address"], "dynamic": "true",
                           "creation-time": f"{when:%Y-%m-%d %H:%M:%S}"} for address in addresses]
        return extra

    def derive(self, row):
        # An entry with a timeout is one the router will remove, so it is dynamic.
        if row.get("timeout"):
            row["dynamic"] = "true"

    @staticmethod
    def own(row):
        if row is not None and "/" in row["_key"]:
            raise EngineError("the router keeps this entry for a DNS name, change the entry with the name")

    def prepare(self, wanted, row, given):
        self.own(row)
        if row is None:
            wanted.setdefault("address", "0.0.0.0")
        address = wanted.get("address", "")
        if not address:
            raise EngineError("missing value(s) of argument(s) address")
        address = wanted["address"] = self.written(address)
        if self.kind(address) is None:
            raise EngineError(f"failure: {address} is not a valid dns name")
        if self.taken(wanted, row):
            raise EngineError("failure: already have such entry")
        if row is None:
            wanted["creation-time"] = f"{self.system.now():%Y-%m-%d %H:%M:%S}"
        return wanted


class BridgeRules(Rules):
    def derive(self, row):
        info = self.system.interfaces().get(row.get("name"), {})
        row["running"] = flag(info.get("running") and row.get("disabled") != "true")
        if info.get("mac"):
            row["mac-address"] = info["mac"]
        if row["running"] == "true":
            row.update({"actual-mtu": info.get("mtu") or "1500", "l2mtu": info.get("l2mtu", "65535")})


class VlanRules(Rules):
    def derive(self, row):
        info = self.system.interfaces().get(row.get("name"), {})
        row["running"] = flag(info.get("running") and row.get("disabled") != "true")
        row["mac-address"] = info.get("mac") or "00:00:00:00:00:00"
        if row["running"] == "true" and info.get("l2mtu"):
            row["l2mtu"] = info["l2mtu"]

    def prepare(self, wanted, row, given):
        if wanted.get("interface") and wanted["interface"] not in self.system.interfaces():
            raise EngineError(f"input does not match any value of interface ({wanted['interface']})")
        if wanted.get("interface") == "lo":
            raise EngineError("a VLAN cannot use the loopback interface")
        return wanted


class ListRules(Rules):
    BUILTIN = (("all", "contains all interfaces"), ("none", "contains no interfaces"),
               ("dynamic", "contains dynamic interfaces"), ("static", "contains static interfaces"))

    def builtin(self):
        return [{"_key": "builtin " + name, "_id": f"*{0x2000000 + at:X}", "name": name, "comment": comment,
                 "builtin": "true"} for at, (name, comment) in enumerate(self.BUILTIN)]

    def prepare(self, wanted, row, given):
        lists = {item["name"]: item for item in self.rows()}
        parts = {key: list(filter(None, wanted.get(key, "").split(","))) for key in ("include", "exclude")}
        for key, names in parts.items():
            for name in names:
                # A list that is gone left its number behind.
                if name not in lists and (row is None or name not in row.get(key, "").split(",")):
                    raise EngineError(f"input does not match any value of {key}-list ({name})")
        name, seen, ahead = row["name"] if row is not None else wanted.get("name"), set(), [*parts["include"], *parts["exclude"]]
        while ahead:
            other = ahead.pop()
            if other == name:
                raise EngineError("failure: list dependency loop")
            if other in lists and other not in seen:
                seen.add(other)
                ahead += [part for key in parts for part in lists[other].get(key, "").split(",") if part]
        if wanted.get("name") in self.system.interfaces() and (row is None or row["name"] != wanted["name"]):
            raise EngineError("failure: already have interface with such name")
        return wanted


class MemberRules(Rules):
    def prepare(self, wanted, row, given):
        every = {item["name"]: item.get("builtin") == "true" for item in self.engine.stores["interface/list"].rows()}
        if every.get(wanted.get("list")):
            raise EngineError("failure: cannot add to builtin list")
        lists = every.keys()
        # A member whose list was removed keeps the number of the list and can still be changed.
        if wanted.get("list") and wanted["list"] not in lists and (row is None or wanted["list"] != row.get("list")):
            raise EngineError(f"input does not match any value of list ({wanted['list']})")
        if wanted.get("interface") and wanted["interface"] not in self.system.interfaces():
            raise EngineError(f"input does not match any value of interface ({wanted['interface']})")
        if any(item["list"] == wanted.get("list") and item["interface"] == wanted.get("interface")
               for item in self.others(row)):
            raise EngineError("this interface is already in the list")
        return wanted


class ServiceRules(Rules):
    def prepare(self, wanted, row, given):
        # The reference takes the allowed networks under an older name as well.
        if "address" in wanted:
            if "available-from" in given:
                raise EngineError("give address or available-from, they are the same property")
            wanted["available-from"] = wanted.pop("address")
        return wanted


class SchedulerRules(Rules):
    @staticmethod
    def listed(row):
        """The reference lists a schedule that has nothing to run with an empty on-event."""
        if not row.get("on-event") and "on-event" not in row.get("_hidden", ()):
            row["on-event"], row["_empty"], row["_verbose"] = "", ("on-event",), ("on-event",)
        return row


# Live stores.

def management():
    import openros_management
    return openros_management


class Live(Rules):
    def __init__(self):
        self.system = System()
        self.refs = {}


class Identity(Live):
    owned = frozenset({"name"})

    def rows(self):
        return [{"_key": "", "name": management().rows_for("system/identity")[0]["name"]}]

    def set(self, key, values, changed):
        if "name" in changed:
            management().change("system/identity", "set", {"name": values.get("name", "")})
        return ""


class Unset(Live):
    """A settings menu OpenROS has no backend for. It lists the defaults and accepts only them."""

    def rows(self):
        return [{"_key": ""}]

    def set(self, key, values, changed):
        return ""


class Dns(Live):
    limits = ("max-udp-packet-size", "query-server-timeout", "query-total-timeout", "max-concurrent-queries",
              "max-concurrent-tcp-sessions", "cache-size", "cache-max-ttl", "address-list-extra-time", "use-doh-server",
              "doh-max-server-connections", "doh-max-concurrent-queries", "doh-timeout", "vrf")
    owned = frozenset({"servers", "allow-remote-requests", "verify-doh-cert", *limits})

    def rows(self):
        from openros_dns_static import warning
        row = management().rows_for("ip/dns")[0]
        said = warning(row)
        return [{"_key": "", **({".about": said} if said else {}), "servers": ",".join(row.get("servers") or []),
                 "_anew": ("allow-remote-requests",) if row.get("answers") == "dhcp-servers" else (),
                 "verify-doh-cert": flag(row.get("verify-doh-cert")),
                 "dynamic-servers": ",".join(row.get("dynamic-servers") or []),
                 "allow-remote-requests": flag(row.get("allow-remote-requests")),
                 **{name: str(row[name]) for name in (*self.limits, "cache-used") if name in row}}]

    def set(self, key, values, changed):
        if changed:
            words = {**values, "allow-remote-requests": "yes" if values.get("allow-remote-requests") == "true" else "no"}
            management().cli("ip", "dns", "set", *(f"{name}={words.get(name, '')}" for name in sorted(changed)))
        return ""


class DnsStatic(Live):
    data = ("address", "cname", "forward-to", "mx-preference", "mx-exchange", "ns", "srv-priority", "srv-weight", "srv-port",
            "srv-target", "text")
    owned = frozenset({"name", "regexp", "type", "ttl", "disabled", "comment", "match-subdomain", "address-list", *data})
    # What a record cannot do without. The router keeps one that has none, and answers with it when it is complete.
    needs = {"A": "address", "AAAA": "address", "CNAME": "cname", "MX": "mx-exchange", "NS": "ns", "SRV": "srv-target"}

    def lacks(self, values):
        """The value a record waits for."""
        from openros_dns_static import FIELDS
        kind = values.get("type") or next((kind for kind, fields in FIELDS.items() if any(values.get(key) for key in fields)), "A")
        need = self.needs.get(kind)
        return need if need and not values.get(need) else None

    def derive(self, row):
        if row.get("type") == "A" and not row.get("address"):
            row.update({"type": "(unknown)", "_derived": ("type",)})

    def rows(self):
        rows = []
        for row in management().rows_for("ip/dns/static"):
            # Numbered by the engine: a record that waited for its data has a number before the backend has the record.
            item = {"_key": row[".id"], "type": row.get("type", "A"), "disabled": flag(row.get("disabled"))}
            if row.get("dynamic"):
                item["dynamic"] = "true"
            try:
                item["ttl"] = compact(nanoseconds(str(row.get("ttl", "1d"))))
            except ValueError:
                item["ttl"] = str(row.get("ttl"))
            for key in ("name", "regexp", "comment", "address-list", *self.data):
                if row.get(key):
                    item[key] = str(row[key])
            if item["type"] == "TXT":
                # A text can be empty, and is shown then.
                item["text"] = row.get("text", "")
            if row.get("match-subdomain"):
                item["match-subdomain"] = "true"
            if "*" in row.get("name", ""):
                item[".about"] = "The * is a plain character here. Use match-subdomain for all names below a name"
            rows.append(item)
        return rows

    def prepare(self, wanted, row, given):
        from openros_dns_static import edited
        if row is not None and row["_key"].startswith("draft-"):
            row, given = None, wanted
        if row is None and self.lacks(given):
            return wanted
        had = [] if row is None else [name for name in self.owned if name in row]
        old = self.attributes(row, had)
        words = {**self.attributes(given, given), **{name: "" for name in had if name not in wanted}}
        if row is None:
            words = {**self.attributes(wanted, wanted), **words}
            if "type" not in given:
                # The data says what the record is.
                words.pop("type", None)
        elif "type" not in given:
            words.update(self.turned(old, given))
        try:
            kept = edited(old, words)
        except ValueError as failure:
            raise EngineError(str(failure)) from None
        fresh = {name: str(value) for name, value in kept.items()
                 if name in self.owned and (value not in ("", False) or name == "text") and value is not True}
        for name in ("disabled", "match-subdomain"):
            if kept.get(name):
                fresh[name] = "true"
        if "ttl" in wanted:
            fresh["ttl"] = wanted["ttl"]
        return {**{name: value for name, value in wanted.items() if name not in self.owned}, "disabled": "false", **fresh}

    def turned(self, old, given):
        """Data of another type changes the type of a record. The name it points to stays."""
        from openros_dns_static import FIELDS, HOSTS
        kind = next((kind for kind, fields in FIELDS.items() if any(given.get(key) for key in fields)), None)
        if kind == "A" and ":" in given["address"]:
            kind = "AAAA"
        if kind in (None, old.get("type")):
            return {}
        words = {"type": kind}
        target = next((name for name in FIELDS[kind] if name in HOSTS), None)
        if target and target not in given:
            words[target] = next((old[name] for name in HOSTS if old.get(name)), "")
        return words

    @staticmethod
    def attributes(values, names):
        attrs = {}
        for name in names:
            # A yes/no property that is not kept is off, and a record with no time of its own lives a day.
            value = values.get(name, "false" if name in ("disabled", "match-subdomain") else "1d" if name == "ttl" else "")
            attrs[name] = {"true": "yes", "false": "no"}.get(value, value)
        return attrs

    def add(self, values):
        if self.lacks(values):
            raise Incomplete(f"missing value(s) of argument(s) {self.lacks(values)}")
        return self.edit("add", **self.attributes(values, values))[".id"]

    def set(self, key, values, changed):
        if changed & set(self.data):
            # With the data goes the type that belongs to it.
            changed = {*changed, "type", *(name for name in self.data if values.get(name))}
        if changed:
            self.edit("set", **{".id": key}, **self.attributes(values, changed))
        return key

    def remove(self, key):
        self.edit("remove", **{".id": key})

    def move(self, key, before):
        self.edit("move", **{".id": key, "destination": before or "end"})

    @staticmethod
    def edit(verb, **words):
        return management().cli("ip", "dns", "static", verb, *(f"{name}={value}" for name, value in words.items()))


class Addresses(Live, AddressRules):
    owned = frozenset({"address", "interface", "disabled", "network"})

    def rows(self):
        peers = management().address_peers()

        def network(interface, address):
            peer = peers.get(interface, {}).get(address)
            return {"network": peer} if peer else {}
        # The loopback's own address is the kernel's. The reference does not list one.
        rows = [{"_key": f"{row['interface']} {row['address']}", "address": row["address"],
                 "interface": row["interface"], "dynamic": flag(row.get("dynamic")),
                 **({"network": row["network"]} if row["address"].endswith("/32") and row.get("network") else {})}
                for row in management().rows_for("ip/address")
                if ":" not in row["address"] and not row["address"].startswith("127.")]
        import openros_vrrp
        there, routers = {row["_key"] for row in rows}, {row["name"] for row in openros_vrrp.rows() if openros_vrrp.own(row)}
        if routers:
            # The address of a virtual router is on its interface only while this router is the master.
            rows += [{"_key": f"{interface} {address}", "address": address, "interface": interface, "invalid": "true",
                      **network(interface, address)}
                     for interface, address in openros_vrrp.net.load()["addresses"]
                     if interface in routers and ":" not in address and f"{interface} {address}" not in there]
        from openros_interfaces import wires
        if wired := wires().keys() - {row["interface"] for row in rows}:
            # Nor does a wire have a device before both of its ends agree on the labels.
            rows += [{"_key": f"{interface} {address}", "address": address, "interface": interface, **network(interface, address)}
                     for interface, address in openros_vrrp.net.load()["addresses"] if interface in wired and ":" not in address]
        from openros_ppp_follow import dialed
        if links := dialed():
            rows += [{"_key": f"{interface} {address}", "address": address, "interface": interface, **network(interface, address)}
                     for interface, address in openros_vrrp.net.load()["addresses"]
                     if interface in links and ":" not in address and f"{interface} {address}" not in there]
        # An address that is off is kept by the backend and is on no interface.
        return rows + [{"_key": f"{interface} {address}", "address": address, "interface": interface,
                        "disabled": "true", **network(interface, address)} for interface, address in management().addresses_off()
                       if ":" not in address]

    def edit(self, verb, key, *words):
        interface, address = key.split(" ", 1)
        management().cli("ip", "address", verb, "interface=" + interface, "address=" + address, *words)

    def add(self, values):
        key = f"{values['interface']} {values['address']}"
        words = ["network=" + values["network"]] if values.get("network") and values["address"].endswith("/32") else []
        self.edit("add", key, *words, *(["disabled=yes"] if values.get("disabled") == "true" else []))
        return key

    def set(self, key, values, changed):
        new = f"{values['interface']} {values['address']}"
        if new != key:
            # An address has no property to change in place: the new one is added, then the old one goes.
            self.add(values)
            self.remove(key)
        elif "network" in changed:
            # The other end. The backend takes the address off and puts it back towards the new one.
            self.add(values)
        elif "disabled" in changed:
            self.edit("disable" if values.get("disabled") == "true" else "enable", key)
        return new

    def remove(self, key):
        self.edit("remove", key)


class Pools(Live, PoolRules):
    owned = frozenset({"name", "ranges", "next-pool"})

    def rows(self):
        rows, used = management().rows_for("ip/pool"), {}
        self.refs = {row["name"]: row[".id"] for row in rows}
        for row in management().rows_for("ip/pool/used") if rows else ():
            used[row["pool"]] = used.get(row["pool"], 0) + 1
        return [{"_key": row["name"], "name": row["name"], "ranges": self.shown(row["ranges"]),
                 "used": str(used.get(row["name"], 0)), **({"next-pool": row["next-pool"]} if row.get("next-pool") else {})}
                for row in rows]

    @staticmethod
    def shown(ranges):
        # The backend keeps one range as first-last. The reference lists one address as itself and a
        # whole network as that network.
        try:
            return ",".join(parse({"k": "range"}, part, "ranges") for part in ranges.split(","))
        except EngineError:
            return ranges

    def prepare(self, wanted, row, given):
        wanted = super().prepare(wanted, row, given)
        if given.get("ranges") == "":
            raise EngineError("failure: no address ranges specified")
        if ":" in wanted.get("ranges", ""):
            raise unsupported("ranges", wanted["ranges"])
        if not re.fullmatch(r"[a-zA-Z0-9_.-]+", wanted.get("name") or "pool"):
            raise unsupported("name", wanted["name"])
        return wanted

    @staticmethod
    def span(values):
        """The ranges as the backend takes them: each one first-last."""
        spans = []
        for part in values["ranges"].split(","):
            if "/" in part:
                network = ipaddress.ip_network(part)
                spans.append(f"{network[0]}-{network[-1]}")
            else:
                low, _, high = part.partition("-")
                spans.append(f"{low}-{high or low}")
        return ",".join(spans)

    def add(self, values):
        following = values.get("next-pool")
        management().cli("ip", "pool", "add", "name=" + values["name"], "ranges=" + self.span(values),
                         *(["next-pool=" + following] if following else []))
        return values["name"]

    def set(self, key, values, changed):
        words = [["name=" + values["name"]], ["ranges=" + self.span(values)], ["next-pool=" + values.get("next-pool", "none")]]
        words = [word for name, word in zip(("name", "ranges", "next-pool"), words) if name in changed]
        if words:
            management().cli("ip", "pool", "set", key, *sum(words, []))
        return values["name"]

    def remove(self, key):
        management().change("ip/pool", "remove", {".id": self.refs[key]})


class Routes(Live, RouteRules):
    base = "ip/route"
    # Where a route comes from, and the distance of the protocol. FRR gives all of its routes one metric in Linux.
    LEARNED = {"bgp": ("bgp", ""), "ospf": ("ospf", "110"), "rip": ("rip", "120"), "isis": ("is-is", "115"), "ra": ("slaac", "1")}
    REACH = {"bgp": "40", "ospf": "20", "rip": "20", "is-is": "20"}  # their scopes
    owned = frozenset({"dst-address", "gateway", "routing-table", "pref-src", "distance", "blackhole", "disabled",
                       "comment", "scope", "target-scope", "check-gateway"})
    refused = {"vrf-interface": ": a route leaves where its gateway is. Name the interface there, as in 192.0.2.1%ether1"}

    def hosts(self, rows):
        """The addresses that are a network of their own. Linux has no route to them outside of its local table."""
        if self.base != "ip/route":
            return
        import openros_network as network
        known = {(row["dst-address"], row.get("interface")) for row in rows}
        links = None
        for link in json.loads(network.command("ip", "-j", "-4", "addr", "show", "up")):
            device = link.get("ifname", "")
            for address in link.get("addr_info", ()) if device != "lo" and link.get("operstate") in ("UP", "UNKNOWN") else ():
                own = f"{address.get('local')}/32"
                if address.get("prefixlen") != 32 or address.get("address") or (own, device) in known:
                    continue
                if links is None:
                    links = network.load()["links"]
                table = link.get("master", "")
                yield {".id": f"host {own} {device}", "dst-address": own, "interface": device, "gateway": "", "belongs-to": "kernel",
                       "immediate-gateway": device, "pref-source": address["local"], "dynamic": True, "active": True, "distance": 0,
                       "routing-table": table if links.get(table, {}).get("kind") == "vrf" else "main"}

    @staticmethod
    def offered(family):
        """What the routing protocols have to offer. Nothing is asked while none of them runs."""
        from openros_routing import PROTOCOLS, _running, _show
        from openros_routing_views import offers
        return offers(_show, family) if any(_running(daemon) for daemon in PROTOCOLS) else []

    def waiting(self, offered, rows):
        """The routes of the protocols that a better one keeps out of the table of Linux."""
        from openros_routing import _running, _show
        from openros_routing_views import losing, unchosen
        yield from losing(offered)
        if _running("bgpd"):
            nets = [(row.get("routing-table") or "main", ipaddress.ip_network(row["dst-address"]), row.get("interface"))
                    for row in rows if row.get("belongs-to") == "kernel" and not row.get("gateway") and row.get("interface")]

            def connected(table, gateway):
                gateway = ipaddress.ip_address(gateway)
                found = [(net.prefixlen, device) for place, net, device in nets
                         if place == table and net.version == gateway.version and gateway in net]
                return max(found)[1] if found else ""
            yield from unchosen(_show, self.base.partition("/")[0], offered, connected)

    def listed(self):
        """The routes of the backend. A learned route with several ways is a route for each of them."""
        for row in management().rows_for(self.base):
            if row.get("routing-table") == "220" and row.get("dynamic"):
                continue  # strongSwan keeps the addresses that its policies leave from here. They lead nowhere else.
            ways = str(row.get("nexthops") or "").split(",")
            if not row.get("dynamic") or len(ways) < 2:
                yield row
                continue
            for number, way in enumerate(ways):
                gateway, _, device = way.rpartition("%")
                yield {**row, ".id": f"{row['.id']}-{number}", "gateway": gateway or device, "interface": device if gateway else "",
                       "immediate-gateway": way}

    def rows(self):
        from openros_route_check import nobody
        from openros_routing_views import distances, recursive
        rows, found = [], list(self.listed())
        found += list(self.hosts(found))
        offered = self.offered(self.base.partition("/")[0])
        known, behind = distances(offered), recursive(offered)
        for row in (*found, *self.waiting(offered, found)):
            dynamic, active, disabled = bool(row.get("dynamic")), bool(row.get("active")), bool(row.get("disabled"))
            waits = bool(row.get("candidate"))  # A route of a smaller distance carries the traffic.
            device, gateway = row.get("interface") or "", row.get("gateway") or ""
            # A static route the backend keeps without a metric has the reference's default distance.
            item = {"_key": row[".id"], "dst-address": row["dst-address"], "dynamic": flag(dynamic),
                    "active": flag(active), "inactive": flag(not active and not disabled and not waits),
                    "routing-table": row.get("routing-table") or "main",
                    "distance": str(row.get("distance") or (0 if dynamic else 1))}
            learned, distance = self.LEARNED.get(row.get("belongs-to") if dynamic else "", ("", ""))
            if learned:
                place = row.get("routing-table") or "main", row["dst-address"]
                item[learned] = "true"
                if learned != "slaac":
                    distance = row.get("told-distance") or known.get(place) or distance or item["distance"]
                item["distance"] = distance
                if learned == "bgp":
                    # The router that BGP names, which can lie behind the one that gets the packets.
                    gateway = behind.get(place, {}).get(row.get("immediate-gateway")) or gateway
                if learned in self.REACH:
                    # What a peer of the same AS says can lie behind another route of BGP.
                    item["scope"] = self.REACH[learned]
                    item["target-scope"] = "30" if learned == "bgp" and item["distance"] == "200" else "10"
            if gateway or device:
                item["gateway"] = row.get("way") or gateway or device
                if gateway and device and dynamic and (learned not in ("", "bgp") or gateway.startswith("fe80:")):
                    item["gateway"] = f"{gateway}%{device}"
            if (active or waits) and row.get("immediate-gateway"):
                item["immediate-gw"] = row["immediate-gateway"]
            if row.get("labels"):
                item["_label"] = row["labels"].partition("/")[0]
            if row.get("ecmp"):
                item["ecmp"] = "true"
            if row.get("blackhole"):
                item["blackhole"] = "true"
            if disabled:
                item["disabled"] = "true"
            elif not dynamic and "immediate-gw" not in item and not row.get("blackhole"):
                item.update({"immediate-gw": "", "_empty": ("immediate-gw",)})
            for key in ("comment", "check-gateway"):
                if row.get(key) and (key == "comment" or not dynamic):
                    item[key] = row[key]
            if item.get("check-gateway") and not disabled and nobody(row):
                item[".about"] = ("check-gateway has no address of a gateway to ask on this interface. Nobody answers, so the "
                                  "route leaves the table after the missed answers")
            source = row.get("pref-source") or ""
            if dynamic:
                # The router's own routes have ids apart from the ones a user adds, as on the reference.
                item["_id"] = f"*{0x20000000 | zlib.crc32(row['.id'].encode()) >> 4:X}"
            if not dynamic:
                item["static"] = "true"
                if source:
                    item["pref-src"] = source
                for key in ("scope", "target-scope"):
                    if str(row.get(key, "")).isdecimal():
                        item[key] = str(row[key])
            elif row.get("belongs-to") == "kernel" and not gateway:
                item.update({"connect": "true", "scope": "10", "target-scope": "5"})
                if source:
                    item["local-address"] = f"{source}%{device}"
            elif row.get("belongs-to") in ("dhcp", "vpn"):  # vpn: openros_ppp_follow brought it with a session.
                item[row["belongs-to"]] = "true"
                if row["belongs-to"] == "dhcp" and device and not row.get("blackhole"):
                    item.update({"vrf-interface": device, "scope": "30", "target-scope": "10"})
            rows.append(item)
        return rows

    def attributes(self, values, names):
        attrs = {}
        for name in names:
            # A yes/no property that is not kept is off.
            value = values.get(name, "false" if name in ("disabled", "blackhole") else "")
            if name == "gateway":
                # The backend takes an address as the gateway and a device as the interface. One clears the other.
                device = value in self.system.interfaces()
                attrs.update({"interface": value if device else "", "gateway": "" if device else value})
                if "%" in value:
                    del attrs["interface"]
            elif name == "pref-src":
                attrs["pref-source"] = value
            else:
                attrs[name] = {"true": "yes", "false": "no"}.get(value, value)
        return attrs

    def add(self, values):
        before = {row["_key"] for row in self.rows()}
        result = management().change(self.base, "add", self.attributes(values, values))
        if isinstance(result, dict) and result.get(".id"):
            return result[".id"]
        added = [row["_key"] for row in self.rows() if row["_key"] not in before and row.get("static")]
        if len(added) != 1:
            raise EngineError("the route was added, but its item could not be found")
        return added[0]

    def set(self, key, values, changed):
        if "distance" in changed and "distance" not in values:
            # A route of the user's that names no distance has the distance 1.
            values = {**values, "distance": "1"}
        if changed:
            management().change(self.base, "set", {".id": key, **self.attributes(values, changed)})
        return key

    def remove(self, key):
        management().change(self.base, "remove", {".id": key})


class Links(Live):
    """Bridges and VLANs are kept by the network backend the WinBox adapters use."""
    base = ""
    # What the backend makes an interface with, and what it can change on one that exists.
    made, remade = frozenset({"name", "disabled"}), frozenset({"name"})

    def rows(self):
        rows = management().network_rows(self.base)
        self.refs = {row["name"]: row[".id"] for row in rows}
        rows = [{"_key": row["name"], **{key: str(row[key]) for key in self.owned - {"disabled"} if key in row},
                 "disabled": flag(row.get("disabled"))} for row in rows]
        self.kept = {row["_key"]: row for row in rows}
        return rows

    def attributes(self, values, names):
        return {name: {"true": "yes", "false": "no"}.get(values[name], values[name]) for name in names}

    def add(self, values):
        made = management().network_change(self.base, "add", self.attributes(values, [k for k in values if k in self.made]))
        self.refs = {**getattr(self, "refs", {}), values["name"]: (made or {}).get(".id")}
        return values["name"]

    def set(self, key, values, changed):
        def others(now, before):
            words = [f"{name}={now[name]}" for name in sorted(self.remade & set(changed) - {"name"})
                     if now.get(name) and now[name] != before.get(name)]
            if words:
                # A new tag or parent makes a VLAN again, and the backend puts back the settings, addresses
                # and routes it keeps on it.
                management().cli("interface", self.base.rpartition("/")[2], "set", key, *words)
            if "mtu" in changed and now.get("mtu") != before.get("mtu"):
                management().cli("interface", "set", key, "mtu=" + now["mtu"])
            if "disabled" in changed and now.get("disabled", "false") != before.get("disabled"):
                management().cli("interface", "disable" if now.get("disabled") == "true" else "enable", key)

        before, name = self.kept.get(key, {}), values.get("name") or key
        if name == key:
            others(values, before)
        else:
            from openros_rename import rename
            rename(key, name, lambda: others(values, before), lambda: others(before, values))
        return name

    def remove(self, key):
        management().network_change(self.base, "remove", {".id": self.refs[key]})


class Bridges(Links, BridgeRules):
    base = "interface/bridge"
    owned = frozenset({"name", "disabled", "protocol-mode", "igmp-snooping", "vlan-filtering"})
    # The switching policy of a bridge, kept in a table of its own, and what a Linux bridge does without one.
    POLICY = "interface/bridge/settings"
    ACTUAL = {"protocol-mode": "none", "vlan-filtering": "false", "igmp-snooping": "true"}

    def derive(self, row):
        super().derive(row)
        info = self.system.interfaces().get(row.get("name"), {})
        if not info.get("bridge"):
            row.update(self.ACTUAL)
            return
        row["protocol-mode"] = {"0": "none", "1": "stp"}.get(info.get("stp_state"), "rstp")
        row["vlan-filtering"] = flag(info.get("vlan_filtering") == "1")
        row["igmp-snooping"] = flag(info.get("multicast_snooping") == "1")
        if (info.get("ageing_time") or "").isdecimal():
            row["ageing-time"] = compact(int(info["ageing_time"]) * 10**7)

    def prepare(self, wanted, row, given):
        if wanted.get("protocol-mode") == "mstp" and wanted.get("vlan-filtering") != "true":
            raise EngineError("failure: mstp requires vlan-filtering")
        if row is None:
            # A new bridge starts as the reference's does: no snooping, and the rapid spanning tree.
            wanted.setdefault("igmp-snooping", "false")
        # Only a new bridge, or one that is told to go back to the usual value, comes here without a mode.
        wanted.setdefault("protocol-mode", "rstp")
        if row is not None and "ageing-time" not in given:
            wanted.pop("ageing-time", None)
        return wanted

    def policy(self, bridge):
        tables = management().sections._load()["tables"]
        return next((row for row in tables.get(self.POLICY, []) if row["bridge"] == bridge), None)

    def apply(self, bridge, values, purpose="change"):
        """Bring the bridge's switching policy in step with these values."""
        import openros_switching as switching
        sections = management().sections
        mode = values.get("protocol-mode", "none")
        wanted = {"stp": mode != "none", "rstp": mode in ("rstp", "mstp"), "mstp": mode == "mstp",
                  "igmp-snooping": values.get("igmp-snooping", "false") == "true",
                  "vlan-filtering": values.get("vlan-filtering", "false") == "true"}
        row = self.policy(bridge)
        # A bridge without a policy runs as the kernel made it.
        actual = {"stp": False, "rstp": False, "mstp": False, "igmp-snooping": True, "vlan-filtering": False, **(row or {})}
        if all(actual[name] == value for name, value in wanted.items()) and not (wanted["rstp"] and switching.unserved(bridge)):
            return
        try:
            with switching.purpose(purpose):
                if row is None:
                    sections.change(self.POLICY, "add", {"bridge": bridge, **wanted})
                else:
                    sections.change(self.POLICY, "set", {".id": row[".id"], **wanted})
        except ValueError as exc:
            raise EngineError(str(exc)) from None

    def release(self, bridge):
        """Drop the policy, which names the bridge. Return it so that it can be put back."""
        row = self.policy(bridge)
        if row is not None:
            management().sections.change(self.POLICY, "remove", {".id": row[".id"]})
        return row

    def restore(self, bridge, row):
        if row is not None:
            management().sections.change(self.POLICY, "add", {key: value for key, value in
                                                              {**row, "bridge": bridge}.items() if key != ".id"})

    def add(self, values):
        key = super().add(values)
        try:
            self.apply(key, values, "new")
        except Exception:
            super().remove(key)
            raise
        return key

    def set(self, key, values, changed):
        new = super().set(key, values, changed)
        if changed & {"protocol-mode", "igmp-snooping", "vlan-filtering"}:
            self.apply(new, values)
        return new

    def remove(self, key):
        kept = self.release(key)
        try:
            super().remove(key)
        except Exception:
            self.restore(key, kept)
            raise


class Vlans(Links, VlanRules):
    base, owned = "interface/vlan", frozenset({"name", "vlan-id", "interface", "disabled", "mtu"})
    made, remade = frozenset({"name", "vlan-id", "interface", "disabled"}), frozenset({"name", "vlan-id", "interface"})

    def rows(self):
        rows = super().rows()
        links = self.system.interfaces()
        for row in rows:
            # The backend keeps an MTU only once it was set. Until then the system's is the VLAN's.
            row["mtu"] = links.get(row["name"], {}).get("mtu") or row.get("mtu") or "1500"
        return rows

    def add(self, values):
        key = super().add({name: value for name, value in values.items() if name != "mtu"})
        if values.get("mtu", "1500") != "1500":
            management().cli("interface", "set", key, "mtu=" + values["mtu"])
        return key


class Services(Live, ServiceRules):
    """The listeners of the management services. No service can be added or removed."""
    owned = frozenset({"port", "disabled", "address", "available-from", "certificate", "tls-version", "max-sessions", "vrf"})

    def rows(self):
        import openros_listeners
        return openros_listeners.rows()

    def set(self, key, values, changed):
        import openros_listeners
        names = {"available-from" if name == "address" else name for name in changed}
        if names:
            about = openros_listeners.change(key, {name: values.get(name) for name in names})
            if about and sys.stderr.isatty():
                # Only a terminal can say more than that it worked. The other clients see the note of the row.
                print(f"{key}: {about}", file=sys.stderr)
        return key


class Ssh(Live):
    owned = frozenset({"ciphers", "forwarding-enabled", "host-key-size", "host-key-type", "password-authentication",
                       "publickey-authentication-options", "strong-crypto"})

    def __init__(self):
        super().__init__()
        self.commands = {"regenerate-host-key": (self.regenerate, ()), "export-host-key": (self.export, ("key-file-prefix",)),
                         "import-host-key": (self.replace, ("private-key-file",))}

    def host_key(self):
        """The host keys do not go through the management backend, so the right to change the router is asked for here."""
        import openros_ip_hostkey
        from openros_engine_extra import allowed
        allowed(self)
        return openros_ip_hostkey

    def regenerate(self, values, rows):
        self.host_key().regenerate()

    def export(self, values, rows):
        self.host_key().export(values.get("key-file-prefix"), values.get("passphrase", ""), lambda name, contents:
                               management().change("file", "add", {"name": name, "contents": contents}))

    def replace(self, values, rows):
        name, keys = values.get("private-key-file"), self.host_key()
        file = next((row for row in management().rows_for("file") if row["name"] == name), None)
        if not file:
            raise EngineError(f"there is no file {name}" if name else "missing value(s) of argument(s) private-key-file")
        keys.replace(management().change("file", "get-contents", {".id": file[".id"]})["contents"], values.get("passphrase", ""))

    def rows(self):
        import openros_listeners
        return [{"_key": "", **openros_listeners.ssh_row()}]

    def set(self, key, values, changed):
        import openros_listeners
        if changed:
            openros_listeners.change_ssh({name: values.get(name) for name in changed})
        return ""


class Lists(Live, ListRules):
    owned = frozenset({"name", "comment", "include", "exclude"})

    def rows(self):
        from openros_firewall_rules import including
        return self.builtin() + [{"_key": row[".id"], "name": row["name"], "comment": row.get("comment") or "",
                                  "include": row.get("include", ""), "exclude": row.get("exclude", "")}
                                 for row in including(management().rows_for("interface/list"))]

    def add(self, values):
        result = management().change("interface/list", "add", {k: values.get(k, "") for k in ("name", "comment", "include", "exclude")
                                                               if values.get(k) or k == "include"})
        if isinstance(result, dict) and result.get(".id"):
            return result[".id"]
        return next(row["_key"] for row in self.rows() if row["name"] == values["name"])

    def set(self, key, values, changed):
        if changed:
            management().change("interface/list", "set", {".id": key, **{k: values.get(k, "") for k in {*changed, "include", "exclude"}}})
        return key

    def remove(self, key):
        management().change("interface/list", "remove", {".id": key})

    def drop(self, row):
        # The members of a removed list stay, as on the reference, and name the number the list had.
        management().change("interface/list", "remove", {".id": row["_key"], "left-as": row[".id"]})

    def returned(self, key, number):
        """The list has the number again that it had before it was removed. What kept that number names the list again."""
        name = next(row["name"] for row in management().rows_for("interface/list") if row[".id"] == key)
        management().change("interface/list", "set", {".id": key, "name": name, "left-as": number})


class Members(Live, MemberRules):
    owned = frozenset({"list", "interface", "disabled", "comment"})
    BASE = "interface/list/member"

    def rows(self):
        return [{"_key": row[".id"], "list": row["list"], "interface": row["interface"],
                 "disabled": flag(row.get("disabled")), "dynamic": flag(row.get("dynamic")),
                 "comment": row.get("comment") or ""} for row in management().rows_for(self.BASE)]

    @staticmethod
    def attributes(values, names):
        return {key: ("yes" if values.get(key) == "true" else "no") if key == "disabled" else values.get(key, "")
                for key in names}

    def add(self, values):
        attrs = self.attributes(values, [key for key in ("list", "interface", "disabled", "comment") if values.get(key)])
        result = management().change(self.BASE, "add", attrs)
        if isinstance(result, dict) and result.get(".id"):
            return result[".id"]
        return next(row["_key"] for row in self.rows()
                    if (row["list"], row["interface"]) == (values["list"], values["interface"]))

    def set(self, key, values, changed):
        if changed:
            management().change(self.BASE, "set", {".id": key, **self.attributes(values, changed)})
        return key

    def remove(self, key):
        management().change(self.BASE, "remove", {".id": key})


class Jobs(Live):
    """Scripts and schedules keep their own files. Changes go through the checks REST uses."""
    base = ""

    def add(self, values):
        return management().job_change(self.base, "add", {k: v for k, v in values.items() if k in self.owned})[".id"]

    def set(self, key, values, changed):
        if changed:
            management().job_change(self.base, "set", {".id": key, **{k: values.get(k, "") for k in changed}})
        return key

    def remove(self, key):
        management().job_change(self.base, "remove", {".id": key})


class Scripts(Jobs):
    base = "system/script"
    owned = frozenset({"name", "source", "comment", "policy", "owner", "dont-require-permissions"})

    def rows(self):
        from openros_scripts import repository
        rows = []
        for row in repository(["print"]):
            item = {"_key": str(row[".id"]), "name": row["name"],
                    "owner": row.get("owner", "admin"), "policy": row.get("policy", ""), "invalid": flag(row.get("invalid")),
                    "dont-require-permissions": flag(row.get("dont-require-permissions")),
                    "run-count": str(row.get("run-count", 0)), "comment": row.get("comment", "")}
            if "source" in row:
                item["source"] = row["source"]
            else:
                # The repository keeps stored source from a job with a narrower policy.
                item["_hidden"] = {"source": "unknown script property"}
            if row.get("last-started"):
                item["last-started"] = f"{datetime.datetime.fromtimestamp(row['last-started']):%Y-%m-%d %H:%M:%S}"
            rows.append(item)
        return rows

    def prepare(self, wanted, row, given):
        wanted.setdefault("source", "")
        if not wanted.get("owner"):
            from openros_system_accounts import acting
            wanted["owner"] = acting()
        return wanted


class Schedules(Jobs, SchedulerRules):
    base = "system/scheduler"
    owned = frozenset({"name", "on-event", "start-date", "start-time", "interval", "days", "disabled", "comment",
                       "policy"})

    def rows(self):
        from openros_scheduler import command
        rows = []
        for row in command(["print"]):
            item = {"_key": str(row[".id"]), "name": row["name"],
                    "start-time": str(row["start-time"])[:8], "disabled": flag(row.get("disabled")),
                    "policy": row.get("policy", ""), "owner": row.get("owner", "admin"),
                    "run-count": str(row.get("run-count", 0)), "comment": row.get("comment", "")}
            if "on-event" in row:
                item["on-event"] = row["on-event"]
            else:
                item["_hidden"] = {"on-event": "unknown schedule property"}
            try:
                item["interval"] = compact(nanoseconds(str(row.get("interval", "0s"))))
            except ValueError:
                item["interval"] = str(row.get("interval", "0s"))
            if row["start-time"] != "startup":
                item["start-date"] = row["start-date"]
            if row.get("days"):
                item["days"] = row["days"]
            if row.get("next-run"):
                item["next-run"] = row["next-run"][:19]
            rows.append(item)
        return rows

    def derive(self, row):
        self.listed(row)

    def set(self, key, values, changed):
        # A value that is taken away goes back to what a new schedule has.
        values = {"interval": "0s", **values}
        if "disabled" in changed:
            values = {**values, "disabled": "yes" if values.get("disabled") == "true" else "no"}
        return super().set(key, values, changed)

    def add(self, values):
        # A schedule may have nothing to run, as on the reference.
        return super().add({"on-event": "", **values, "disabled": "yes" if values.get("disabled") == "true" else "no"})


class Stores(dict):
    """A store for every menu of the model. One without rules of its own is made when it is first asked for."""

    engine = None

    def __missing__(self, name):
        import openros_engine_sections
        self[name] = found = openros_engine_sections.store(name)
        found.engine = self.engine
        return found

    def __contains__(self, name):
        return name in menus()

    def __iter__(self):
        return iter(menus())


def stores():
    return Stores({"system/identity": Identity(), "ip/dns": Dns(), "ip/dns/static": DnsStatic(), "ip/address": Addresses(),
            "ip/pool": Pools(), "ip/route": Routes(), "ip/service": Services(), "ip/ssh": Ssh(), "interface/list": Lists(),
            "interface/list/member": Members(),
            "system/script": Scripts(), "system/scheduler": Schedules()})
