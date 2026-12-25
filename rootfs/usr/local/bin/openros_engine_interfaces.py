# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Live stores for the interface menus of the command engine.

openros_interfaces and the backends of the tunnels keep the interfaces and what each can do. The classes here put their
rows in the reference's words, and what a command gives back in theirs. What the WinBox windows had to translate already
is taken from openros_winbox_interfaces_windows.
"""
from datetime import datetime, timedelta
import ipaddress as ip
import json
import re
from pathlib import Path
import secrets

import openros_interfaces as links
from openros_engine import EngineError, Incomplete, menus, natural, session_names
from openros_engine_menus import Bridges, Live, Vlans, flag, management, unsupported
from openros_engine_sections import FOREIGN, Section
from openros_names import current, is_name, why

# The menu and the type of each kind of interface.
# The device that the users of one OpenVPN server share.
SHARED = re.compile("ovs[0-9a-f]{1,8}")
KINDS = {
    "ethernet": ("interface/ethernet", "ether"), "bridge": ("interface/bridge", "bridge"), "vlan": ("interface/vlan", "vlan"),
    "vxlan": ("interface/vxlan", "vxlan"), "macvlan": ("interface/macvlan", "macvlan"), "veth": ("interface/veth", "veth"),
    "bonding": ("interface/bonding", "bond"), "wireguard": ("interface/wireguard", "wg"), "gre": ("interface/gre", "gre-tunnel"),
    "ipip": ("interface/ipip", "ipip-tunnel"), "sit": ("interface/6to4", "6to4-tunnel"), "ip6gre": ("interface/gre6", "gre6-tunnel"),
    "ip6tnl": ("interface/ipipv6", "ipipv6-tunnel"), "eoip": ("interface/eoip", "eoip"), "eoipv6": ("interface/eoipv6", "eoipv6-"),
    "macsec": ("interface/macsec", "macsec"), "mesh": ("interface/mesh", "mesh"), "vrrp": ("interface/vrrp", "vrrp"),
}
# What fits in a frame on a link of these kinds. The reference tells nothing about the others.
L2MTU = dict.fromkeys(("bridge", "eoip", "eoipv6", *links.TUNNELS, "vxlan", "bonding"), 65535)
TUNNELS = ("eoip", "eoipv6", *links.TUNNELS)
# The reference removes the devices of these while they are off, and their address with them.
GONE = ("vlan", "macvlan", "vxlan", "veth", "mesh")
# The kinds that may have no device: a mesh that is off, a MACsec link without a peer, a VRRP instance.
BARE = ("macsec", "mesh", "vrrp")


def windows():
    """The windows of the same menus. They are read only by a command that needs them."""
    import openros_winbox_interfaces_windows
    return openros_winbox_interfaces_windows


def words(value):
    """An empty value of the backend stands for one that is not set."""
    return None if value in ("", None) else flag(value) if isinstance(value, bool) else str(value)


def milliseconds(text):
    """The number of milliseconds in a time of the console."""
    return str(round(links.seconds(text) * 1000))


def short(text):
    """A number of milliseconds the way the reference lists it."""
    return links.span(int(text) / 1000) if int(text) else "0ms"


def frame(row, depth=8):
    """What fits in a frame on this interface. One that runs on another gets what that leaves, a port of the hardware
    does not tell."""
    if not row or not depth or row.get("disabled") and row["kind"] not in TUNNELS:
        return None
    if row["kind"] in ("vlan", "macvlan", "vrrp"):
        below = next((other for other in links.view()[0] if other["name"] == row["device"].get("link")), None)
        size = frame(below, depth - 1)
        return size and size - 4 * (row["kind"] == "vlan")
    return L2MTU.get(row["kind"])


def noted(result, live):
    """Add a note for each interface that has the same MAC address."""
    notes = [f"shares its MAC address with {name}" for name in (live or {}).get("twins", ())]
    if notes:
        result[".about"] = "\n".join([*notes, *filter(None, [result.get(".about")])])
    return result


def moment(row, key):
    """A time that the backend counts from the start of the router."""
    if row.get(key) is None:
        return None
    return f"{datetime.now() - timedelta(seconds=links._uptime() - row[key]):%Y-%m-%d %H:%M:%S}"


def keepalive(text):
    """An interval and the packets that may stay without an answer. The reference adds what is left out."""
    interval, _, count = text.partition(",")
    if text in ("", "disabled"):
        return text
    try:
        wait, count = links.seconds(interval), int(count or 10)
    except ValueError:
        raise EngineError("invalid value for argument keepalive") from None
    if not 1 <= wait <= 86400:
        raise EngineError("value of keepalive-interval is out of range (00:00:01 .. 1d00:00:00)")
    return f"{links.span(wait)},{count}"


def prefixes(text):
    """Addresses with the length of their network. A plain one is a host."""
    return ",".join(str(ip.ip_interface(part)) for part in text.split(",") if part)


def numbered(engine, names):
    """{name: item number} of the interfaces that no other menu numbers."""
    data = engine.open
    ids, counters = data.setdefault("interface", {}).setdefault("ids", {}), data.setdefault("next", {})
    for name in sorted(names, key=lambda name: (name != "lo", name)):
        if name not in ids:
            # The first two numbers are those of the loopback and of the first port, as on the reference.
            number = 1 if name == "lo" else 2
            if number in ids.values():
                number = max(counters.get("interface", 3), 3)
                counters["interface"] = number + 1
            ids[name] = number
    return {name: f"*{ids[name]:X}" for name in names}


def foreign(ident):
    """The number of an entry the kernel made, away from the numbers the engine gives."""
    return f"*{FOREIGN | int(ident.lstrip('*D') or '0', 16) & (FOREIGN - 1):X}"


def settle(engine, *names):
    """Try the items again that waited for something, such as a port that is in its bridge now."""
    for menu in names:
        entry = engine.open.get(menu, {})
        for key, values in list(entry.get("drafts", {}).items()):
            try:
                new = engine.stores[menu].add(dict(values))
            except (ValueError, OSError):
                continue
            del entry["drafts"][key]
            for part in ("ids", "extra"):
                if key in entry.get(part, {}):
                    entry[part][new] = entry[part].pop(key)


class Ordered:
    """Items that have an order in the listing and none in the backend."""

    def arranged(self, rows):
        order = {key: at for at, key in enumerate(self.engine.open.get(self.menu, {}).get("order", ()))}
        return sorted(rows, key=lambda row: order.get(row["_key"], len(order)))

    def renamed(self, old, new):
        order = self.engine.open.get(self.menu, {}).get("order", [])
        if old in order and new != old:
            order[order.index(old)] = new
        return new

    def move(self, key, before):
        keys = [row["_key"] for row in self.rows() if row["_key"] != key]
        keys.insert(keys.index(before) if before else len(keys), key)
        self.engine.open.setdefault(self.menu, {})["order"] = keys


class Items(Live):
    """The items of a menu that a module of the backend keeps."""
    # {property: name in the backend}, {property: how the backend writes it}, {property: how the console does}.
    names, into, outof = {}, {}, {}
    # What a new item of the reference has and one of the backend has not.
    fresh = {}
    # Nothing on this system does these. The engine refuses all but their usual value.
    absent = frozenset()
    # {property: how the reference writes a value it takes in more than one way}.
    spelled = {"keepalive": keepalive}

    def __init__(self, menu):
        super().__init__()
        self.menu, self.spec = menu, menus()[menu]
        self.owned = frozenset({*self.spec["add"], *self.spec["set"]} - self.absent)

    def found(self):
        """The rows of the backend."""
        raise NotImplementedError

    def key(self, row):
        return row[".id"]

    def edit(self, verb, key, attrs):
        """Do a change and return the key the item has after it."""
        raise NotImplementedError

    def rows(self):
        return [{"_key": self.key(row), **self.row(row)} for row in self.found()]

    def row(self, row):
        result = {}
        for name in self.spec["props"]:
            value = self.outof[name](row) if name in self.outof else words(row.get(self.names.get(name, name)))
            if value is not None or name in self.spec["empty"]:
                result[name] = value or ""
        return result

    def attributes(self, values, names):
        attrs = {}
        for name in names:
            value = values.get(name)
            if value is None:
                value = self.fresh.get(name, self.spec["props"][name].get("d", ""))
            if name in self.into:
                value = self.into[name](value)
            attrs[self.names.get(name, name)] = value
        return attrs

    def prepare(self, wanted, row, given):
        for name in given.keys() & self.spelled.keys():
            wanted[name] = self.spelled[name](wanted[name])
        return wanted

    def add(self, values):
        self.complete(values)
        values = {**self.fresh, **values}
        return self.edit("add", None, self.attributes(values, list(values)))

    def complete(self, values):
        """Raise Incomplete for an item that cannot run yet. The engine keeps it until a set completes it."""

    def set(self, key, values, changed):
        return self.edit("set", key, self.attributes(values, sorted(changed))) if changed else key

    def remove(self, key):
        self.edit("remove", key, {})


class Device(Items):
    """The interfaces of one kind."""
    kind = ""

    def found(self):
        return [row for row in links.view()[0] if row["kind"] == self.kind]

    def key(self, row):
        return row["name"]

    def edit(self, verb, key, attrs):
        try:
            return links.change(self.kind, verb, key, attrs)
        finally:
            links.forget()

    def row(self, row):
        result = super().row(row)
        if "l2mtu" in self.spec["props"]:
            result["l2mtu"] = words(frame(row))
        if "loop-protect-status" in self.spec["props"]:
            result["loop-protect-status"] = "off"
        if result.get("mtu") == "0":
            result["mtu"] = "auto"
        if row["disabled"]:
            result.pop("actual-mtu", None)
        return noted(result, row)

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if attrs.get("mtu") == "auto":
            attrs["mtu"] = "0"
        return attrs

    def derive(self, row):
        # An item that waits for a value is no interface yet.
        row.setdefault("running", "false")


class Veth(Device):
    kind = "veth"


class Vxlan(Device):
    kind = "vxlan"
    # Only a bridge that was set here. The port tells of any other.
    outof = {"bridge": lambda row: row.get("bridge") or None, "bridge-pvid": lambda row: row.get("bridge") and row["bridge-pvid"] or None,
             "hw-offloaded": lambda row: "false"}


class Macvlan(Device):
    kind = "macvlan"


class Bonding(Device):
    kind = "bonding"
    absent = frozenset({"mlag-id"})
    into = {**dict.fromkeys(("up-delay", "down-delay", "mii-interval", "arp-interval"), milliseconds),
            "lacp-rate": lambda text: {"30secs": "30-s", "1sec": "1-s"}.get(text, text)}
    outof = {**{key: lambda row, key=key: short(row[key]) for key in ("up-delay", "down-delay", "mii-interval", "arp-interval")},
             "lacp-rate": lambda row: {"30-s": "30secs", "1-s": "1sec"}.get(row["lacp-rate"], row["lacp-rate"]),
             "lacp-user-key": lambda row: None if row["lacp-user-key"] == "0" else row["lacp-user-key"]}
    fresh = {"mode": "balance-rr"}


class Tunnel(Device):
    """GRE, IPIP and their kin."""
    # It can be given, and is never listed.
    hidden = frozenset({"ipsec-secret"})
    fresh = {"dscp": "inherit", "dont-fragment": "no", "clamp-tcp-mss": "true"}
    # A new item can be told to have none, which is not the same as not to say anything.
    bare = frozenset({"keepalive"})

    def __init__(self, menu, kind):
        self.kind = kind
        super().__init__(menu)
        self.fresh = {**self.fresh, "keepalive": self.spec["props"]["keepalive"].get("d", "")}
        self.version, size = links.TUNNELS[kind]
        self.size = str(size)
        if kind == "sit":
            # The word for a tunnel to the router that the IPv6 address names.
            self.into = {**self.into, "remote-address": lambda text: "" if text in ("unspecified", "0.0.0.0") else text}
            self.outof = {**self.outof, "remote-address": lambda row: row.get("remote-address") or "unspecified"}
        if kind == "ip6gre":
            # The reference takes a value here, and neither lists nor exports it. This one works, so it is listed.
            self.outof = {**self.outof, "dscp": lambda row: None if row.get("dscp") in (None, "inherit") else row["dscp"]}

    def secrets(self, row):
        """For the history of changes. A client never gets it."""
        secret = links.net.load()["links"].get(row["_key"], {}).get("ipsec-secret")
        return {"ipsec-secret": secret} if secret else {}

    def row(self, row):
        result = super().row(row)
        result.setdefault("keepalive", "")
        if row["disabled"] and result.get("mtu", "auto") != "auto":
            result["actual-mtu"] = result["mtu"]
        if result.pop("about", None):
            result[".about"] = f"Not in use: {row['about']}."
        return result

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if "keepalive" in attrs:
            attrs["keepalive"] = values.get("keepalive") or ""
        return attrs

    def complete(self, values):
        far = values.get("remote-address", "")
        if self.version == 6 and v4(far) or self.kind == "sit" and far in ("", "unspecified") and not values.get("local-address"):
            raise Incomplete("missing value(s) of argument(s) remote-address")

    def derive(self, row):
        super().derive(row)
        silent(row)
        row.setdefault("actual-mtu", self.size)
        other_end(row, self.version)


def other_end(row, version):
    """The address of the other end is listed for an item that is on and has a name for it."""
    far = row.get("remote-address", "")
    if row.get("disabled") == "true" or not (is_name(far) and far != "unspecified" or version == 6 and v4(far)):
        row.pop("current-remote-address", None)
    else:
        row["current-remote-address"] = is_name(far) and current(far, version) or ("::" if version == 6 else "0.0.0.0")


def silent(row):
    """An item without a keepalive does not list one."""
    if row.get("keepalive") in ("", "disabled"):
        del row["keepalive"]


def v4(text):
    try:
        return ip.ip_address(text).version == 4
    except ValueError:
        return False


class Wireguard(Device):
    kind = "wireguard"
    fresh = {"mtu": "1420"}
    outof = {"vrf": lambda row: None}

    def prepare(self, wanted, row, given):
        # The one the reference always has. It does not list it either.
        if wanted.pop("vrf", "main") not in ("main", ""):
            from openros_winbox_vpn_data import WHY
            raise unsupported("vrf", given.get("vrf"), WHY["interface/wireguard"]["vrf"])
        return super().prepare(wanted, row, {name: value for name, value in given.items() if name != "vrf"})

    def set(self, key, values, changed):
        return super().set(key, {name: value for name, value in values.items() if name != "vrf"}, set(changed) - {"vrf"})

    def rows(self):
        rows = super().rows()
        if not windows().trusted():
            return [{**row, "_hidden": {"private-key": "your group may not read private keys"}} for row in rows]
        for row in rows:
            row["private-key"] = links._text(links.net.KEYS / (row["name"] + ".key"))
        return rows


class Peers(Ordered, Items):
    into = {key: prefixes for key in ("client-address", "client-allowed-address")}

    def found(self):
        links.forget()
        return links.peers(links.net.load())

    def rows(self):
        return self.arranged(super().rows())

    def row(self, row):
        result = super().row(row)
        result.update({key: result.get(key) or "0" for key in ("current-endpoint-port", "endpoint-port", "rx", "tx")}, dynamic="false")
        result.pop("about", None)
        if row.get("about"):
            result[".about"] = row["about"]
        if result.get("responder") != "true":
            result.pop("responder", None)
        secret = {key: row.get(key) or "" for key in ("private-key", "preshared-key")}
        if windows().trusted():
            return {**result, **secret}
        return {**{key: value for key, value in result.items() if key not in secret},
                "_hidden": dict.fromkeys(secret, "your group may not read private keys")}

    def edit(self, verb, key, attrs):
        return self.renamed(key, links.change_peer(verb, key, attrs))


class Table(Section):
    """A menu of the management backend with words of its own."""
    # What the backend does not say, also for an item that waits for a value.
    constant = {}

    def __init__(self, menu):
        spec = menus()[menu]
        super().__init__(menu, spec, management().sections.registry()[spec.get("backend", {}).get("menu", menu)])

    def derive(self, row):
        for name, value in self.constant.items():
            row.setdefault(name, value)


class Vteps(Table):
    constant = {"dynamic": "false", "hw-offloaded": "false"}


class Eoip(Table):
    """EoIP, in both versions of IP."""
    bare = Tunnel.bare

    def __init__(self, menu, size):
        super().__init__(menu)
        self.size, self.six = size, menu.endswith("6")

    def rows(self):
        rows, live = super().rows(), {row["name"]: row for row in links.view()[0]}
        for row in rows:
            noted(row, live.get(row.get("name")))
            if row.get("mtu") == "0":
                row["mtu"] = "auto"
            if row.get("disabled") == "true":
                row["actual-mtu"] = self.size if row.get("mtu", "auto") == "auto" else row["mtu"]
        return rows

    def derive(self, row):
        silent(row)
        row.setdefault("running", "false")
        row.setdefault("actual-mtu", self.size)
        row.update({"l2mtu": str(L2MTU["eoip"]), "loop-protect-status": "off"})
        other_end(row, 6 if self.six else 4)
        far = row.get("remote-address", "")
        if row.get("disabled") != "true" and is_name(far) and (reason := why(far, 6 if self.six else 4, "eoip " + row["name"])):
            row[".about"] = f"Not in use: {reason}."

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        for key, usual, plain in (("mtu", "auto", "0"), ("local-address", "::", ""), ("local-address", "0.0.0.0", "")):
            if attrs.get(key) == usual:
                attrs[key] = plain
        if "keepalive" in attrs:
            attrs["keepalive"] = values.get("keepalive") or "disabled"
        return attrs

    def secrets(self, row):
        """For the history of changes. A client never gets it."""
        import openros_eoip
        secret = next((item.get("ipsec-secret") for item in openros_eoip.DB.load()[self.name] if item[".id"] == row["_key"]), None)
        return {"ipsec-secret": secret} if secret else {}

    def complete(self, values):
        if self.six and v4(values.get("remote-address", "")):
            raise Incomplete("missing value(s) of argument(s) remote-address")
        return super().complete(values)

    def call(self, verb, attrs):
        try:
            return super().call(verb, attrs)
        finally:
            links.forget()


class Ethernet(Items):
    """The ports of the hardware."""
    names = {"orig-mac-address": "permanent-mac-address", "rx-packet": "rx-packets", "tx-packet": "tx-packets"}

    def found(self):
        return windows().ethernet()

    def key(self, row):
        return row["name"]

    def rows(self):
        found = self.found()
        ids = numbered(self.engine, [row["name"] for row in found])
        return [{"_key": row["name"], "_id": ids[row["name"]], **self.row(row)} for row in found]

    def row(self, row):
        result, hardware, factory = super().row(row), windows().hardware, next(iter(self.spec["factory"].values()))
        burned = result.get("orig-mac-address")
        result.update({"orig-mac-address": (burned or row.get("mac-address", "")).upper(), "disable-running-check": "false",
                       "cable-settings": "default", "loop-protect-status": "off", "speed": None})
        own = windows().saved(row)
        if row.get("auto-negotiation") is False and (own.get("speed") or row.get("speed")):
            result["speed"] = windows().fixed_mode(row).replace(" ", "-")
        for key in ("rx-flow-control", "tx-flow-control"):
            result[key] = result.get(key) or "off"
        # As on the reference, whose drivers do not have each counter either.
        for key in ("rx-broadcast", "tx-broadcast", "tx-multicast"):
            result[key] = result.get(key) or "0"
        # What this port has as long as nobody sets it. A new router's export names one property only.
        driver = {"auto-negotiation", "advertise", "rx-flow-control", "tx-flow-control"} - own.keys()
        result["_usual"] = {**factory, "name": row.get("default-name") or row["name"], "disable-running-check": "true",
                            "mac-address": burned and burned.upper(), "orig-mac-address": result["orig-mac-address"],
                            "advertise": hardware.mode_names(row.get("supported")) or hardware.USUAL_MODES,
                            **{key: result.get(key) for key in driver}}
        result["running"], result["slave"] = flag(row["running"]), "true" if row["slave"] else None
        return noted(result, row)

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if "speed" in attrs:
            attrs["link-mode"] = attrs.pop("speed").lower()
        return attrs

    def edit(self, verb, key, attrs):
        row = next(row for row in self.found() if row["name"] == key)
        # A command may name what the port has already. Its driver is not asked for that.
        now = self.row(row)
        kept = {name: value for name, value in attrs.items() if name not in self.spec["props"] or now.get(name) != value}
        try:
            return windows().ether_change(verb, kept, row)["name"] if kept else key
        finally:
            links.forget()


class Interfaces(Live):
    """Every interface. The menu of its kind keeps what can be set."""
    owned = None

    def __init__(self):
        super().__init__()
        self.at = {}

    def rows(self):
        links.forget()
        data, result, self.at = self.engine.open, [], {}
        live = {row["name"]: row for row in windows().everything()}
        kinds = {row["kind"] for row in live.values()}
        for kind, (menu, title) in KINDS.items():
            if kind in kinds or kind in BARE or data.get(menu, {}).get("drafts"):
                for item in self.engine.rows(menu, data):
                    self.at[item["name"]] = menu, item["_key"]
                    result.append({**self.row(live.pop(item["name"], {}), title, item), "_id": item[".id"]})
        for menu, title, item in self.dialed():
            if item["name"] not in self.at:
                self.at[item["name"]] = menu, item["_ref"]
                # The users of an OpenVPN server share one device. OpenVPN itself counts for each of them.
                seen = live.pop(item["name"], None) or {key: item[key] for key in ("rx-bytes", "tx-bytes") if item.get(key)}
                since = str(item.get("link-uptime") or "").removesuffix("s")
                if item["running"] and seen.get("last-link-up") is None and since.isdecimal():
                    seen = {**seen, "last-link-up": links._uptime() - int(since)}
                result.append(self.row(seen, title, {
                    "name": item["name"], "disabled": flag(item["disabled"]), "running": flag(item["running"]),
                    **({"mtu": str(item["actual-mtu"])} if item.get("actual-mtu") else {}),
                    "dynamic": "true" if item["dynamic"] else None, "comment": item.get("comment")}))
        names = session_names() if any(SHARED.fullmatch(name) for name in live) else {}
        servers = self.servers() if any(row["kind"] == "tun" for row in live.values()) else ()
        for name, row in live.items():
            title = "ovpn-in" if name in servers else {"tun": "ovpn-out", "ppp": "ppp-in"}.get(row["kind"], row["kind"])
            result.append(self.row(row, title, {"name": names.get(name, name), "disabled": flag(row["disabled"]), "running": flag(row["running"]),
                                                "comment": row.get("comment")}))
        ids = numbered(self.engine, [row["name"] for row in result if "_id" not in row])
        for row in result:
            row.setdefault("_id", ids.get(row["name"]))
        return sorted(result, key=lambda row: (row["type"] != "ether", natural(row["name"])))

    @staticmethod
    def servers():
        """The interfaces of the OpenVPN servers."""
        from openros_ovpn import served
        try:
            return served()
        except (OSError, ValueError, KeyError):
            return ()

    @staticmethod
    def dialed():
        """The links of the PPP menus, also those that are not connected, and the pseudowires."""
        import openros_winbox_vpn_data as vpn
        for number, (menu, title) in vpn.LINKS.items():
            try:
                yield from ((menu, title, row) for row in vpn.links(number)())
            except Exception:
                # The others are worth listing without it.
                continue
        if vpn._wires() or Path("/etc/openros/bgp-vpls.json").is_file():
            yield from (("interface/vpls", "vpls", row) for row in vpn.wires())

    @staticmethod
    def row(live, title, item):
        """One row, from the listing of the item's own menu and the counters of its device."""
        running, disabled, kind = item.get("running") == "true", item.get("disabled") == "true", live.get("kind")
        there = not disabled or kind in (*TUNNELS, "ethernet", "wireguard")
        row = {"_key": item["name"], "name": item["name"], "type": title, "mtu": item.get("mtu") or live.get("mtu"),
               "default-name": item.get("default-name"),
               "mac-address": links.NO_MAC if disabled and kind in GONE else item.get("mac-address") or live.get("mac-address"),
               "vrf": live.get("vrf", "main"), "comment": item.get("comment"), ".about": item.get(".about"), "running": flag(running), "disabled": flag(disabled),
               "dynamic": "true" if item.get("dynamic") == "true" else "false" if title == "bridge" else None,
               "inactive": "true" if item.get("invalid") == "true" else "false" if title == "vrrp" else None,
               "slave": "true" if live.get("slave") else None,
               "actual-mtu": (item.get("actual-mtu") or live.get("actual-mtu") or item.get("mtu")) if there and item.get("invalid") != "true" else None,
               "l2mtu": item.get("l2mtu") or (words(frame(live)) if live.get("kind") else None), "link-downs": str(live.get("link-downs", "0")),
               "last-link-up-time": moment(live, "last-link-up"), "last-link-down-time": moment(live, "last-link-down"),
               # Linux has no path beside the ordinary one that counts on its own.
               **dict.fromkeys(("fp-rps-drop", "fp-rx-byte", "fp-rx-packet", "fp-tx-byte", "fp-tx-packet"), "0"),
               "tx-queue-drop": str(live.get("tx-queue-drops", 0))}
        for key in ("byte", "packet", "drop", "error"):
            for side in ("rx-", "tx-"):
                row[side + key] = str(live.get(f"{side}{key}s", 0))
        return row

    def set(self, key, values, changed):
        given = {name: values[name] for name in changed if name in values}
        if key not in self.at:
            links.change("ethernet", "set", key, {**{name: values.get(name, "") for name in changed},
                                                  **({"disabled": values.get("disabled", "false")} if "disabled" in changed else {})})
            links.forget()
            return values.get("name") or key
        menu, item = self.at[key]
        data, spec = self.engine.open, menus()[menu]
        for name, value in given.items():
            if name not in spec["props"]:
                raise unsupported(name, value)
        row = next(row for row in self.engine.rows(menu, data) if row["_key"] == item)
        self.engine.keep(menu, data, row, given, [name for name in changed if name not in given and name in spec["props"]])
        links.forget()
        return values.get("name") or key


class Optioned:
    """A bridge or a VLAN. The network backend keeps the interface itself, openros_interfaces everything else."""
    # first: what the network backend keeps. names: {property: name of the option}.
    kind, first, names = "", frozenset(), {}
    # Nothing on this system does these. The engine refuses all but their usual value.
    absent = frozenset()

    def __init__(self):
        super().__init__()
        self.spec = menus()[self.base]
        self.owned = frozenset({*self.spec["add"]} - self.absent - {"comment"})

    def rows(self):
        rows = super().rows()
        live = {row["name"]: row for row in links.view()[0] if row["kind"] == self.kind}
        for row in rows:
            for name in self.owned - self.first:
                value = live.get(row["name"], {}).get(self.names.get(name, name))
                if value not in (None, ""):
                    row[name] = words(value)
            if live.get(row["name"], {}).get("stp-silent"):
                row[".about"] = "The rapid spanning tree does not answer. The ports stay closed until it does"
            elif missing := live.get(row["name"], {}).get("stp-missing"):
                # To set the mode once more is a change then: it tries again.
                row["_derived"] = ("protocol-mode",)
                row[".about"] = "The rapid spanning tree did not start. The bridge works " + (
                    "without one, so a loop is not stopped" if missing == "none" else "with the first spanning tree instead")
            row["l2mtu"] = words(frame(live.get(row["name"])))
        return rows

    def options(self, dev, values, names):
        """Give the interface the options called names."""
        attrs = {}
        for name in names:
            value = values.get(name)
            attrs[self.names.get(name, name)] = self.spec["props"][name].get("d", "") if value is None else value
        if attrs:
            try:
                links.options(self.kind, dev, attrs)
            finally:
                links.forget()

    def add(self, values):
        links.forget()
        key = super().add({name: value for name, value in values.items() if name in self.first})
        links.forget()
        try:
            self.options(key, values, [name for name in values if name not in self.first])
        except Exception:
            self.rows()
            self.remove(key)
            raise
        return key

    def set(self, key, values, changed):
        new = super().set(key, values, changed & self.first)
        links.forget()
        # What a mode does not list is not taken away by the way into it or by its undo.
        self.options(new, values, {name for name in changed - self.first if name in values or self.told(name, values)})
        return new

    def told(self, name, values):
        """Whether a listing has the property next to these values."""
        other, wanted = self.spec["props"][name].get("when", (None, ""))
        actual = values.get(other, self.spec["props"].get(other, {}).get("d"))
        return other is None or (actual != wanted[1:] if wanted.startswith("!") else actual == wanted)

    def remove(self, key):
        super().remove(key)
        links.forget()


class Bridge(Optioned, Bridges):
    kind, first = "bridge", Bridges.owned
    names = {"forward-reserved-addresses": "forward-reserved"}
    absent = frozenset(("dhcp-agent-circuit-id", "dhcp-agent-remote-id",
                        "dhcpv6-agent-circuit-id", "dhcpv6-agent-remote-id", "mlag-peer-port", "mlag-priority", "mlag-heartbeat"))

    def rows(self):
        rows = super().rows()
        for row in rows:
            if row.get("mtu") == "0":
                row["mtu"] = "auto"
            if row.get("priority"):
                row["priority"] = f"0x{int(row['priority'], 16):04X}"
        return rows

    def prepare(self, wanted, row, given):
        wanted = super().prepare(wanted, row, given)
        if wanted.get("forward-reserved-addresses") == "true" and wanted.get("protocol-mode") != "none":
            from openros_snooping import STP
            raise EngineError("failure: " + STP)
        return wanted

    def set(self, key, values, changed):
        early = changed & {"forward-reserved-addresses"}
        if not early or "protocol-mode" not in changed or values.get("protocol-mode", "none") == "none":
            return super().set(key, values, changed)
        # A spanning tree starts only when these addresses stay here.
        self.options(key, values, early)
        try:
            return super().set(key, values, changed - early)
        except Exception:
            self.options(key, {name: "true" for name in early}, early)
            raise

    def derive(self, row):
        super().derive(row)
        if "protocol-mode" in row.get("_derived", ()) or row["protocol-mode"] == "rstp":
            row["protocol-mode"] = next((live["protocol-mode"] for live in links.view()[0] if live["name"] == row.get("name") and live.get("protocol-mode")), "rstp")

    def options(self, dev, values, names):
        names = set(names)
        if "mtu" in names:
            names.remove("mtu")
            links.change("bridge", "set", dev, {"mtu": (values.get("mtu") or "auto").replace("auto", "0")})
        if "admin-mac" in names:
            # The reference keeps an address that is not in use yet.
            names.add("auto-mac")
        super().options(dev, {"auto-mac": "true", **values}, names)

    def add(self, values):
        # The kernel asks for members without an address of its own unless it is told to use one.
        return super().add({"querier-uses-bridge-address": "true", **values})


class Vlan(Optioned, Vlans):
    kind, first = "vlan", Vlans.owned


class BridgeSettings(Live):
    """Whether bridged frames pass the IP firewall too. Linux has no path beside the ordinary one, so nothing takes it."""
    owned = frozenset(links.FIREWALL)
    FAST = {"bridge-fast-path-active": "false", **dict.fromkeys(("bridge-fast-path-packets", "bridge-fast-path-bytes",
            "bridge-fast-forward-packets", "bridge-fast-forward-bytes"), "0")}

    def rows(self):
        known = menus()["interface/bridge/settings"]["props"]
        return [{"_key": "", **{key: flag(value) for key, value in links.bridge_firewall().items()},
                 **{key: value for key, value in self.FAST.items() if key in known}}]

    def set(self, key, values, changed):
        if changed:
            links.bridge_firewall({name: values.get(name, "false") for name in changed})
        return ""


def waiting(bridge, names):
    """Raise Incomplete when an interface is no port of this bridge, nor the bridge itself. What is no interface at all
    is left to the backend, which refuses it."""
    ports = links.net.load()["ports"]
    for name in names:
        if name != bridge and ports.get(name) != bridge and links._exists(name):
            raise Incomplete(f"{name} is not a port of {bridge}")


class Ports(Ordered, Items):
    into = {"horizon": lambda text: "" if text == "none" else text}
    WAITING = ("interface/bridge/host", "interface/bridge/mdb", "interface/bridge/vlan")
    # What a switch chip could take over, if there was one. The reference asks for no other kind of port.
    SWITCHED = ("ethernet", "vxlan", "bonding")
    MONITORED = ("designated-message-age", "designated-max-age")
    TREE = {"tx-bpdu": "tx_bpdu", "rx-bpdu": "rx_bpdu", "tx-tc": "tx_tcn", "rx-tc": "rx_tcn",
            "discard-transitions": "transition_blk", "forward-transitions": "transition_fwd"}

    def found(self):
        links.forget()
        found = links.ports()
        if any(row["status"] == "3" for row in found):
            trees = {row["ifname"]: row.get("stp", {}) for row in json.loads(
                links.net.command("ip", "-j", "link", "xstats", "type", "bridge_slave") or "[]")}
            for row in found:
                row["tree"] = trees.get(row["interface"], {}) if row["status"] == "3" else {}
        return found

    def key(self, row):
        return row["interface"]

    def rows(self):
        return self.arranged(super().rows())

    def row(self, row):
        result = super().row(row)
        tree = row.get("rapid")
        shut = bool(tree) and tree["guarded"]
        live = "forwarding" in row and not shut
        for name in ("learning", "forwarding", "role", "actual-path-cost", "designated-cost", "root-path-cost", "internal-root-path-cost"):
            result.pop(name, None)
        result.update({"horizon": row["horizon"] or "none", "status": "in-bridge" if live else "inactive", "dynamic": "false",
                       "managed": "false", "inactive": flag(row["inactive"] or shut),
                       "hw": flag(row["hw"] == links.YES) if row.get("kind") in self.SWITCHED else None,
                       "path-cost": row["path-cost"] or None, "internal-path-cost": row["internal-path-cost"] or None})
        result["dynamic"] = flag(row.get("dynamic"))
        if row["disabled"]:
            result["status"] = "disabled"
        if live:
            result.update({name: words(row[name]) for name in ("learning", "forwarding", "actual-path-cost")})
            result.update({"role": row["role"].replace(" ", "-"), "port-id": f"{row['priority']}.{row['port-number']}",
                           "hw-offload": "false",
                           "external-fdb-status": "false", "sending-rstp": "false", "edge-port": "false", "edge-port-discovery": "false"})
            if tree:
                result["debug-info"] = links.inside(tree)
                result.update({"sending-rstp": flag(tree["rstp"]), "edge-port": flag(tree["edge"]), "edge-port-discovery": flag(tree["auto-edge"]),
                               "point-to-point-port": flag(tree["point-to-point"]), "topology-changes": str(tree["changes"]),
                               **{name: value for name, value in links.tree_facts(tree).items() if name not in self.MONITORED}})
        result.update({name: ",".join(row[name]) for name in ("declared-vlan-ids", "registered-vlan-ids") if name in row})
        if shut:
            result[".about"] = "Closed by the BPDU guard, because a bridge spoke on it. Disable the port and enable it to open it"
        elif row["status"] == "3":
            priority, mac = row["designated-bridge"]
            root = row["role"] in ("root port", "master port")
            # Inside a region of MSTP the way to the root of the region is what counts. The monitor tells it.
            ways = {} if tree and tree["internal"] else {"root-path-cost": row["root-path-cost"] if root else None, "designated-cost": row["designated-cost"]}
            result.update({**ways, "designated-bridge-id": f"0x{priority}.{mac}", "designated-port-id": links.end_of(row["designated-port"])})
            if not row.get("rapid"):
                result.update({name: str(row["tree"][key]) for name, key in self.TREE.items() if key in row.get("tree", {})})
        return result

    def edit(self, verb, key, attrs):
        try:
            new = self.renamed(key, links.change_port(verb, key, attrs))
        except ValueError as exc:
            if str(exc) != links.TAKEN:
                raise
            raise EngineError("failure: " + links.TAKEN) from None
        finally:
            links.forget()
        if verb != "remove":
            settle(self.engine, *self.WAITING)
        return new


class BridgeVlans(Table):
    constant = {"managed": "false", "dynamic": "false",
                **dict.fromkeys(("tagged", "untagged", "mvrp-forbidden", "current-tagged", "current-untagged"), "")}

    def rows(self):
        bridges = [row for row in links.view()[0] if row["kind"] == "bridge"]
        filtering, order = {row["name"] for row in bridges if row["vlan-filtering"]}, [row["name"] for row in bridges]
        rows = []
        for row in super().rows():
            on, known = row.get("bridge") in filtering, {key: row.get("current-" + key) or "" for key in ("tagged", "untagged")}
            if row.get("dynamic") == "true":
                if not on:
                    continue
                # Every port is in the VLAN of its untagged frames without an entry of its own.
                row.update({"comment": "from the PVID of the ports" if known["untagged"] else "learned from the neighbors with MVRP", **known,
                            "mvrp-forbidden": "", "managed": "false"})
            row.update({"current-" + key: value if on else "" for key, value in known.items()})
            rows.append(row)
        return sorted(rows, key=lambda row: (order.index(row["bridge"]) if row["bridge"] in order else len(order), row.get("dynamic") != "true"))

    def complete(self, values):
        values = super().complete(values)
        waiting(values["bridge"], [name for key in ("tagged", "untagged", "mvrp-forbidden") for name in values.get(key, "").split(",") if name])
        return values


class Declared(Live):
    """What the ports of a bridge and their neighbours say with MVRP about the VLANs."""

    def rows(self):
        return [{"_key": f"{bridge}/{port}/{vid}", "bridge": bridge, "port": port, "vlan-id": str(vid), "registrar-state": registrar,
                 "applicant-state": applicant, "last-event": event} for bridge, port, vid, registrar, applicant, event in links.mvrp_rows()]


class Hosts(Items):
    constant = {"dynamic": "false", "external": "false", "local": "false"}

    def derive(self, row):
        for name, value in self.constant.items():
            row.setdefault(name, value)

    def found(self):
        return management().rows_for(self.menu)

    def rows(self):
        found = self.found()
        order = [row["name"] for row in links.view()[0]]
        found.sort(key=lambda row: (order.index(row["bridge"]) if row["bridge"] in order else len(order), row.get("vid") or 0, row["mac-address"]))
        return [{**({} if row["managed"] else {"_id": foreign(row[".id"])}), "_key": row[".id"], **self.row(row)} for row in found]

    def row(self, row):
        result = super().row(row)
        result.update({"dynamic": flag(not row["managed"]), "disabled": flag(row.get("disabled", False)),
                       "local": flag(row["state"] == "permanent"), "invalid": flag(not row["active"] and not row.get("disabled")),
                       "external": flag("extern_learn" in row.get("flags", ())), "mac-address": row["mac-address"].upper(),
                       "on-interface": row["interface"] if row["active"] else None, "vid": str(row["vid"]) if row.get("vid") else None})
        return result

    def attributes(self, values, names):
        attrs = {key: {"true": "yes", "false": "no"}.get(value, value) for key, value in super().attributes(values, names).items()}
        if attrs.get("vid") == "":
            attrs["vid"] = "0"
        return attrs

    def complete(self, values):
        waiting(values["bridge"], [values["interface"]])

    def edit(self, verb, key, attrs):
        made = management().change(self.menu, verb, {**({".id": key} if key else {}), **attrs})
        return made[".id"] if verb == "add" else key


class Groups(Hosts):
    """Multicast groups. The backend has an entry for each port, the menu one for all ports of a group."""
    constant = {"dynamic": "false", "on-interface": ""}

    def found(self):
        return windows().groups()

    def rows(self):
        return [{**({"_id": foreign(row[".id"])} if row["dynamic"] else {}), "_key": row[".id"], **self.row(row)} for row in self.found()]

    def row(self, row):
        result = Items.row(self, row)
        result.update({"invalid": flag(row["invalid"] and not row["disabled"]), "vid": str(row["vid"]) if row["vid"] else None,
                       "on-interface": row["on-interface"] or ("" if row["invalid"] else row["interface"])})
        return result

    def complete(self, values):
        if not values.get("bridge") or not values.get("group"):
            raise Incomplete("missing value(s) of argument(s) " + ("group" if values.get("bridge") else "bridge"))
        waiting(values["bridge"], values["interface"].split(","))

    def entry(self, key):
        return next((row for row in self.found() if row[".id"] == key), None)

    def edit(self, verb, key, attrs):
        return windows().group_change(verb, attrs, self.entry(key))[".id"]


class Mst(Table):
    """What bridges have for each instance of MSTP, next to the entries of the bridges that a fabric makes for one instance."""
    constant = {"dynamic": "false"}
    WAITS = "Not in use: the bridge does not run MSTP or has no such instance"
    # What only the ordinary bridges know.
    more = frozenset({"priority", "internal-path-cost"})

    def __init__(self, menu):
        super().__init__(menu)
        self.owned |= self.more & self.spec["props"].keys()

    def kept(self):
        """The rows of the ordinary bridges."""
        raise NotImplementedError

    def change(self, verb, key, attrs):
        """Do a change on one of them."""
        raise NotImplementedError

    def rows(self):
        return [*super().rows(), *map(self.row, self.kept())]

    def row(self, row):
        result = {"_key": row[".id"], "disabled": flag(row["disabled"]), "dynamic": flag(row["dynamic"]),
                  **{name: str(row[name]) for name in self.spec["props"] if row.get(name) not in (None, "") and name not in ("disabled", "dynamic")}}
        if not row["used"] and not row["disabled"]:
            result[".about"] = self.WAITS
        return result

    def mine(self, key):
        return any(row[".id"] == key for row in self.kept())

    def edit(self, verb, key, values=None, names=()):
        try:
            return self.change(verb, key, {name: (values or {}).get(name) or "" for name in names})
        except ValueError as exc:
            raise EngineError(f"failure: {exc}") from None
        finally:
            links.forget()

    def set(self, key, values, changed):
        return self.edit("set", key, values, changed) if self.mine(key) else super().set(key, values, changed)

    def remove(self, key):
        if self.mine(key):
            self.edit("remove", key)
        else:
            super().remove(key)


class Instances(Mst):
    def kept(self):
        return links.msti_rows()

    def change(self, verb, key, attrs):
        return links.change_msti(verb, key, attrs)

    def add(self, values):
        values = {"disabled": "false", **self.complete(values)}
        own = {row.get("bridge") for row in management().rows_for(self.base)}
        if values["bridge"] not in own and any((row["name"], row["kind"]) == (values["bridge"], "bridge") for row in links.view()[0]):
            return self.edit("add", None, values, values)
        return super().add(values)


class Overrides(Mst):
    def kept(self):
        return links.override_rows()

    def change(self, verb, key, attrs):
        return links.change_override(verb, key, attrs)

    def add(self, values):
        if not values.get("bridge") and links.net.load()["ports"].get(values.get("interface")):
            return self.edit("add", None, values, values)
        homes = {row["bridge"] for row in management().rows_for("interface/bridge/msti")
                 if str(row["identifier"]) == values.get("identifier")}
        if not values.get("bridge") and len(homes) != 1:
            raise EngineError("failure: no such port")
        return super().add({"disabled": "false", "bridge": values.get("bridge") or homes.pop(), **values})


class Frames(Table):
    """The filter and NAT rules of bridges."""

    def rows(self):
        silent, rows = self.engine.open.get(self.name, {}).get("silent", ()), super().rows()
        for row in rows:
            if row["_key"] in silent:
                # Nobody gave the rule an action. It accepts, and the reference says nothing about it.
                row.pop("action", None)
            for name in ("log", "passthrough", "disabled"):
                if row.get(name) == "false":
                    row.pop(name)
        return rows

    def add(self, values):
        key = super().add({"action": "accept", **values})
        if "action" not in values:
            self.engine.open.setdefault(self.name, {}).setdefault("silent", []).append(key)
        return key

    def set(self, key, values, changed):
        new = super().set(key, {"action": "accept", **values}, changed)
        silent = self.engine.open.get(self.name, {}).get("silent", [])
        if key in silent and "action" in changed and "action" in values:
            silent.remove(key)
        return new


class Vrrp(Table):
    """VRRP. An item has an interface of its own, unless address= puts one address on the interface it runs on."""
    constant = {"running": "false", "mtu": "1500", "group-authority": ""}
    ROLE = {"address-active": "master", "waiting": "backup"}
    ABOUT = {"no-address": "its interface has no address of the protocol yet", "no-group": "the leader of its group is not ready",
             "no-password": "its password is missing"}

    def rows(self):
        states = {row[".id"]: row for row in management().rows_for(self.base)}
        rows = super().rows()
        for row in rows:
            state = states[row["_key"]]
            role = None if state["disabled"] else self.ROLE.get(state.get("state"))
            row.update({"running": flag(role == "master"), "invalid": flag(role is None and not state["disabled"])})
            if role:
                row[role] = "true"
            row["interval"] = links.span(links.seconds(row["interval"]))
            if state.get("state") in self.ABOUT:
                row[".about"] = self.ABOUT[state["state"]]
            elif role and row.get("authentication") == "ah":
                # Its check covers the TTL of a packet here, which RouterOS leaves out.
                row[".about"] = "ah works between OpenROS routers only"
            if row.get("group-authority"):
                row["grp-authority" if row["group-authority"] == "self" else "grp-member"] = "true"
            # These only matter with sync-connection-tracking, and the reference does not list them without it.
            for name in ("remote-address", "connection-tracking-port"):
                row.pop(name, None)
        return rows

    def derive(self, row):
        super().derive(row)
        row.setdefault("mac-address", f"00:00:5E:00:01:{int(row.get('vrid', 1)):02X}")

    def prepare(self, wanted, row, given):
        if "group-master" in given:
            # The older word for the same.
            wanted["group-authority"] = wanted.pop("group-master")
        if wanted.get("group-authority") == "none":
            wanted["group-authority"] = ""
        if "interval" in given:
            wanted["interval"] = links.span(links.seconds(wanted["interval"]))
        return super().prepare(wanted, row, given)

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if "interval" in attrs:
            attrs["interval"] = f"{links.seconds(attrs['interval']):g}s"
        return attrs

    def complete(self, values):
        return {"disabled": "false", **super().complete(values)}

    def set(self, key, values, changed):
        # A change may have come with the older word for this.
        return super().set(key, values, {*changed, "group-authority"} if "group-authority" in values else changed)


class Macsec(Table):
    """MACsec. The key agreement makes the device, which needs a port without addresses."""
    COUNTERS = {"InPktsUntagged": "rx-untagged", "InPktsNoTag": "rx-no-tag", "InPktsBadTag": "rx-bad-tag",
                "InPktsUnknownSCI": "rx-unknown-sci", "InPktsNoSCI": "rx-no-sci", "InPktsOverrun": "rx-overrun",
                "OutPktsUntagged": "tx-untagged", "OutPktsTooLong": "tx-too-long"}
    SENT = {"OutOctetsProtected": "tx-sc-protected-byte", "OutPktsProtected": "tx-sc-protected-packet",
            "OutOctetsEncrypted": "tx-sc-encrypted-byte", "OutPktsEncrypted": "tx-sc-encrypted-packet"}
    TAKEN = {"InOctetsValidated": "rx-sc-validated-byte", "InOctetsDecrypted": "rx-sc-decrypted-byte",
             "InPktsUnchecked": "rx-sc-unchecked", "InPktsDelayed": "rx-sc-delayed", "InPktsOK": "rx-sc-ok",
             "InPktsInvalid": "rx-sc-invalid", "InPktsLate": "rx-sc-late", "InPktsNotValid": "rx-sc-not-valid",
             "InPktsNotUsingSA": "rx-sc-not-using-sa", "InPktsUnusedSA": "rx-sc-unused-sa"}
    # A channel has four associations. Their counters are listed side by side.
    PARTS = {"tx-sa-protected": ("sa_list", "OutPktsProtected"), "tx-sa-encrypted": ("sa_list", "OutPktsEncrypted"),
             "rx-sa-ok": ("rx_sc", "InPktsOK"), "rx-sa-invalid": ("rx_sc", "InPktsInvalid"), "rx-sa-not-valid": ("rx_sc", "InPktsNotValid"),
             "rx-sa-not-using-sa": ("rx_sc", "InPktsNotUsingSA"), "rx-sa-unused-sa": ("rx_sc", "InPktsUnusedSA")}
    constant = {"hw-offloaded": "false", "inactive": "true", "status": "inactive", "running": "false",
                **dict.fromkeys([*COUNTERS.values(), *SENT.values(), *TAKEN.values()], "0"), **dict.fromkeys(PARTS, "0,0,0,0")}

    def __init__(self, menu):
        super().__init__(menu)
        self.owned -= {"name"}
        # derive() keeps the key of an item that waits from those who may not read it.
        self.hidden = frozenset()

    def rows(self):
        import openros_lines as lines
        kept = {row[".id"]: row for row in lines.DB.load()[lines.MAC]}
        live = {row[".id"]: row for row in management().rows_for(self.base)}
        rows = super().rows()
        for row in rows:
            state = live[row["_key"]]
            row.update(self.counted(state.get("actual-interface")))
            row.update({"running": flag(state.get("secured")), "inactive": flag(not state["running"] and not state["disabled"]),
                        "status": "disabled" if state["disabled"] else "secured" if state.get("secured") else "negotiating",
                        "hw-offloaded": flag(state.get("actual-hardware-offload") in ("phy", "mac")),
                        "mtu": row.get("mtu") or str(state.get("actual-mtu") or 1468), "ckn": row["ckn"].upper()})
            if windows().trusted():
                row["cak"] = kept[row["_key"]]["cak"].upper()
            else:
                row["_hidden"] = {"cak": "your group may not read private keys"}
        return rows

    def counted(self, dev):
        """The counters of a device, which the kernel keeps for as long as the device is there."""
        if not dev:
            return {}
        try:
            found = json.loads(links.net.command("ip", "-j", "-s", "macsec", "show", links.net.name(dev)))[0]
        except (ValueError, OSError, IndexError):
            return {}
        peers = found.get("rx_sc", [])
        row = {name: str(found.get(key, 0)) for key, name in {**self.COUNTERS, **self.SENT}.items()}
        row.update({name: str(sum(peer.get(key, 0) for peer in peers)) for key, name in self.TAKEN.items()})
        for name, (place, key) in self.PARTS.items():
            channels = [found] if place == "sa_list" else peers
            row[name] = ",".join(str(sum(sa.get(key, 0) for channel in channels for sa in channel.get("sa_list", [])
                                         if sa.get("an") == number)) for number in range(4))
        return row

    def derive(self, row):
        if "status" not in row:
            row[".about"] = "waits for a port that is up and has no addresses"
            if not windows().trusted():
                row.pop("cak", None)
                row["_hidden"] = {"cak": "your group may not read private keys"}
        super().derive(row)

    def prepare(self, wanted, row, given):
        if row is None:
            wanted.setdefault("cak", secrets.token_hex(16).upper())
            wanted.setdefault("ckn", secrets.token_hex(32).upper())
        return wanted

    def add(self, values):
        values = {"disabled": "false", "profile": "default", **values}
        attrs = {name: value for name, value in values.items() if name != "disabled" and value}
        try:
            made = windows().macsec_change("add", {**attrs, "disabled": values["disabled"]}, None)
        except ValueError as exc:
            if not links._exists(values.get("interface", "")):
                raise
            # The port cannot be used now. It may be free when the item is set again.
            raise Incomplete(str(exc)) from None
        return made[".id"]

    def set(self, key, values, changed):
        now = next(row for row in self.rows() if row["_key"] == key)
        old = {name: now[name] for name in self.owned if now.get(name)}
        if "cak" not in old:
            import openros_lines as lines
            old["cak"] = next(row["cak"] for row in lines.DB.load()[lines.MAC] if row[".id"] == key)
        if changed == {"disabled"}:
            return super().set(key, values, changed)
        # A link that runs cannot be changed. It is made again.
        self.remove(key)
        try:
            return self.add({**old, **values})
        except Exception:
            self.add(old)
            raise


class MacsecProfiles(Items):
    names, fresh = {"ciphers": "cipher"}, {"server-priority": "10"}
    WORDS = {"aes-gcm-128": "gcm-aes-128", "aes-gcm-256": "gcm-aes-256"}
    into = {"ciphers": lambda text: MacsecProfiles.WORDS.get(text, text)}
    outof = {"ciphers": lambda row: next((word for word, own in MacsecProfiles.WORDS.items() if own == row.get("cipher")), "aes-gcm-128")}

    def found(self):
        return windows().profiles()

    def rows(self):
        return [{**({"_id": "*1"} if row["name"] == "default" else {}), "_key": row[".id"], **self.row(row)} for row in self.found()]

    def row(self, row):
        first = row["name"] == "default"
        return {**super().row(row), "default": flag(first), **({"default-name": "default"} if first else {})}

    def edit(self, verb, key, attrs):
        row = next((row for row in self.found() if row[".id"] == key), None)
        if row and attrs.get("name") == row["name"]:
            attrs = {name: value for name, value in attrs.items() if name != "name"}
        made = windows().profile_change(verb, attrs, row) if attrs or verb == "remove" else row
        return made[".id"] if verb == "add" else key


class Mesh(Items):
    """The mesh of batman-adv. It has none of the timers of HWMP."""
    names = {"admin-mac": "admin-mac-address"}
    into = {"arp-timeout": lambda text: "0" if text in ("auto", "") else str(round(links.seconds(text)))}
    outof = {"admin-mac": lambda row: (row.get("admin-mac-address") or "00:00:00:00:00:00").upper(),
             "auto-mac": lambda row: flag(not row.get("admin-mac-address")),
             "arp-timeout": lambda row: links.span(int(row["arp-timeout"])) if row.get("arp-timeout") else "auto"}
    fresh = {"mtu": "1500", "disabled": "false"}

    def __init__(self, menu):
        super().__init__(menu)
        self.owned = frozenset(name for name in self.owned if not name.startswith("hwmp-") and name != "reoptimize-paths")

    def found(self):
        links.forget()
        return windows().meshes()

    def row(self, row):
        result = super().row(row)
        return noted({**result, "running": flag(row["running"]), "mac-address": (row.get("mac-address") or links.NO_MAC).upper()}, row)

    def attributes(self, values, names):
        attrs = super().attributes(values, names)
        if attrs.pop("auto-mac", "false") == "true" and "admin-mac-address" in attrs or attrs.get("admin-mac-address") == "00:00:00:00:00:00":
            attrs["admin-mac-address"] = ""
        return attrs

    def set(self, key, values, changed):
        if "auto-mac" in changed:
            changed = changed | {"admin-mac"}
        return super().set(key, values, changed)

    def edit(self, verb, key, attrs):
        row = next((row for row in self.found() if row[".id"] == key), None)
        windows().mesh_change(verb, attrs, row)
        return next(row[".id"] for row in self.found() if row["name"] == attrs["name"]) if verb == "add" else key


class MeshPorts(Items):
    names = {"hello-interval": "hello"}
    into = {"hello-interval": lambda text: str(round(links.seconds(text)))}
    outof = {"hello-interval": lambda row: links.span(row["hello"]), "dynamic": lambda row: "false", "port-type": lambda row: "auto",
             "active-port-type": lambda row: "ethernet-mesh" if row["active-type"] else None,
             "inactive": lambda row: "true" if row["inactive"] else None}
    fresh = {"path-cost": "10", "disabled": "false"}
    absent = frozenset({"port-type"})

    def found(self):
        return windows().mesh_ports()

    def edit(self, verb, key, attrs):
        row = next((row for row in self.found() if row[".id"] == key), None)
        made = windows().mesh_port_change(verb, attrs, row)
        return made[".id"] if verb == "add" else key


class MeshHosts(Live):
    """The addresses that a mesh knows, its own and those behind other routers of it."""

    def rows(self):
        return [{"_key": row[".id"], "_id": foreign(row[".id"]), "mesh": row["mesh"], "type": row["type"], "mac-address": row["mac-address"].upper(),
                 "on-interface": row.get("interface") or None, "lifetime": links.span(int(row["lifetime"])) if "lifetime" in row else None,
                 "age": links.span(int(row["seen"][:-2]) // 1000), "metric": str(row.get("metric") or 0),
                 "seq-number": words(row.get("seq-number")), "active": "true"} for row in windows().mesh_fdb()]


class Detected(Live):
    """What detect-internet found out about the interfaces it was told to look at."""

    def rows(self):
        return [{"_key": row["interface"], "name": row["interface"], "state": row["state"],
                 "state-change-time": f"{datetime.fromtimestamp(row['state-change-time']):%Y-%m-%d %H:%M:%S}" if row.get("state-change-time") else None}
                for row in windows().detected()]


def __getattr__(name):
    """The commands of the menus, which only a command needs."""
    if name == "COMMANDS":
        from openros_interfaces_monitor import COMMANDS
        return COMMANDS
    raise AttributeError(name)


def stores():
    return {
        "interface/vrrp": Vrrp("interface/vrrp"), "interface/macsec": Macsec("interface/macsec"),
        "interface/macsec/profile": MacsecProfiles("interface/macsec/profile"), "interface/mesh": Mesh("interface/mesh"),
        "interface/mesh/port": MeshPorts("interface/mesh/port"), "interface/mesh/fdb": MeshHosts(),
        "interface/detect-internet/state": Detected(),
        "interface/bridge": Bridge(), "interface/bridge/settings": BridgeSettings(), "interface/vlan": Vlan(),
        "interface/bridge/port": Ports("interface/bridge/port"), "interface/bridge/vlan": BridgeVlans("interface/bridge/vlan"),
        "interface/bridge/vlan/mvrp": Declared(), "interface/bridge/host": Hosts("interface/bridge/host"), "interface/bridge/mdb": Groups("interface/bridge/mdb"),
        "interface/bridge/msti": Instances("interface/bridge/msti"),
        "interface/bridge/port/mst-override": Overrides("interface/bridge/port/mst-override"),
        "interface/bridge/filter": Frames("interface/bridge/filter"), "interface/bridge/nat": Frames("interface/bridge/nat"),
        "interface": Interfaces(), "interface/ethernet": Ethernet("interface/ethernet"),
        "interface/veth": Veth("interface/veth"), "interface/vxlan": Vxlan("interface/vxlan"), "interface/macvlan": Macvlan("interface/macvlan"),
        "interface/bonding": Bonding("interface/bonding"), "interface/wireguard": Wireguard("interface/wireguard"),
        "interface/wireguard/peers": Peers("interface/wireguard/peers"), "interface/vxlan/vteps": Vteps("interface/vxlan/vteps"),
        "interface/eoip": Eoip("interface/eoip", "1458"), "interface/eoipv6": Eoip("interface/eoipv6", "1444"),
        **{KINDS[kind][0]: Tunnel(KINDS[kind][0], kind) for kind in links.TUNNELS},
    }
