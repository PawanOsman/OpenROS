# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Stores of the command engine for the firewall, IPv6 and queues."""
from collections import Counter
from contextlib import contextmanager
import datetime
import ipaddress
import re

from openros_engine import SESSION_DEVICE, EngineError, Incomplete, Memory, compact, menus
from openros_engine_menus import AddressListRules, FilterRules, Live, management
from openros_engine_sections import Section
from openros_engine_system import FOREIGN, Menu, yes
from openros_script import nanoseconds


class Rule(Section, FilterRules):
    """Firewall rules. A change sends what it names and nothing else, so a rule keeps the matchers it does not name."""
    refused = {"p2p": ": Linux has no matcher for the programs that share files", "randomise-ports": ": Linux has no full cone NAT",
               "layer7-protocol": ": Linux has no matcher for regular expressions. Use content"}

    def __init__(self, name, spec, page):
        super().__init__(name, spec, page)
        self.commands = {"reset-counters": self.action("reset-counters", "numbers"), "reset-counters-all": (self.counters, ())}
        if "socksify-service" in spec["props"]:
            # It takes the name of an item. Only the number of one that was removed is a number.
            spec["props"]["socksify-service"] = {"k": "str", "raw": True}

    def together(self, verb, rows):
        import openros_firewall
        import openros_ipv6
        return openros_firewall.together() if self.base in RULES[:2] else openros_ipv6.together(self.base)

    def aside(self, key):
        """The values that a rule keeps although its present action has no use for them."""
        import openros_firewall
        import openros_ipv6
        rows = openros_firewall._load()["rules"] if self.base in RULES[:2] else openros_ipv6.saved().get(self.base, [])
        return next((row.get("idle", {}) for row in rows if row[".id"] == key), {})

    def prepare(self, wanted, row, given):
        service = wanted.get("socksify-service", "")
        if not service and given.get("socksify-service") == "":
            raise EngineError("ambiguous value of socksify-service, more than one possible value matches input")
        if not service and row is not None and row.get("socksify-service"):
            # A rule can name another item, but not none any more, as on the reference.
            raise EngineError("input does not match any value of value-name")
        if service.isdecimal() and int(service) < 1 << 32:
            from openros_socks import items
            if service not in items():
                wanted = {**wanted, "socksify-service": f"*{int(service):X}"}
        if wanted.get("action") != "jump" or wanted.get("jump-target"):
            return super().prepare(wanted, row, given)
        if row is None or "jump-target" not in self.aside(row["_key"]):
            raise EngineError("failure: no target chain specified")
        # The rule had a target before it got another action. The backend brings it back.
        wanted = super().prepare({**wanted, "jump-target": "-"}, row, given)
        del wanted["jump-target"]
        return wanted

    def derive(self, row):
        super().derive(row)
        from openros_firewall_rules import TAKES
        if "passthrough" not in TAKES.get(row.get("action", "accept"), ()):
            row.pop("passthrough", None)
        from openros_firewall_rules import GONE, remark
        note = remark(row)
        if note and row.get("disabled") != "true":
            row[".about"] = note
        if GONE.fullmatch(row.get("socksify-service", "")):
            row["socksify-service"] = str(int(row["socksify-service"][1:], 16))

    def add(self, values):
        return self.call("add", self.attributes(values, values))[".id"]

    def set(self, key, values, changed):
        self.call("set", {".id": key, **self.attributes(values, sorted(changed))})
        return key

    def counters(self, values, rows):
        self.call("reset-counters-all", {})


class Closed(Memory):
    """A menu that takes no items, and why."""
    owned = frozenset()

    def __init__(self, name, why):
        super().__init__()
        self.why, self.refused = why, dict.fromkeys(menus()[name]["props"], ": " + why)

    def add(self, values):
        raise EngineError("the menu is not supported by OpenROS: " + self.why)


class AddressList(Live, AddressListRules):
    owned = frozenset({"list", "address", "comment", "disabled", "timeout", "dynamic"})
    family = 4
    # {number: what the entry holds} while several entries change, and how often each is there.
    marks, count = None, Counter()

    @contextmanager
    def together(self, verb, rows):
        """Around the changes of one command, or of several that follow each other. rows: the menu as it is."""
        if self.marks is not None:
            yield
            return
        from openros_address_lists import together
        self.marks = {row["_key"]: self.mark(row) for row in rows if "/" not in row["_key"]}
        self.count = Counter(self.marks.values())
        try:
            with together(verb, self.family):
                yield
        finally:
            self.marks = None

    def taken(self, wanted, row):
        if self.marks is None:
            return super().taken(wanted, row)
        mark = self.mark(wanted)
        return self.count[mark] > (row is not None and self.marks.get(row["_key"]) == mark)

    def note(self, key, new=None, mark=None):
        """Follow a change."""
        if self.marks is None:
            return
        old = self.marks.pop(key, None)
        self.count[old] -= 1
        if new is not None:
            self.marks[new] = mark or old
            self.count[self.marks[new]] += 1

    def rows(self):
        import openros_firewall as firewall
        rows = [{**{key: row[key] for key in ("list", "address", "comment") if key in row}, "_key": row[".id"],
                 "disabled": "true" if row.get("disabled") else "false"} for row in firewall._load()["address-list"]]
        # Entries that end by themselves: those a user gave a timeout, and those that rules and DNS answers add.
        passing = firewall.passing(4, firewall._live()[1])
        return rows + self.named(rows) + [
            {**{key: value for key, value in row.items() if key != ".id"}, "_key": row[".id"], **self.foreign(row),
             "dynamic": "true", "disabled": "false"} for row in passing]

    @staticmethod
    def foreign(row):
        """An entry a rule made has a number of the router, outside those of the user's entries."""
        return {"_id": row[".id"]} if int(row[".id"][1:], 16) >= 0x80000000 else {}

    def prepare(self, wanted, row, given):
        wanted = super().prepare(wanted, row, given)
        if wanted.get("timeout"):
            # The backend knows since when it has such an entry.
            wanted.pop("creation-time", None)
        self.wanted = self.mark(wanted)
        return wanted

    def edit(self, verb, key, values):
        import openros_firewall as firewall
        try:
            return firewall.change("address-list", verb, values, key).get(".id", key)
        except ValueError as failure:
            raise EngineError("failure: " + str(failure)) from None

    def add(self, values):
        key = self.edit("add", None, values)
        self.note(None, key, self.wanted)
        return key

    def set(self, key, values, changed):
        if not changed:
            return key
        new = self.edit("set", key, {name: values.get(name, "") for name in changed})
        self.note(key, new, self.wanted)
        return new

    def remove(self, key):
        # An entry the router added for a name goes with the entry that holds the name.
        if "/" not in key:
            self.edit("remove", key, {})
            self.note(key)

    def found(self, name):
        import openros_firewall as firewall
        try:
            when = datetime.datetime.fromtimestamp(firewall.NAMES.stat().st_mtime)
        except OSError:
            return [], self.system.now()
        return firewall._names().get(name.lower().rstrip("."), []), when


class AddressList6(AddressList):
    family = 6

    @staticmethod
    def written(value):
        import openros_ipv6
        try:
            return str(ipaddress.IPv6Network(value, strict=False))
        except ValueError:
            pass
        try:
            openros_ipv6._entry(value)
        except ValueError:
            raise EngineError(f"failure: {value} is not a valid dns name") from None
        return value

    def rows(self):
        import openros_ipv6
        rows = []
        for row in openros_ipv6.read(openros_ipv6.LIST):
            item = {key: str(row[key]) for key in ("list", "address", "comment", "timeout", "creation-time") if row.get(key)}
            if ":" in item["address"] and "/" not in item["address"]:
                item["address"] += "/128"
            # An address found for a name has a number of the router, and goes with the entry that has the name.
            key = f"{row['parent']}/{row['address']}" if row.get("parent") else row[".id"]
            item.update({"_key": key, "disabled": "true" if row.get("disabled") else "false"})
            if row.get("dynamic"):
                item.update({**self.foreign(row), "dynamic": "true"})
            rows.append(item)
        return rows

    def prepare(self, wanted, row, given):
        self.own(row)
        if row is None:
            wanted.setdefault("address", "::/0")
        if wanted.get("address"):
            wanted["address"] = self.written(wanted["address"])
        if self.taken(wanted, row):
            raise EngineError("failure: already have such entry")
        if row is None:
            wanted["creation-time"] = f"{self.system.now():%Y-%m-%d %H:%M:%S}"
        if wanted.get("timeout"):
            wanted.pop("creation-time", None)
        self.wanted = self.mark(wanted)
        return wanted

    def edit(self, verb, key, values):
        import openros_ipv6
        return management().change(openros_ipv6.LIST, verb, {**({".id": key} if key else {}), **values}).get(".id", key)


class Acting(Menu):
    """A menu with commands of the backend. verbs: those that take the numbers of items. whole: those that take nothing."""

    def __init__(self, name, verbs, whole=(), **values):
        super().__init__(name, **values)
        self.commands.update({verb: self.action(verb, "numbers") for verb in verbs if verb in self.verbs})
        for verb in whole:
            self.commands[verb] = (lambda values, rows, verb=verb: self.call(verb, {}) and None), ()


# ---- helpers of connection tracking ----
HELPERS = ("ftp", "tftp", "irc", "h323", "sip", "pptp", "rtsp", "udplite", "dccp", "sctp")
# What Linux always follows, and what this kernel has no helper for. Nothing about them can be changed.
ALWAYS, NEVER = ("udplite", "dccp", "sctp"), {"pptp": "", "rtsp": "554"}


def helpers():
    found = {row["name"]: row for row in management().rows_for("ip/firewall/service-port")}
    found.update({name: {".id": name, "name": name, "disabled": name in NEVER, "ports": NEVER.get(name)} for name in (*ALWAYS, *NEVER)})
    return [found[name] for name in HELPERS if name in found]


def helper(row):
    import openros_conntrack as conntrack
    followed = conntrack.read(conntrack.TRACKING)[0]["active-ipv4"]
    sip = {} if row["name"] != "sip" else {"sip-direct-media": row.get("effective-direct-media", True),
                                          "sip-timeout": row.get("sip-timeout") or row.get("effective-timeout") or "1h"}
    return {"_id": f"*{HELPERS.index(row['name']) + 1:X}", "ports": None if row["name"] == "h323" else row.get("ports") or None,
            "invalid": not yes(row["disabled"]) and not (followed or row.get("running")), **sip}


def change_helper(verb, attrs):
    name = attrs.get(".id")
    if name not in (*ALWAYS, *NEVER):
        return management().change("ip/firewall/service-port", verb, attrs)
    off = verb == "disable" or yes(attrs.get("disabled", "no"))
    if attrs.keys() - {".id", "disabled"} or off != (name in NEVER):
        raise EngineError(f"failure: the kernel of OpenROS {'has no helper for' if name in NEVER else 'always follows'} {name}")
    return {".id": name}


# ---- queues ----
def queue(row):
    """A queue that is disabled counts as invalid on the reference, too."""
    return {"invalid": bool(row.get("invalid") or row.get("disabled")), "packet-marks": row.get("packet-marks", ""), "packet-mark": row.get("packet-mark", "")}


LINK = re.compile(r"<(pptp|l2tp|sstp|pppoe|ovpn|ppp)-.+>$")


class SimpleQueues(Acting):
    def rows(self):
        # The queue of a PPP user has the name of his link, and Linux another one for the interface of that.
        return [{**row, "target": row["name"]} if row.get("dynamic") == "true"
                and (LINK.match(row.get("name", "")) or SESSION_DEVICE.fullmatch(row.get("target", ""))) else row
                for row in super().rows()]

    refused = dict.fromkeys(("total-priority", "total-limit-at"), ": Linux has no queue for both directions together that could prefer one")


# ---- DHCP for IPv6 ----
class Noted(Menu):
    """A menu that says above an item why it does not work."""

    def rows(self):
        found = super().rows()
        for item in found:
            if note := item.pop("_about", None):
                item[".about"] = note
        return found


def left(text):
    """How long something still holds, as the console writes it."""
    return compact(nanoseconds(str(text))) if text else None


def client6(row):
    """A client. What stays at the usual setting is listed only as far as the reference does."""
    from openros_dhcp6_client import own_duid
    from openros_dhcp_edge import waiting
    from openros_winbox_firewall_data import STEPS, in_hex
    try:
        duid = in_hex(row.get("duid") or own_duid(row).hex())
    except (OSError, ValueError):
        duid = None  # the interface is gone
    own = row.get("custom-client-duid")
    return {"status": STEPS.get(row.get("status"), "stopped"), "duid": duid, "dhcp-server-v6": row.get("server") or "::",
            "custom-duid": own.replace(":", "").upper() if own else None, "invalid": None if yes(row["disabled"]) else row[".id"] in waiting(),
            "use-interface-duid": "yes" if yes(row.get("use-interface-duid", True)) else None,
            "rapid-commit": None if yes(row.get("rapid-commit")) else "no",
            "default-route-distance": row.get("default-route-distance") or "1" if yes(row.get("add-default-route")) else None,
            "default-route-tables": row.get("default-route-tables", "default"), "prefix-hint": row.get("prefix-hint", "::/0"),
            **{key: f"{row[key]}, {left(row[key + '-expires-after'])}" for key in ("address", "prefix") if row.get(key) and row.get(key + "-expires-after")},
            **{key: row.get(key, "") for key in ("dhcp-options", "pool-name", "prefix-address-lists")}}


def client6_write(attrs, verb):
    if verb == "add":
        # A new client of the reference speaks for the router and takes the short way.
        attrs = {"use-interface-duid": "no", "rapid-commit": "yes", **attrs}
    if attrs.get("default-route-tables") == "default":
        attrs["default-route-tables"] = ""
    return attrs


def server6(row):
    from openros_dhcp6 import own_duid
    try:
        duid = "0x" + own_duid(row["interface"])
    except (OSError, ValueError):
        duid = None
    return {"invalid": row.get("status") == "stopped", "duid": duid, "dhcp-option": row.get("dhcp-options", ""),
            "address-lists": row.get("address-lists", ""), "dynamic": bool(row.get("dynamic")),
            "allow-dual-stack-queue": None if yes(row.get("allow-dual-stack-queue", True)) else "no",
            **{key: row.get(key) or None for key in ("binding-script", "insert-queue-before", "parent-queue")}}


def queue6_write(attrs, verb):
    """A queue that is not there would leave the clients without their limit."""
    from openros_engine_services import limited
    return limited(attrs, verb)


def binding6(row):
    from openros_winbox_firewall_data import in_hex
    prefix = row["binding-type"] == "prefix"
    return {"duid": in_hex(row["duid"]), "ia-type": "pd" if prefix else "na", "address": row["address"] + ("" if prefix else "/128"),
            "iaid": row.get("iaid"), "active-server": row.get("active-server") or "none", "client-address": row.get("client-address") or "::",
            "last-seen": left(row.get("last-seen")) or "never", "expires-after": left(row.get("expire-time")),
            "dhcp-option": row.get("dhcp-options", ""), "radius": False,
            "prefix-pool": row.get("prefix-or-address-pool", "") if prefix and yes(row.get("dynamic")) else "", "address-lists": row.get("address-lists", ""), "rate-limit": row.get("rate-limit") or None,
            "allow-dual-stack-queue": row.get("allow-dual-stack-queue"),
            **{key: row.get(key) or None for key in ("queue-type", "insert-queue-before", "parent-queue")}}


class Bindings6(Acting):
    refused = {"prefix-pool": ": a binding has the pool of its server"}

    def attributes(self, values, names):
        # A switch that is taken away is neither on nor off. The one of the server counts then.
        attrs = super().attributes(values, names)
        return {**attrs, **{name: "" for name in names if name == "allow-dual-stack-queue" and values.get(name) is None}}


class Servers6(Menu):
    refused = {"use-radius": ": the DHCPv6 server is not connected to the RADIUS servers of the router",
               "use-reconfigure": ": Kea cannot ask a client to renew",
               "ignore-ia-na-bindings": ": Kea answers every request for an address. Use address-pool=static-only"}


def binding6_write(attrs, verb):
    queue6_write(attrs, verb)
    if "binding-type" in attrs:
        attrs["binding-type"] = {"pd": "prefix", "na": "address"}.get(attrs["binding-type"], attrs["binding-type"])
    if "address" in attrs:
        attrs["address"] = attrs["address"].removesuffix("/128")
    return attrs


def relay6(row):
    from openros_dhcp_edge import waiting
    off, why = yes(row["disabled"]), waiting().get(row[".id"])
    toward = "%" + row["upstream-interface"] if row.get("upstream-interface") else ""
    note = {"_about": why} if why and not off and "link-address" in row else {}
    return {"dhcp-server": ",".join(server + toward for server in row["dhcp-server"].split(",")), "dhcp-options": row.get("dhcp-options", ""),
            "invalid": off or bool(why), "link-address": row.get("link-address", "::"), "delay-threshold": row.get("delay-threshold", "none"),
            "upstream-interface": None, **note}


def relay6_write(attrs, verb):
    if "dhcp-server" in attrs:
        found = [server.partition("%")[::2] for server in attrs["dhcp-server"].split(",") if server]
        toward = {dev for _, dev in found}
        if len(toward) > 1:
            raise EngineError("failure: all servers of a relay are reached through one interface")
        attrs["dhcp-server"] = ",".join(server for server, _ in found)
        attrs.setdefault("upstream-interface", "".join(toward))
    if attrs.get("link-address") == "::":
        attrs["link-address"] = ""
    return attrs


# ---- IPv6 addresses and neighbors ----
def address6(row):
    policy = row.get("from-pool-policy")
    # The loopback has the first number of those the kernel's own addresses get, so that it is listed first.
    first = {"_id": f"*{FOREIGN:X}"} if row["interface"] == "lo" and yes(row["dynamic"]) and row["address"] == "::1/128" else {}
    return {**first, "actual-interface": row["interface"], "from-pool": row.get("from-pool") or "", "link-local": True if row["scope"] == 1 else None,
            "global": True if row["scope"] == 0 else None, "from-pool-policy": None if policy == "recommended" else policy}


def neighbors6():
    from openros_winbox_firewall_data import neighbors
    return neighbors()


def neighbor6(row):
    # An entry of the configuration has no state of its own.
    return {"status": "" if row["status"] == "permanent" else row["status"], "router": True if row["router"] else None, "vrf": row["vrf"]}


# ---- neighbor discovery ----
UNSET = {"mtu": None, "reachable-time": "s", "retransmit-interval": "s", "hop-limit": None}


def spelled(value):
    return compact(int(value) * 10 ** 9)


def nd(row):
    low, _, high = row["ra-interval"].partition("-")
    values = {key: "unspecified" if not row.get(key) else spelled(row[key]) if unit else row[key] for key, unit in UNSET.items()}
    if low.isdecimal() and high.isdecimal():
        values["ra-interval"] = f"{spelled(low)}-{spelled(high)}"
    # The entry for all interfaces has the first number, also when the backend saves it with the first change.
    first = {"_id": "*1"} if row["interface"] == "all" else {}
    return {**first, **values, "ra-lifetime": spelled(row["ra-lifetime"]) if row["ra-lifetime"] else "none", "invalid": False,
            "default": row["interface"] == "all", "dns": row.get("dns-servers") or None, "pref64": row.get("pref64") or None}


def nd_write(attrs, verb):
    for key in {*UNSET, "ra-lifetime", "ra-delay"} & attrs.keys():
        if attrs[key] in ("unspecified", "none"):
            attrs[key] = "0"
        elif key not in ("mtu", "hop-limit"):
            try:
                whole, part = divmod(nanoseconds(attrs[key]), 10 ** 9)
            except ValueError:
                raise EngineError(f"invalid time value for argument {key}") from None
            if part:
                raise EngineError(f"failure: {key} is a number of whole seconds on OpenROS")
            attrs[key] = str(whole)
    return attrs


def nd_prefix(row):
    return {"6to4-interface": row.get("6to4-interface", "none"), "dhcp6-pd-preferred": False,
            "invalid": not yes(row["disabled"]) and not row["running"]}


def nd_prefixes():
    """The reference does not say of an entry of the user's that it is not dynamic."""
    return [{key: value for key, value in row.items() if key != "dynamic" or value} for row in management().rows_for("ipv6/nd/prefix")]


def nd_prefix_write(attrs, verb):
    if attrs.get("6to4-interface") == "none":
        attrs["6to4-interface"] = ""
    return attrs


def nd_proxy_write(attrs, verb):
    if attrs.get("interface") in (None, "", "*0") and verb == "add" or attrs.get("address") in ("", "::"):
        raise Incomplete("failure: a proxy entry needs an address and an interface")
    return attrs


def nd_settings(row):
    from openros_winbox_firewall_data import nd_settings as settings
    ignored = row.get("ra-ignored-options")
    return {"router-advertisement-ignored-options": "" if ignored in (None, "none") else ignored,
            "router-advertisement-route-distance": settings()[0]["distance"]}


def nd_settings_write(attrs, verb):
    if attrs.get("ra-ignored-options") == "":
        attrs["ra-ignored-options"] = "none"
    return attrs


class Settings6(Menu):
    """The settings of IPv6. All but the fast path, which the kernel does not have: its counters stay at zero."""
    refused = {"allow-fast-path": ": Linux has no fast path to turn off"}

    def __init__(self, name):
        super().__init__(name, read=self.counters)
        self.owned = frozenset(self.spec["set"]) - {"allow-fast-path"}
        self.names = {key: key for key in self.owned}

    def raw(self):
        import openros_ipv6_address as address
        return [address.settings()]

    def call(self, verb, attrs):
        import openros_ipv6_address as address
        return address.change_settings(attrs)

    @staticmethod
    def counters(row):
        return {"ipv6-fast-path-active": False, "ipv6-fasttrack-active": False,
                **dict.fromkeys((f"ipv6-{kind}-{what}" for kind in ("fast-path", "fasttrack") for what in ("packets", "bytes")), 0)}


def option6(row):
    return {**({"default": True} if row.get("default") else {}), "value": row.get("value", ""), "raw-value": row.get("raw-value", "")}


def renamed(menu, **names):
    """The backend's names of properties that the console calls something else."""
    return {menu: {key.replace("_", "-"): value for key, value in names.items()}}


NAMES = {**renamed("ipv6/nd", dns="dns-servers"),
         "ipv6/nd/settings": {"router-advertisement-ignored-options": "ra-ignored-options",
                              "router-advertisement-route-distance": "ra-route-distance"},
         **renamed("ipv6/dhcp-client", custom_duid="custom-client-duid"), **renamed("ipv6/dhcp-server", dhcp_option="dhcp-options"),
         **renamed("ipv6/dhcp-server/binding", dhcp_option="dhcp-options", ia_type="binding-type"),
         **renamed("ipv6/dhcp-relay/option", only_if_mac_available="only-if-client-mac-available")}

# ---- commands besides the usual verbs ----
def waiting(values, rows):
    """What waits in all queues of the router."""
    import openros_qos as qos
    found = qos.backlog().values()
    return [{"queued-packets": sum(item[1] for item in found), "queued-bytes": sum(item[2] for item in found)}]


def relayed(values, rows):
    from openros_dhcp_edge import passed
    counts = passed()
    return [dict(zip((".id", "requests", "responses"), (row[".id"], *counts.get(row["_key"], (0, 0))))) for row in rows]


def reset_relayed(values, rows):
    from openros_dhcp_edge import reset_passed
    reset_passed()


def reconfigure(values, rows):
    if not rows:
        raise EngineError("missing value(s) of argument(s) numbers")
    if any(row.get("status") != "bound" for row in rows):
        raise EngineError("failure: no server has given this binding to a client")
    raise EngineError("failure: the DHCPv6 server of OpenROS cannot ask a client to come back")


def uncounted(values, rows):
    """calea has no rules on OpenROS, so a number never names one."""
    raise EngineError("missing value(s) of argument(s) numbers")


def report(facts, unnamed="numbers"):
    """A monitor. What draws it is read with the first one, so that the other commands do not wait for it."""
    def run(values, rows):
        from openros_interfaces_monitor import monitor
        return monitor(facts, unnamed=unnamed)[0](values, rows)
    return run


WORDS = ("once", "as-value", "without-paging")
COMMANDS = {
    "queue": {"monitor": (report(waiting, None), WORDS, (*WORDS, "do", "duration", "interval", "proplist", "file", "append",
                                                         "freeze-frame-interval"))},
    "ipv6/dhcp-relay": {"monitor": (report(relayed), ("numbers", *WORDS)), "reset-counters": (reset_relayed, (), ())},
    "ipv6/dhcp-server/binding": {"send-reconfigure": (reconfigure, ("numbers",))},
    "ip/firewall/calea": {"reset-counters": (uncounted, ("numbers",)), "reset-counters-all": (lambda values, rows: None, (), ())},
}


class Prefixes(Menu):
    refused = {"dhcp6-pd-preferred": ": radvd has no such flag"}


def connection(row):
    """Both families list a protocol by the same name."""
    from openros_firewall_rules import PROTOCOLS
    number = {"ipv6-tunn": 41, "97": 97, "115": 115}.get(row["protocol"])
    return {"protocol": next((name for name, value in PROTOCOLS.items() if value == number), row["protocol"]),
            **{key: None for key in ("src-port", "dst-port", "reply-src-port", "reply-dst-port", "icmp-type", "icmp-code", "icmp-id") if row.get(key) == ""}}


MENUS = {
    "ip/firewall/connection": lambda name: Menu(name, read=connection),
    "ipv6/firewall/connection": lambda name: Menu(name, read=connection),
    "ip/firewall/service-port": lambda name: Menu(name, read=helper, source=helpers, change=change_helper),
    "ip/firewall/layer7-protocol": lambda name: Menu(name, read=lambda row: {key: row.get(key, "") for key in ("name", "regexp")}),
    "ipv6/address": lambda name: Menu(name, read=address6),
    "ipv6/neighbor": lambda name: Menu(name, read=neighbor6, source=neighbors6),
    "ipv6/settings": Settings6,
    "ipv6/nd": lambda name: Menu(name, read=nd, write=nd_write, names=NAMES[name]),
    "ipv6/nd/prefix/default": Prefixes,
    "ipv6/nd/prefix": lambda name: Prefixes(name, read=nd_prefix, write=nd_prefix_write, source=nd_prefixes),
    "ipv6/nd/proxy": lambda name: Menu(name, write=nd_proxy_write),
    "ipv6/nd/settings": lambda name: Menu(name, read=nd_settings, write=nd_settings_write, names=NAMES[name]),
    "ipv6/dhcp-client": lambda name: Acting(name, ("renew", "release"), read=client6, write=client6_write, names=NAMES[name]),
    "ipv6/dhcp-client/option": lambda name: Menu(name, read=option6),
    "ipv6/dhcp-server": lambda name: Servers6(name, read=server6, write=queue6_write, names=NAMES[name]),
    "ipv6/dhcp-server/binding": lambda name: Bindings6(name, ("make-static",), read=binding6, write=binding6_write, names=NAMES[name]),
    "ipv6/dhcp-server/option": lambda name: Menu(name, read=option6),
    "ipv6/dhcp-relay": lambda name: Noted(name, read=relay6, write=relay6_write),
    "ipv6/dhcp-relay/option": lambda name: Menu(name, read=option6, names=NAMES[name]),
    "ipv6/pool": lambda name: Noted(name, read=lambda row: {
        "dynamic": yes(row.get("dynamic")), "inactive": not row.get("actual-prefix"), "actual-prefix": row.get("actual-prefix") or None,
        **{key: left(row.get(key)) for key in ("preferred-lifetime", "valid-lifetime")},
        "_about": row.get("note")}),
    "queue/simple": lambda name: SimpleQueues(name, ("reset-counters",), ("reset-counters-all",), read=lambda row: {**queue(row), "dynamic": bool(row.get("dynamic"))}),
    "queue/tree": lambda name: Acting(name, ("reset-counters",), ("reset-counters-all",), read=queue),
    # An export names an interface when its queue is not the one its kind of interface has.
    "queue/interface": lambda name: Menu(name, read=lambda row: {"_usual": {"queue": row["default-queue"]}}),
}

RULES = [f"{family}/firewall/{kind}" for family in ("ip", "ipv6") for kind in ("filter", "nat", "mangle", "raw")]


def stores():
    registry = management().sections.registry()
    return {"ip/firewall/address-list": AddressList(), "ipv6/firewall/address-list": AddressList6(),
            "ip/firewall/calea": Closed("ip/firewall/calea", "it hands no traffic to authorities"),
            **{name: Rule(name, menus()[name], registry[name]) for name in RULES}, **{name: make(name) for name, make in MENUS.items()}}
