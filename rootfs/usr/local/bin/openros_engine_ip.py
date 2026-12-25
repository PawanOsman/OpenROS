# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Live stores of the command engine for the small IP services: neighbors, sharing, discovery, flows and SNMP.

The windows of the same menus in openros_winbox_ip_windows know what a backend wants besides the values the reference
has. The stores here use the same functions, so that a rule added on the console and one added in WinBox are the same.
"""
from datetime import datetime
import ipaddress as ip
import json
import re
import subprocess
import time

from openros_engine import EngineError, Incomplete, compact, nanoseconds
from openros_engine_menus import management
from openros_engine_system import Menu, page, seconds, span, yes
from openros_interfaces_monitor import act, chosen, monitor
from openros_tools_commands import choice, missing


def windows():
    """Read when a menu needs it, as the windows are many."""
    import openros_winbox_ip_windows
    return openros_winbox_ip_windows


def through(menu, work):
    """A change as the window makes it. work(verb, attrs, row of the backend or None)."""
    def change(verb, attrs):
        attrs = dict(attrs)
        ident = attrs.pop(".id", None)
        row = None
        if verb != "add":
            rows = management().rows_for(menu)
            row = next((row for row in rows if row.get(".id") == ident), None) if ident else rows[0]
            if row is None:
                raise EngineError("no such item")
        return work(verb, attrs, row)
    return change


# What stands for no value in the listing of a new item.
NOTHING = ("", "none", "0.0.0.0", "::", "::/0", "00:00:00:00:00:00")


class Service(Menu):
    """needs: values without which an item does nothing, as on the reference, and which wait until they are given.
    A read function may give _about, the note of the router on an item."""

    def __init__(self, name, *args, needs=(), actions=None, **values):
        super().__init__(name, *args, **values)
        self.needs = needs
        for verb, (command, *unnamed) in (actions or {}).items():
            if command in self.verbs:
                self.commands[verb] = self.action(command, *unnamed)

    def rows(self):
        rows = super().rows()
        for row in rows:
            note = row.pop("_about", None)
            if note:
                row[".about"] = note
        return rows

    def complete(self, values):
        for name in self.needs:
            if values.get(name, "") in NOTHING:
                raise Incomplete(f"missing value(s) of argument(s) {name}")
        return super().complete(values)


class Socksify(Service):
    """The SOCKS5 service of this router asks for an account. Another server may do without one."""

    def complete(self, values):
        if values.get("socks5-server") == "127.0.0.1":
            for name in ("socks5-user", "socks5-password"):
                if not values.get(name):
                    raise Incomplete(f"missing value(s) of argument(s) {name}")
        return super().complete(values)

    def drop(self, row):
        # Firewall rules that name a removed item keep its number, as on the reference.
        self.call("remove", {".id": row["_key"], "left-as": row[".id"]})


# ---- neighbors ----
def vrfs():
    """{interface: VRF}, for the interfaces that are in one."""
    return {port: row["name"] for row in management().rows_for("ip/vrf") if not yes(row.get("disabled"))
            for port in filter(None, str(row.get("interfaces") or "").split(","))}


def arp_rows():
    inside, made = vrfs(), leased()
    return [{**row, "vrf": inside.get(row["interface"], "main"), "dhcp": (row["address"], row["interface"]) in made}
            for row in windows().arp_rows()]


def leased():
    """The entries that a DHCP server with add-arp made."""
    from openros_dhcp import BOUND, runtime
    try:
        return {(address, entry[0]) for address, entry in runtime(BOUND).get("arp", {}).items()}
    except (OSError, ValueError, TypeError, AttributeError):
        return set()


def arp(row):
    states = row["status"].split(",")
    return {"status": None if str(row.get("published")).lower() in ("true", "yes") else row["status"] or None,
            "complete": bool(row.get("mac-address")) and not {"failed", "incomplete"} & set(states),
            "vrf": row.get("vrf", "main"), "dhcp": row.get("dhcp", False), "invalid": False}


DISCOVERY = {"cdp", "lldp", "mndp"}
LLDP = ("!address4 !address6 !lldp-chassis-id-subtype !lldp-chassis-id !lldp-port-id-subtype !lldp-port-id !lldp-port-description"
        " !lldp-system-name !lldp-system-description !lldp-ttl !lldp-system-caps !lldp-system-caps-enabled")


def socks(row):
    note = None
    if yes(row.get("enabled")):
        note = {"waiting for a user": "no user is enabled, and nobody can use the server without signing in, so its port stays closed",
                "waiting for an access rule": "no access rule allows anything, so the port stays closed"}.get(row.get("status")) or (
            "the passwords of its users go over the network without encryption" if row.get("local-address") == "0.0.0.0" else
            f"listens at {row.get('local-address')} only and leads to the managed HTTPS services only")
    return {"_about": note}


def neighbors(lldp=False):
    """What told of itself. An address the router looked up is an entry of the ARP table, not of this list."""
    def source():
        found = []
        for row in management().rows_for("ip/neighbor"):
            heard = DISCOVERY & set(re.split(r"[,\s]+", str(row.get("discovered-by", "")).lower()))
            if not heard or lldp and "lldp" not in heard:
                continue
            shown = {key: value for key, value in row.items() if key.startswith("lldp-") == lldp or key in (
                ".id", "address", "ip-address", "ipv6-address", "mac-address")}
            shown["interface"] = row.get("ports") or row["interface"]
            if lldp:
                shown.update({"address4": shown.pop("ip-address", None), "address6": shown.pop("ipv6-address", None),
                              "lldp-ttl": span(row["lldp-ttl"])})
            else:
                shown.update({"age": span(row["age"]), "uptime": span(row["uptime"]) if "uptime" in row else None,
                              "unpack": row.get("unpacking"), "ipv6": bool(row.get("ipv6-address")),
                              "system-caps": row.get("system-caps", ""), "system-caps-enabled": row.get("system-caps-enabled", "")})
            found.append(shown)
        return found
    return source


class Discovery(Service):
    refused = {"dying-gasp": ": Linux does not learn that the power goes"}


class Arp(Service):
    def derive(self, row):
        # An entry that waits for its addresses.
        for key, value in {"complete": "false", "dhcp": "false", "dynamic": "false", "vrf": "main"}.items():
            row.setdefault(key, value)
        # The router asked for this address and nobody answered yet.
        if row.get("dynamic") == "true" and row.get("mac-address") == "00:00:00:00:00:00":
            del row["mac-address"]

    def complete(self, values):
        # A published address needs no MAC address of its own: the router answers with that of the interface.
        if values.get("published") == "true" and values.get("mac-address", "") in NOTHING:
            values = {key: value for key, value in values.items() if key != "mac-address"}
            return {key: value for key, value in Menu.complete(self, values).items() if key != "mac-address"}
        if values.get("mac-address", "") in NOTHING:
            raise Incomplete("missing value(s) of argument(s) mac-address")
        return super().complete(values)


# ---- settings ----
# What a new router has where OpenROS chose another value than the reference, so that an export need not name it.
SETTINGS = {"max-neighbor-entries": 1024, "icmp-rate-limit": 1000, "ipv4-fragment-time": 30, "tcp-syncookies": True}


def settings(row):
    """No packet takes a path beside the ordinary one that the kernel counts on its own."""
    return {"_usual": SETTINGS, "arp-timeout": span(row["arp-timeout"]), "icmp-rate-mask": hex(int(row["icmp-rate-mask"])),
            "ipv4-fast-path-active": False, "ipv4-fasttrack-active": False,
            **dict.fromkeys((f"ipv4-{kind}-{what}" for kind in ("fast-path", "fasttrack") for what in ("packets", "bytes")), 0)}


def settings_write(attrs, _verb):
    if "arp-timeout" in attrs:
        attrs["arp-timeout"] = str(seconds(attrs["arp-timeout"]))
    if "icmp-rate-mask" in attrs:
        try:
            attrs["icmp-rate-mask"] = str(int(attrs["icmp-rate-mask"], 0))
        except ValueError:
            raise EngineError("invalid value for argument icmp-rate-mask") from None
    return attrs


# ---- name service ----
def forwarder(row):
    """Without a server for DNS over HTTPS there is no certificate to check."""
    return {"verify-doh-cert": row.get("verify-doh-certificate") if row.get("doh-servers") or not yes(
        row.get("verify-doh-certificate")) else None}


def cached(everything=False):
    """What the name service knows. With everything also the names it makes of addresses, and those that do not exist."""
    def source():
        rows = []

        def tell(row, **values):
            rows.append({".id": f"*{len(rows) + 1:X}", "name": row["name"], "ttl": row.get("ttl", "0s"), "static": False, **values})
        for row in management().rows_for("ip/dns/cache"):
            kind, data, mine = row.get("type", "A"), str(row.get("data", "")), row.get("source") == "static"
            if row.get("source") == "negative":
                tell(row, negative=True, **({} if data == "NXDOMAIN" else {"type": kind}))
                continue
            if kind == "SRV":
                data = " ".join(data.split(" ")[2:])
            tell(row, type=kind, **({"static": True, "ttl": "0s"} if mine else {}), **({} if kind == "TXT" and mine else {"data": data}))
            if mine and kind in ("A", "AAAA"):
                tell({"name": ip.ip_address(data).reverse_pointer}, type="PTR", data=row["name"] + ".", static=True)
        return rows if everything else [row for row in rows if "negative" not in row and not (row["static"] and row["type"] == "PTR")]
    return source


# ---- file sharing ----
def smb(row):
    return {"_usual": {"comment": "OpenROS", "interfaces": ""}, "enabled": windows().smb_state(row)}


def smb_write(attrs, _verb):
    if "enable" in attrs:
        words = {"yes": "yes", "true": "yes", "auto": "auto", "no": "no", "false": "no"}
        if attrs["enable"] not in words:
            raise EngineError("input does not match any value of enabled")
        windows()._switch(words[attrs["enable"]], attrs)
    return attrs


def folder(row):
    """The reference writes the folder of a share from the root of the disk. All of them are in one place here."""
    usual = {"name": "pub", "directory": "/pub", "disabled": True, "require-encryption": True}
    return {"directory": "/" + row["directory"], **({"_usual": usual} if yes(row.get("default")) else {})}


def folder_write(attrs, _verb):
    if "directory" in attrs:
        attrs["directory"] = attrs["directory"].strip("/")
    return attrs


class Share(Service):
    def complete(self, values):
        # A new share asks for encryption unless its owner says no.
        return {"require-encryption": "true", **{key: value for key, value in super().complete(values).items()
                                                 if key != "require-encryption" or key in values}}


# ---- hours of a day ----
DAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")


def spans(value):
    """07:00-21:30 of the backend as 7h-21h30m."""
    if value in (None, "", "none"):
        return ""

    def edge(text):
        hours, minutes = map(int, text.split(":"))
        return span(hours * 3600 + minutes * 60)
    return ",".join("-".join(map(edge, part.split("-"))) for part in str(value).split(","))


def clocks(value, name):
    parts = []
    for part in filter(None, value.split(",")):
        edges = part.split("-")
        try:
            low, high = map(seconds, edges)
        except ValueError:
            raise EngineError(f"invalid value for argument {name}") from None
        if low % 60 or high % 60:
            raise EngineError(f"{name}: OpenROS counts these hours in whole minutes")
        if not 0 <= low < high <= 86400:
            raise EngineError(f"value of {name} is out of range (0s-1d)")
        parts.append("-".join(f"{edge // 3600:02}:{edge // 60 % 60:02}" for edge in (low, high)))
    return ",".join(parts)


def pause(end):
    if not end:
        return {"pause-till": None}
    end = datetime.fromisoformat(end)
    return {"pause-till": end.astimezone().strftime("%Y-%m-%d %H:%M:%S"),
            "pause-left": span(max(0, round(end.timestamp() - time.time())))}


def kid(row):
    return {**{day: spans(row.get(day)) for day in DAYS},
            **{"tur-" + day: spans(row.get("unlimited-rate-" + day)) for day in DAYS},
            "rate-limit": row.get("rate-limit") or "", "pause-duration": None, "about": None, "_about": row.get("about"),
            **{key: True if row.get(key) else None for key in ("blocked", "rate-limited")}, **pause(row.get("pause-till"))}


def kid_write(attrs, _verb):
    for day in DAYS:
        if day in attrs:
            attrs[day] = clocks(attrs[day], day) or "none"
        if "unlimited-rate-" + day in attrs:
            attrs["unlimited-rate-" + day] = clocks(attrs["unlimited-rate-" + day], "tur-" + day)
    return attrs


def device(row):
    up, _, down = str(row.get("rate-up-down") or "").partition("/")
    return {"rate-up": up or None, "rate-down": down or None, "limited": bool(row.get("limited")), "blocked": bool(row.get("blocked")),
            # Which sites a device visits is not looked at.
            "inactive": not row.get("ip-address"), "activity": "", "idle-time": row.get("idle-time")}


class KidDevices(Service):
    """The devices next to the router. One the router found is kept from the moment somebody gives it a name."""
    adopts = True

    def prepare(self, wanted, row, given):
        if row is None and "user" not in given:
            raise EngineError("missing value(s) of argument(s) user")
        if not wanted.get("name"):
            raise EngineError("failure: name is required")
        return super().prepare(wanted, row, given)

    def set(self, key, values, changed):
        made = self.call("set", {".id": key, **self.attributes(values, sorted(changed))})
        return str(made[".id"]) if isinstance(made, dict) else key


# ---- flows ----
FLOW_NAMES = {
    "last-forwarded": "Last Forwarded", "first-forwarded": "First Forwarded", "sys-init-time": "System Init Time",
    "packets": "Packets", "bytes": "Bytes", "in-interface": "In Interface", "out-interface": "Out Interface",
    "src-address": "Src. Address", "dst-address": "Dst. Address", "src-port": "Src. Port", "dst-port": "Dst. Port",
    "protocol": "Protocol", "tos": "IP ToS", "tcp-flags": "TCP Flags", "icmp-type": "ICMP Type", "icmp-code": "ICMP Code"}


def exported():
    """What the exporter puts into its records. Its templates are fixed, so nothing here can be changed."""
    sent = {name for name, _, there in windows().EXPORTED if there}
    from openros_engine import menus
    return [{name: FLOW_NAMES.get(name) in sent for name in menus()["ip/traffic-flow/ipfix"]["props"]}]


def flow_target(row):
    version = str(row.get("version", "")).lower()
    return {"version": "ipfix" if version == "10" else version, "src-address": row.get("src-address") or "0.0.0.0"}


def flow_target_write(attrs, _verb):
    if attrs.get("src-address") == "0.0.0.0":
        attrs["src-address"] = ""
    return attrs


# ---- SNMP ----
def snmp(row):
    known = {} if windows().trusted() else {"_hidden": {"trap-community": PRIVATE_NAME}}
    return {"_usual": {"trap-generators": ""}, "src-address": row.get("src-address") or "::",
            "trap-community": windows().community_name({".id": "trap-community"}) or None, **known}


def snmp_write(attrs, _verb):
    if attrs.get("src-address") in ("::", "0.0.0.0"):
        attrs["src-address"] = ""
    return attrs


KEYS = ("authentication-protocol", "encryption-protocol")
PROTOCOLS = {"SHA-256": "SHA256", "AES": "AES"}


PRIVATE_NAME = "your group may not read the names of communities"


class Named(Service):
    """The name of a community is a password. Without the right to read it there is none, not an empty or a usual one."""

    def derive(self, row):
        for key in row.get("_hidden", ()):
            row.pop(key, None)


class Community(Named):
    """Without security a community has no keys, and the protocols listed with it are the usual ones of the reference."""

    def __init__(self, *args, **values):
        super().__init__(*args, **values)
        # One that waits with a name is a v3 user without its passwords.
        self.hidden -= {"name"}

    def complete(self, values):
        if values.get("security") == "private":
            for key in ("authentication-password", "encryption-password"):
                if not values.get(key):
                    raise Incomplete(f"missing value(s) of argument(s) {key}")
        found = super().complete(values)
        for key in KEYS:
            if key not in values:
                found.pop(key, None)
        return found

    def rows(self):
        rows = super().rows()
        waiting = any(row.get("addresses") == ANYWHERE for row in rows) and yes(management().rows_for("snmp")[0].get("enabled"))
        for row in rows:
            if waiting and row.get("addresses") == ANYWHERE and row.get("disabled") != "true":
                row[".about"] = "lets nobody in until it has addresses"
        return rows


ANYWHERE = "::/0"


def community(row):
    known = {"name": windows().community_name(row)} if windows().trusted() else {"_hidden": {"name": PRIVATE_NAME}}
    # That there is no password is no secret.
    empty = {key: "" for key in ("authentication-password", "encryption-password") if not yes(row.get(key + "-set"))}
    return {**known, **empty, **{key: PROTOCOLS.get(row.get(key)) for key in KEYS}}


def community_write(attrs, _verb):
    if attrs.get("authentication-protocol") == "SHA256":
        attrs["authentication-protocol"] = "SHA-256"
    return attrs


# ---- small services ----
def cloud(row):
    # Another server never sets the clock of the router. NTP does.
    return {"ddns-enabled": "yes" if yes(row.get("ddns-enabled")) else "auto", "update-time": False,
            "ddns-update-interval": span(row["ddns-update-interval"]) if yes(row.get("ddns-enabled")) else "none"}


def cloud_write(attrs, _verb):
    if "ddns-enabled" in attrs:
        attrs["ddns-enabled"] = "true" if attrs["ddns-enabled"] in ("yes", "true") else "false"
    if attrs.get("ddns-update-interval") == "none":
        raise EngineError("OpenROS has no cloud that asks for an update. Choose an interval of a minute or more")
    if "ddns-update-interval" in attrs:
        attrs["ddns-update-interval"] = str(seconds(attrs["ddns-update-interval"]))
    return attrs


def media_settings(row):
    return {"thumbnails": "" if row.get("thumbnails") == "automatic" else row.get("thumbnails")}


def media_settings_write(attrs, _verb):
    if attrs.get("thumbnails") == "":
        attrs["thumbnails"] = "automatic"
    return attrs


# ---- commands besides the usual verbs ----
def pause_lists(values, _rows):
    """The lists pause together. Without a duration they stay so until they are enabled."""
    from openros_resolver import change
    lasts = nanoseconds(values.get("duration", "0s")) // 10**9
    for row in management().rows_for("ip/dns/adlist"):
        if not yes(row.get("disabled")):
            act(change, "ip/dns/adlist", "pause", {".id": row[".id"], "pause-duration": lasts})


def reload_lists(_values, _rows):
    for row in management().rows_for("ip/dns/adlist"):
        act(management().change, "ip/dns/adlist", "reload", {".id": row[".id"]})


def pause_kids(values, rows):
    if "duration" in values and "till" in values:
        raise EngineError("choose duration or till, not both")
    lasts = nanoseconds(values["duration"]) // 10**9 if "duration" in values else 0
    if "till" in values:
        try:
            lasts = round(datetime.fromisoformat(values["till"]).timestamp() - time.time())
        except ValueError:
            raise EngineError("invalid value for argument till") from None
    if lasts < 1 and values:
        raise EngineError("a pause ends in the future")
    for row in chosen(rows):
        # Without an end the pause lasts until resume, whatever the one before was.
        act(management().change, "ip/kid-control", "set",
            {".id": row["_key"], "pause-duration": f"{lasts}s" if lasts else "", "paused": "true"})


def resume_kids(_values, rows):
    for row in chosen(rows):
        act(management().change, "ip/kid-control", "resume", {".id": row["_key"]})


def way(values, _rows):
    """The route a packet of this router would take."""
    import ipaddress
    import openros_network as net
    words = []
    for name, word in (("dst-ip", ()), ("src-ip", ("from",))):
        if name in values or name == "dst-ip":
            try:
                words += [*word, str(ipaddress.IPv4Address(values.get(name, "")))]
            except ValueError:
                raise EngineError(f"invalid value for argument {name}") from None
    try:
        found = json.loads(net.command("ip", "-j", "-4", "route", "get", *words))[0]
    except (ValueError, OSError, subprocess.SubprocessError, IndexError):
        return [{"status": "failed"}]
    if found.get("type", "unicast") not in ("unicast", "local") or not found.get("dev"):
        return [{"status": "failed"}]
    return [{"status": "ok", "interface": found["dev"], "nexthop": found.get("gateway") or values["dst-ip"]}]


def flows(_values, _rows):
    """The counters of the exporter. It counts the packets it ignores, not their bytes."""
    row = management().rows_for("ip/traffic-flow")[0]
    return [{name: row[name] for name in ("active-flows", "finished-flows", "unmanaged-packets") if name in row}]


def trap(values, _rows):
    import openros_snmp
    from openros_snmp import KINDS
    if "oid" not in values:
        raise missing("oid")
    kind = choice(values, "type", tuple(KINDS), "string")
    try:
        act(openros_snmp.send_trap, values["oid"], kind, values.get("value", ""))
    except (OSError, subprocess.SubprocessError):
        raise EngineError("no trap could be sent") from None


COMMANDS = {
    "ip/dns/adlist": {"pause": (pause_lists, ()), "reload": (reload_lists, ())},
    "ip/kid-control": {"pause": (pause_kids, ("numbers",)), "resume": (resume_kids, ("numbers",))},
    "ip/route": {"check": monitor(way, unnamed="dst-ip")},
    "ip/traffic-flow": {"monitor": monitor(flows, unnamed="once")},
    "snmp": {"send-trap": (trap, ("oid", "type", "value"))},
}


MENUS = {
    "ip/arp": lambda name: Arp(name, source=arp_rows, read=arp, needs=("address",)),
    "ip/cloud": lambda name: Service(name, page(name, without=("use-local-address",)), read=cloud, write=cloud_write,
                                     change=through(name, lambda *a: windows().cloud_change(*a)), actions={"force-update": ("force-update",)}),
    "ip/cloud/advanced": lambda name: Service(name, page("ip/cloud", "use-local-address")),
    "ip/dns/adlist": lambda name: Service(name, read=lambda row: {
        "_about": row.get("problem") or None, "ssl-verify": None if yes(row.get("ssl-verify")) else "false"}),
    "ip/dns/cache": lambda name: Service(name, page(name, add="!?static"), source=cached(), actions={"flush": ("flush-cache",)}),
    "ip/dns/cache/all": lambda name: Service(name, page("ip/dns/cache", add="!?static !?negative"), source=cached(True)),
    "ip/dns/forwarders": lambda name: Service(name, read=forwarder),
    "ip/kid-control": lambda name: Service(name, read=kid, write=kid_write),
    "ip/kid-control/device": lambda name: KidDevices(name, read=device, actions={"reset-counters": ("reset-counters", "numbers")}),
    "ip/media": lambda name: Service(name, needs=("interface", "path", "allowed-ip"),
                                     change=through(name, lambda *a: windows().media_change(*a))),
    "ip/media/settings": lambda name: Service(name, read=media_settings, write=media_settings_write),
    "ip/nat-pmp/interfaces": Service,
    "ip/neighbor": lambda name: Service(name, page(name, add="!?ipv6 !unpack !system-description !system-caps !system-caps-enabled"),
                                        source=neighbors()),
    "ip/neighbor/lldp": lambda name: Service(name, page("ip/neighbor", add=LLDP), source=neighbors(True)),
    # A new router asks and tells nobody on its networks.
    "ip/neighbor/discovery-settings": lambda name: Discovery(name, read=lambda row: {"_usual": {"discover-interface-list": "none"}}),
    "ip/reverse-proxy": lambda name: Service(name, needs=("sni", "ip-address", "certificate"),
                                                  derive=lambda row: row.get("vrf") == "main" and row.pop("vrf"),
                                                  change=through(name, lambda *a: windows().reverse_change(*a))),
    "ip/settings": lambda name: Service(name, read=settings, write=settings_write),
    "ip/smb": lambda name: Service(name, page(name, without=("automatic",)), read=smb, write=smb_write, change=through(name, lambda *a: windows().smb_change(*a))),
    "ip/smb/shares": lambda name: Share(name, needs=("directory",), read=folder, write=folder_write),
    "ip/smb/users": lambda name: Service(name, read=lambda row: {} if yes(row.get("password-set")) else {"password": ""}),
    "ip/socks": lambda name: Service(name, read=socks),
    "ip/socks/access": Service,
    "ip/socks/connections": lambda name: Service(name, read=lambda row: {
        "src-address": f"{row['src-address']}:{row['src-port']}", "dst-address": f"{row['dst-address']}:{row['dst-port']}"}),
    "ip/socks/users": Service,
    "ip/packing": lambda name: Service(name, needs=("board",)),
    "ip/socksify": lambda name: Socksify(name, needs=("socks5-server",), read=lambda row: {"_about": row.get("last-error") or None}),
    "ip/tftp": lambda name: Service(name, needs=("ip-addresses", "req-filename"),
                                    change=through(name, lambda *a: windows().tftp_change(*a))),
    "ip/traffic-flow/ipfix": lambda name: Service(name, source=exported),
    "ip/traffic-flow/target": lambda name: Service(name, read=flow_target, write=flow_target_write),
    "ip/upnp/interfaces": Service,
    "snmp": lambda name: Named(name, read=snmp, write=snmp_write),
    "snmp/community": lambda name: Community(name, needs=("name",), read=community, write=community_write),
}


class Stores(dict):
    """Each store is made when it is first asked for."""

    def __contains__(self, name):
        return name in MENUS

    def __missing__(self, name):
        self[name] = MENUS[name](name)
        return self[name]


def stores():
    return Stores()
