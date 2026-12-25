# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox windows of the address, certificate, hotspot and login services."""
import contextvars
import hashlib
import ipaddress
import json
import re
import threading
import time

from openros_winbox_forms import (
    ABOUT, AUTOMATIC, B, BROKEN, ENABLE, F, INTERFACES, LINE, M2, MSG, Names, NONE, REMARK, S, STD_ID, T, U, W,
    bindings, command, decode, default, dotted, dynamic, encode, negated, optional, request_attrs, seconds, static, tab, text)

# A setup wizard sends its page and what it knows so far, and gets the next page back.
STEP, PAGE, STATE, FINISHED, NOTE = 0xFE0008, 0xFE000E, 0xFE000F, 0xFE000B, 0xFE0009
POOLS, SERVERS, OPTIONS, OPTION_SETS = dynamic(84, 2), dynamic(23, 0), dynamic(23, 6), dynamic(23, 9)
LISTS, TABLES = dynamic(20, 34), dynamic(20, 101)
QUEUES = {"type": "pair", "c": [dynamic(20, 9), static(n0="first", n4294967295="bottom")]}
UNSET = {"0", "0s", "0.0.0.0", "00:00:00:00:00:00", "4294967295"}


# ---- helpers ----
def execute(path, attrs=None):
    from openros_management import execute as run
    return run(path, attrs or {}, encrypted=True)


def printed(menu):
    return execute(menu + "/print")[0]


def spare(name, type, id, key, c=None, *, zero=None, **attrs):
    """An optional value. The client sends a zero for one that is left out, and zero is what it gets for one."""
    if zero is not None:
        attrs["read"] = lambda row: row.get(key) or zero
    def write(value, result):
        result[key] = "" if value in UNSET else value
    return F(name, type, id, key, c, opt=1, write=write, **attrs)


def preset(key, value):
    """Read a property the router does not list while it has its usual value."""
    return lambda row: row.get(key, value)


def ignore(value, result):
    """A state the client may send back. It is never a change."""


def fixed(name, type, id, key, value, c=None, **attrs):
    """A choice the router makes in one way only. It is shown, and any other choice is refused."""
    def write(chosen, result):
        if chosen not in ("", value):
            raise ValueError(f"{name} can only be {value} on OpenROS")
    return F(name, type, id, key, c, read=lambda row: value, write=write, **attrs)


def absent(name, type, id, value="false", c=None, **attrs):
    """Something OpenROS does not do. The field shows that it is off, and any other value is refused."""
    def write(chosen, result):
        if chosen not in ("", value):
            raise ValueError(f"{name} is not available on OpenROS yet")
    return F(name, type, id, None, c, read=lambda row: value, write=write, **attrs)


def blank(name, type, id, key, c=None, **attrs):
    """Text that the router leaves out of its answer while there is none."""
    return F(name, type, id, key, c, read=lambda row: row.get(key) or "", **attrs)


def builtin(key):
    """The mark of an item that came with the router."""
    return F("", "preset", c=[F("", "bool", "bfe000d", key, ro=1)])


def flag(name, id, key, hint, **attrs):
    """A letter in front of the row. The number can belong to an editable field too, which then takes the value."""
    return F(name, "flag", id, key, hint=hint, read=lambda row: row.get(key, False), write=ignore, **attrs)


def when(name, on, pred, **attrs):
    return F(name, "cond", c=[{"on": on, "pred": pred}], **attrs)


def is_true(on, name, **attrs):
    return when(name, on, {"type": "bool", "value": 1}, **attrs)


def is_false(on, name, **attrs):
    return when(name, on, {"type": "bool", "value": 0}, **attrs)


def among(on, name, *values, **attrs):
    return when(name, on, {"type": "number", "value": list(values)}, **attrs)


def doit(name, cmd, **attrs):
    return F(name, "doit", cmd=cmd, **attrs)


def refuse(reason):
    def run(msg, reply, row):
        raise ValueError(reason)
    return run


def menu(path, **new):
    """Changes of a menu whose console starts new items with other values than the client expects."""
    def change(verb, attrs, row):
        if verb == "add":
            attrs = {**new, **attrs}
        elif row is not None:
            attrs = {".id": row[".id"], **attrs}
        return execute(path + "/" + verb, attrs)[1]
    return change


def whole(key):
    """Seconds as a plain number, for a property that takes no units."""
    def write(value, result):
        result[key] = str(int(seconds(value)))
    return write


def verb(change, name):
    """A button that runs one command of a menu on the selected row."""
    def run(msg, reply, row):
        if row is None:
            raise ValueError("Select an item first")
        from openros_winbox_objects import WRITE_LOCK
        import openros_safemode as safe
        with safe.consistent(), WRITE_LOCK:
            change(name, {}, row)
    return run


def wizard(fields, step):
    """Serve the pages of a setup window. step(page, values) changes the values and returns the next page with a
    note, or None when the last page created everything. A ValueError keeps the client on its page."""
    form = {"type": "item", "c": fields}

    def run(msg, reply, _row):
        names, page, state = Names(), msg.one(U, PAGE, 1), msg.one(MSG, STATE, None) or M2()
        values = {}
        for node in bindings(form):
            value = decode(node, state, names)
            if value is not None:
                values[node["_key"]] = value
        found = step(page, values)
        if found is None:
            return reply.add(B, FINISHED, True)
        page, note = found if isinstance(found, tuple) else (found, "")
        answer = M2()
        for node in bindings(form):
            value = values.get(node["_key"])
            if value not in (None, ""):
                encode(node, text(value), answer, names)
        if note:
            reply.add(S, NOTE, note)
        return reply.add(U, PAGE, page).add(MSG, STATE, answer)
    return run


# ---- DHCP ----
def dhcp(path):
    """Change a DHCP table through the command, which checks every property against the whole DHCP setup."""
    def change(verb_, attrs, row):
        from openros_management import cli, management_config
        address = (row or {}).get("address")
        if (path == "ip/dhcp-client" and address and verb_ in ("release", "remove", "disable", "set")
                and management_config().get("OPENROS_LISTEN") in ("0.0.0.0", str(ipaddress.IPv4Interface(address).ip))):
            raise ValueError("Change the management interface from the local console")
        if verb_ == "set" and not attrs:
            return None
        chosen = ["numbers=" + row[".id"]] if row else []
        return cli(*path.split("/"), verb_, *chosen, *(f"{key}={value}" for key, value in attrs.items()))
    return change


def colons(key):
    """Bytes of a relay agent option, which the console writes with colons."""
    def write(value, result):
        result[key] = ":".join(value[n:n + 2] for n in range(0, len(value), 2))
    return write


def lease_address(value, result):
    try:
        result["address"] = "" if value in UNSET else str(ipaddress.IPv4Address(value))
    except ValueError:
        raise ValueError("Enter the address of the lease. A pool cannot be reserved for one client") from None


def _local(dev):
    """The IPv4 addresses of an interface, first the one a server would announce."""
    return [ipaddress.IPv4Interface(row["address"]) for row in printed("ip/address")
            if row.get("interface") == dev and text(row.get("disabled")) != "true"]


def _gaps(network, taken):
    """The host addresses of a network as ranges that leave out the given ones."""
    first, last = (network[0], network[-1]) if network.prefixlen > 30 else (network[1], network[-2])
    result, start = [], int(first)
    for skip in sorted(int(address) for address in set(taken) if first <= address <= last):
        if start < skip:
            result.append((start, skip - 1))
        start = skip + 1
    if start <= int(last):
        result.append((start, int(last)))
    return ",".join(f"{ipaddress.IPv4Address(a)}-{ipaddress.IPv4Address(b)}" for a, b in result)


def _free(menu_, stem, start=1):
    used = {text(row.get("name")) for row in printed(menu_)}
    return next(f"{stem}{n}" for n in range(start, 10000) if f"{stem}{n}" not in used)


def dhcp_setup(page, values):
    dev = values.get("interface")
    if not dev:
        raise ValueError("Select an interface")
    servers, local = printed("ip/dhcp-server"), _local(dev)
    if any(server["interface"] == dev for server in servers):
        raise ValueError("This interface already has a DHCP server")
    if page == 1:
        if local and "network" not in values:
            values["network"] = str(local[0].network)
        return 2
    network = values.get("network", "")
    if network in ("", "0.0.0.0/0", "0.0.0.0/32"):
        return 2
    network = ipaddress.IPv4Interface(network).network
    if network.prefixlen > 30:
        raise ValueError("The network has no room for clients")
    values["network"], here = str(network), [a.ip for a in local if a.network == network]
    if page == 2:
        values["gateway"] = str(here[0] if here else network[1])
        return 3
    gateway = values.get("gateway", "")
    gateway = ipaddress.IPv4Address(gateway) if gateway not in ("", "0.0.0.0") else None
    if gateway and gateway not in network:
        raise ValueError("The gateway must be inside the DHCP network")
    if page == 3 and not here:
        values["relay"] = str(gateway or network[1])
        return 4, "This network is not on the interface, so its clients reach the router through a DHCP relay"
    relay = values.get("relay", "0.0.0.0")
    if page == 4 and relay == "0.0.0.0":
        raise ValueError("Enter the address of the relay")
    if page in (3, 4):
        values["ranges"] = _gaps(network, [*here, *([gateway] if gateway else []), ipaddress.IPv4Address(relay)])
        return 5
    if page == 5:
        if not values.get("ranges"):
            raise ValueError("Enter the addresses to give out")
        values.setdefault("send-dns", "true")
        return 6
    if page == 6 and values.get("send-dns") == "true":
        return 7
    if page in (6, 7):
        values.setdefault("lease-time", "30m")
        return 8
    attrs = {"interface": dev, "network": str(network), "ranges": values.get("ranges", ""),
             "address-pool": _free("ip/pool", "dhcp_pool"), "name": _free("ip/dhcp-server", "dhcp"),
             "lease-time": values.get("lease-time", "30m"), "disabled": "no", "authoritative": "yes"}
    active = next((server for server in servers if text(server.get("disabled")) != "true"), None)
    if active:
        # One process serves all interfaces, so the servers share these settings.
        attrs["authoritative"] = active.get("authoritative", "no")
        attrs.update({key: active[key] for key in ("conflict-detection", "dynamic-lease-identifiers") if key in active})
    if gateway:
        attrs["gateway"] = str(gateway)
    if not here:
        attrs["relay"] = relay
    if values.get("send-dns") != "true":
        attrs["no-dns"] = "yes"
    elif values.get("dns"):
        attrs["dns"] = values["dns"]
    from openros_management import cli
    from openros_winbox_objects import WRITE_LOCK
    import openros_safemode as safe
    with safe.consistent(), WRITE_LOCK:
        cli("ip", "dhcp-server", "setup", "add", *(f"{key}={text(value)}" for key, value in attrs.items()))
    return None


DHCP_SETUP = [
    tab("Where are the clients connected?"),
    F("DHCP Server Interface", "enm", "ub", "interface", values=INTERFACES),
    tab("Which network do the clients belong to?"),
    F("DHCP Address Space", "network", "u15", "network", maskid="u16"),
    tab("Set the router that clients send their traffic to"),
    F("Gateway for DHCP Network", "ipaddr", "u1f", "gateway"),
    tab("Set the relay that passes on the requests"),
    F("DHCP Relay", "ipaddr", "u29", "relay", opt=1),
    tab("Set the range that leases are taken from"),
    F("Addresses to Give Out", "multinetwork", "U33", "ranges", [F("", "network", range=1)], min=1),
    tab("Should clients also learn a DNS server?"),
    F("Send DNS", "bool", "b3e", "send-dns"),
    tab("List the DNS servers, or leave empty for the router's own"),
    F("DNS Servers", "multiipaddr", "U3d", "dns", [F("", "ipaddr")]),
    tab("How long may a client keep its address?"),
    F("Lease Time", "interval", "u47", "lease-time", **{"def": 1800}, min=1),
]


def _setup_rows():
    return [{}]


LEASES = "ip/dhcp-server/lease"
DHCP_SERVER = W("DHCP Server", [
    T("DHCP", "map", (23, 0), "ip/dhcp-server", name="DHCP Server", nameval="Name", prefix="server",
      change=dhcp("ip/dhcp-server"), c=[
        tab("General"),
        F("Name", "string", "s9", "name", min=1, width=100),
        F("Interface", "enm", "u7", "interface", values=INTERFACES, width=100),
        spare("Relay", "ipaddr", "uc", "relay", read=preset("relay", ""), width=60),
        F("Lease Time", "interval", "u5", "lease-time", **{"def": 1800}, min=1, width=100),
        F("Bootp Lease Time", "interval", "u13", "bootp-lease-time", read=preset("bootp-lease-time", "forever"), **{"def": NONE},
          on="dynbootp", alias={"lease-time": "lease time"}, values=static(n0="lease time", n4294967295="forever")),
        F("Address Pool", "enm", "u8", "address-pool", values=default(0, "static-only", POOLS), width=80),
        F("Dynamic Lease Identifiers", "set", "u21", "dynamic-lease-identifiers",
          read=lambda row: row.get("dynamic-lease-identifiers") or "client-mac,client-id",
          alias={"client-mac": "MAC Address"}, values=static(n0="MAC Address", n1="Client ID", n2="Option 82")),
        F("DHCP Option Set", "enm", "u19", "dhcp-option-set", **{"def": NONE}, opt=1, values=OPTION_SETS),
        F("Address List", "multistring", "S1e", "address-lists", c=[F("", "string", sorted=1, values=LISTS)]),
        LINE,
        spare("Server Address", "ipaddr", "u2", "server-address"),
        spare("Delay Threshold", "interval", "u11", "delay-threshold"),
        LINE,
        F("Authoritative", "enm", "u12", "authoritative", read=preset("authoritative", "no"), **{"def": 0},
          alias={"after-2sec-delay": "after 2s delay", "after-10sec-delay": "after 10s delay"},
          values=static(n0="yes", n2="after 2s delay", n10="after 10s delay", n65536="no")),
        F("Bootp Support", "enm", "ue", "bootp-support", read=preset("bootp-support", "static"), **{"def": 1},
          values=static("none", "static", "dynamic")),
        F("Client MAC Limit", "number", "u1d", **{"def": NONE}, opt=1),
        LINE,
        F("Use RADIUS", "enm", "u1a", values=static(n0="no", n1="yes", n2="accounting")),
        F("Support The Broadband Forum TR-101", "bool", "b20"),
        LINE,
        F("Use Reconfigure", "bool", "b1f"),
        F("Always Broadcast", "bool", "bf", "always-broadcast"),
        F("Add ARP Entries For Leases", "bool", "bb", "add-arp", width=50),
        F("Add DNS Entries For Leases", "bool", "b23", "add-dns-entries", width=50),
        F("DNS Entry Suffix", "string", "s24", "add-dns-entries-suffix", read=preset("add-dns-entries-suffix", "lan"), max=64, min=1,
          on="adddns"),
        F("Use Framed As Classless", "bool", "b17", **{"def": 1}),
        F("Conflict Detection", "bool", "b16", "conflict-detection", read=preset("conflict-detection", True), **{"def": 1}),
        tab("Queues"),
        F("Insert Queue Before", "enm", "u18", "insert-queue-before", read=lambda row: row.get("insert-queue-before") or "first",
          **{"def": 0}, values=QUEUES),
        F("Parent Queue", "enm", "u1c", "parent-queue", opt=1, values=dynamic(20, 9)),
        F("Allow Dual Stack Queue", "bool", "b1b", "allow-dual-stack-queue", read=preset("allow-dual-stack-queue", True), **{"def": 1}),
        tab("Script"),
        F("Lease Script", "script", "s15", "lease-script"),
        ENABLE, BROKEN, ABOUT, REMARK,
        among("Bootp Support", "dynbootp", 2),
        is_true("Add DNS Entries For Leases", "adddns", hidedynamicly=1),
    ]),
    T("DHCP Config", "item", (23, 5), "ip/dhcp-server/config", c=[
        F("Store Leases On Disk", "interval", "u1", "store-leases-disk", values=static(n0="immediately", n4294967295="never")),
        absent("Accounting", "bool", "b3"),
        absent("Interim Update", "interval", "u2", "0s"),
        F("Radius Password", "union", single=1, c=[
            F("", "enm", "b4", values=static("Empty", "Same As User")), F("", "string", "s5", min=1)]),
    ]),
    T("DHCP Setup", "setup", (23, 0), "ip/dhcp-server/setup", rows=_setup_rows, run={STEP: wizard(DHCP_SETUP, dhcp_setup)},
      c=DHCP_SETUP),
    T("Networks", "map", (23, 2), "ip/dhcp-server/network", name="DHCP Network", nameval="Address",
      change=dhcp("ip/dhcp-server/network"), c=[
        F("Address", "network", "u1", "address", maskid="u2", width=120),
        LINE,
        F("Gateway", "multiipaddr", "U3", "gateway", [F("", "ipaddr")], max=2, width=100),
        spare("Netmask", "netmask", "u9", "netmask"),
        F("No DNS", "bool", "be", "no-dns"),
        F("DNS Servers", "multiipaddr", "U4", "dns", [F("", "ipaddr")], on="nndns", width=100),
        F("Domain", "string", "s6", "domain", opt=1, width=70),
        F("WINS Servers", "multiipaddr", "U5", "wins-server", [F("", "ipaddr")], width=100),
        F("No NTP", "bool", "b10", "no-ntp"),
        F("NTP Servers", "multiipaddr", "Ub", "ntp-server", [F("", "ipaddr")], on="nnntp", width=100),
        F("CAPS Managers", "multiipaddr", "Ud", "caps-manager", [F("", "ipaddr")]),
        optional("Next Server", "bf", F("", "ipaddr", "u7"), "next-server", width=60),
        F("Boot File Name", "string", "s8", "boot-file-name", opt=1),
        F("DHCP Options", "multinumber", "Ua", "dhcp-option", [F("", "enm", values=OPTIONS)]),
        F("DHCP Option Set", "enm", "uc", "dhcp-option-set", **{"def": NONE}, opt=1, values=OPTION_SETS),
        REMARK,
        is_false("No DNS", "nndns", hidedynamicly=1),
        is_false("No NTP", "nnntp", hidedynamicly=1),
    ]),
    T("Leases", "map", (23, 1), LEASES, name="DHCP Lease", refetchonchange=1,
      nameval={"type": "concat", "first": "Address", "second": "Active Address", "sep": ","}, change=dhcp(LEASES),
      run={2: verb(dhcp(LEASES), "check-status"), 3: verb(dhcp(LEASES), "make-static"),
           4: refuse("The DHCP server does not send reconfigure messages")}, c=[
        tab("General"),
        F("Address", "union", None, "address", [F("", "ipaddr", "u65"), F("", "enm", "u7a", values=POOLS)],
          write=lease_address, on="rostat", single=1, width=80),
        F("MAC Address", "macaddr", "r64", "mac-address", on="rostat", width=100),
        F("Use Src. MAC Address", "bool", "b7d", on="stat"),
        F("Client ID", "string", "s7b", "client-id", on="rostat", opt=1, width=100),
        F("Agent Circuit Id", "raw", "r9d", "agent-circuit-id", write=colons("agent-circuit-id"), opt=1),
        F("Agent Remote Id", "raw", "r9e", "agent-remote-id", write=colons("agent-remote-id"), opt=1),
        F("Server", "enm", "u79", "server", on="rostat", opt=1, values=default(0, "all", SERVERS), width=75),
        dict(LINE, on="stat"),
        spare("Lease Time", "interval", "u5", "lease-time", on="stat"),
        F("Block Access", "bool", "b7e", "block-access", on="stat"),
        F("Always Broadcast", "bool", "bf", "always-broadcast", on="stat"),
        dict(LINE, on="stat"),
        F("DHCP Options", "multinumber", "U11", "dhcp-option", [F("", "enm", values=OPTIONS)], on="stat"),
        F("DHCP Option Set", "enm", "u10", "dhcp-option-set", **{"def": NONE}, on="stat", opt=1, values=OPTION_SETS),
        F("Rate Limit", "string", "s7c", "rate-limit", on="stat", opt=1),
        F("Routes", "multi", "M93", "routes", on="stat", width=300, c=[F("", "tuple", sep=" ", separate=1, c=[
            F("Dst. Address", "addr", "m94", allow="4v/", req=1), F("Gateway", "addr", "m95", allow="4iv", req=1),
            F("Distance", "opt", c=[F("", "number", "u96", max=255, min=1)])])]),
        F("Address List", "multistring", "S82", "address-lists", on="stat", c=[F("", "string", sorted=1, values=LISTS)]),
        dict(LINE, on="stat"),
        F("Allow Dual Stack Queue", "opt", "b8a", "allow-dual-stack-queue", on="stat", c=[F("", "bool", "b83", **{"def": 1})]),
        F("Insert Queue Before", "opt", "b88", "insert-queue-before", on="stat", c=[F("", "enm", "u80", **{"def": 0}, values=QUEUES)]),
        F("Parent Queue", "opt", "b89", "parent-queue", on="stat", c=[
            F("", "enm", "u12", **{"def": 0}, values={"type": "pair", "c": [dynamic(20, 9), static(n0="none")]})]),
        F("Queue Type", "opt", "b87", "queue-type", on="stat", c=[F("", "enm", "u86", values=dynamic(20, 10))]),
        tab("Active"),
        F("Active Address", "ipaddr", "u6f", "active-address", opt=1, ro=1, width=80),
        F("Active MAC Address", "macaddr", "r70", "active-mac-address", opt=1, ro=1, width=100),
        F("Active Client ID", "string", "s6c", "active-client-id", opt=1, ro=1),
        F("Active Host Name", "string", "s73", "active-host-name", opt=1, ro=1, width=65),
        F("Active Class ID", "string", "s8b", "active-class-id", opt=1, ro=1, width=65),
        F("Active Agent Circuit Id", "raw", "r9f", "active-agent-circuit-id", opt=1, ro=1),
        F("Active Agent Remote Id", "raw", "ra0", "active-agent-remote-id", opt=1, ro=1),
        F("Active Server", "enm", "u66", "active-server", opt=1, ro=1, values=SERVERS),
        F("Bridge Port", "lookup", path=[16, 3], dst="MAC Address", ro=1, src="Active MAC Address", val="Interface", width=80),
        LINE,
        F("Src. MAC Address", "macaddr", "r74", opt=1, ro=1),
        F("Expires After", "age", "u67", "expires-after", opt=1, ro=1, width=85),
        F("Last Seen", "age", "u77", "last-seen", read=preset("last-seen", "never"), opt=1, ro=1, _past=1,
          values=static(n4294967294="sometime", n4294967295="never")),
        F("Age", "age", "u7b", "age", opt=1, ro=1, _past=1),
        LINE,
        F("Reconfigure Key", "string", "s8f", opt=1, ro=1),
        F("Last Sent Counter", "string", "s90", opt=1, ro=1),
        F("Reconfigure Status", "string", "s91", opt=1, ro=1),
        {"type": "statusbar", "withouttitle": 1, "c": [
            F("Status", "enm", "u68", "status", write=ignore, width=90,
              values=static("waiting", "testing", "declined", "offered", "bound", "authorizing", "conflict"))]},
        F("radius", "flag", "b71", hint="R"),
        flag("blocked", "b7e", "blocked", "B"),
        ENABLE, REMARK, AUTOMATIC,
        doit("Make Static", 3, on="dyn"),
        doit("Send Reconfigure", 4),
        F("Ping", "contextmenu", autostart=1, group="Tools", link=[{"dst": "Ping To", "src": "Address"}], open="Ping", tab="Ping"),
        doit("Check Status", 2),
        is_false("dynamic", "stat", hide=1), is_false("dynamic", "rostat", makero=1), is_true("dynamic", "dyn", hide=1),
    ]),
    T("Options", "map", (23, 6), "ip/dhcp-server/option", name="DHCP Option", nameval="Name", prefix="option",
      refetchonchange=1, change=dhcp("ip/dhcp-server/option"), c=[
        F("Name", "string", "sfe0010", "name", min=1, width=80),
        F("Code", "number", "u1", "code", **{"def": 1}, max=254, min=1, width=60),
        F("Value", "string", "s2", "value", width=200),
        F("Force", "bool", "b4", "force"),
        F("Raw Value", "string", "s3", "raw-value", cols=10, ro=1),
        REMARK,
    ]),
    T("Option Sets", "map", (23, 9), "ip/dhcp-server/option/sets", name="DHCP Option Set", nameval="Name", prefix="set",
      change=dhcp("ip/dhcp-server/option/sets"), c=[
        F("Name", "string", "sfe0010", "name", min=1, width=80),
        F("Options", "multinumber", "U1", "options", [F("", "enm", values=OPTIONS)]),
        REMARK,
    ]),
    T("Option Matcher", "map", (23, 13), "ip/dhcp-server/matcher", name="DHCP Option Matcher", nameval="Name", prefix="match",
      change=dhcp("ip/dhcp-server/matcher"), c=[
        F("Name", "string", "sfe0010", "name", min=1, width=100),
        F("Server", "enm", "u3", "server", values=default(NONE, "all", SERVERS), width=100),
        F("Address Pool", "enm", "u2", "address-pool", values=default(0, "static-only", POOLS), width=100),
        F("Option Set", "enm", "u5", "option-set", **{"def": NONE}, opt=1, values=OPTION_SETS),
        F("Code", "number", "u6", "code", **{"def": 1}, max=254, min=1, width=60),
        F("Value", "string", "s64", "value", width=200),
        F("Matching Type", "enm", "u7", "matching-type", values=static(n0="exact", n1="substring")),
        ENABLE, REMARK,
    ]),
    T("Alerts", "map", (43, 3), "ip/dhcp-server/alert", name="DHCP Alert", nameval="Interface",
      change=dhcp("ip/dhcp-server/alert"), run={1: verb(dhcp("ip/dhcp-server/alert"), "reset-alert")}, c=[
        F("Interface", "enm", "u1", "interface", values=INTERFACES, width=100),
        F("Valid Servers", "multiraw", "R2", "valid-server", [F("", "macaddr")], width=100),
        F("Alert Timeout", "interval", "u4", "alert-timeout", **{"def": 3600}, opt=1, width=70),
        LINE,
        F("Unknown Servers", "multiraw", "R5", "unknown-server", [F("", "macaddr")], opt=1, ro=1, width=100),
        LINE,
        F("On Alert", "script", "s3", "on-alert"),
        doit("Reset Alert", 1),
        ENABLE, REMARK,
    ]),
], group="IP")

CLIENT = "ip/dhcp-client"


DHCP_CLIENT = W("DHCP Client", [
    T("DHCP Client", "map", (43, 1), CLIENT, name="DHCP Client", nameval="Name", prefix="client", change=dhcp(CLIENT),
      run={4: verb(dhcp(CLIENT), "renew"), 5: verb(dhcp(CLIENT), "release")}, c=[
        tab("DHCP"),
        F("Name", "string", "sfe0010", "name", min=1, width=100),
        F("Interface", "enm", "u2", "interface", values=INTERFACES, width=100),
        F("Use Peer DNS", "bool", "bd", "use-peer-dns", **{"def": 1}, width=45),
        F("Use Peer NTP", "bool", "be", "use-peer-ntp", **{"def": 1}),
        LINE,
        F("Add Default Route", "enm", "u12", "add-default-route", **{"def": 1},
          alias={"true": "yes", "false": "no", "special-classless": "special classless"},
          values=static("no", "yes", "special classless"), width=45),
        tab("Advanced"),
        F("DHCP Options", "multinumber", "U12", "dhcp-options", [F("", "enm", values=dynamic(43, 5))]),
        absent("Allow Reconfigure Messages", "bool", "b1a"),
        LINE,
        F("Default Route Distance", "number", "uf", "default-route-distance", max=255, min=1, on="route"),
        F("Routing Tables", "multi", "M15", "default-route-tables", on="route",
          read=lambda row: (row.get("default-route-tables") or "default").replace(":", "dist."),
          write=lambda value, result: result.update({"default-route-tables": value.replace("dist.", ":") or "default"}), c=[F("", "tuple", sep="dist.", separate=1, c=[
            F("", "union", c=[F("", "enm", "u16", values=dynamic(44, 20), width=80),
                              F("", "enm", "u17", values=static(n4294967295="default"))]),
            F("", "opt", c=[F("", "number", "uf")])])]),
        F("Check Gateway", "enm", "u19", "check-gateway", read=preset("check-gateway", "none"), on="route", values=static(n0="none", n1="arp", n2="ping", n3="bfd")),
        F("VLAN Priority", "number", "u1d", "vlan-priority", max=7, opt=1),
        F("DSCP", "number", "u1f", "dscp", max=63, opt=1),
        F("Use Broadcast", "enm", "u20", "use-broadcast", values=static(n0="both", n1="always", n2="never")),
        blank("Script", "script", "s13", "script"),
        tab("Status"),
        F("IP Address", "network", "u66", "address", maskid="u67", opt=1, ro=1, width=80),
        F("Gateway", "ipaddr", "u68", "gateway", opt=1, ro=1),
        F("DHCP Server", "ipaddr", "u69", "dhcp-server", opt=1, ro=1),
        F("Expires After", "age", "u6c", "expires-after", opt=1, ro=1, width=80),
        LINE,
        F("Primary DNS", "ipaddr", "u6a", "primary-dns", opt=1, ro=1),
        F("Secondary DNS", "ipaddr", "u6b", "secondary-dns", opt=1, ro=1),
        LINE,
        F("Primary NTP", "ipaddr", "u6d", "primary-ntp", opt=1, ro=1),
        F("Secondary NTP", "ipaddr", "u6e", "secondary-ntp", opt=1, ro=1),
        LINE,
        F("CAPS Managers", "multiipaddr", "U6f", ro=1, c=[F("", "ipaddr")]),
        LINE,
        F("Reconfigure Key", "string", "s71", ro=1),
        F("Last Received Counter", "string", "s72", ro=1),
        {"type": "statusbar", "c": [
            F("Status", "enm", "u65", "status", write=ignore, width=70,
              alias={"searching": "searching...", "released": "stopped", "route-error": "error"},
              values=static("stopped", "searching...", "requesting...", "bound", "renewing...", "rebinding...", "error"))]},
        ENABLE, BROKEN, ABOUT, REMARK, AUTOMATIC,
        doit("Release", 5), doit("Renew", 4),
        when("route", "Add Default Route", {"type": "not", "pred": {"type": "number", "value": [0]}}),
    ]),
    T("DHCP Client Options", "map", (43, 5), CLIENT + "/option", name="DHCP Client Option", nameval="Name", prefix="option",
      change=dhcp(CLIENT + "/option"), c=[
        F("Name", "string", "sfe0010", "name", min=1, width=80),
        F("Code", "number", "u1", "code", max=254, min=1, width=50),
        F("Value", "string", "s2", "value", width=200),
        F("Raw Value", "string", "s3", "raw-value", cols=10, ro=1),
        builtin("preset"),
        REMARK,
    ]),
], group="IP")


def main_table(value, result):
    result["dhcp-server-vrf"] = "" if value == "main" else value


def relay_reset(_msg, _reply, _row):
    execute(RELAY + "/reset-counters")


RELAY = "ip/dhcp-relay"
DHCP_RELAY = W("DHCP Relay", [
    T("DHCP Relay", "map", (23, 4), RELAY, name="DHCP Relay", nameval="Name", prefix="relay", change=menu(RELAY, disabled="no"),
      run={1: relay_reset}, c=[
        tab("General"),
        F("Name", "string", "s2", "name", min=1, width=100),
        F("Interface", "enm", "u1", "interface", values=INTERFACES, width=100),
        F("DHCP Server VRF", "enm", "u8", "dhcp-server-vrf", read=lambda row: row.get("dhcp-server-vrf") or "main", write=main_table,
          values=TABLES),
        F("DHCP Server", "multiipaddr", "U3", "dhcp-server", [F("", "ipaddr", zeroinvalid=1)], max=10, min=1, width=100),
        LINE,
        spare("Delay Threshold", "interval", "u5", "delay-threshold"),
        spare("Local Address", "ipaddr", "u4", "local-address", width=100),
        F("Local Address as Source IP", "bool", "b9", "local-address-as-src-ip"),
        LINE,
        F("Add Relay Info", "bool", "b6", "add-relay-info"),
        F("Relay Info Remote ID", "string", "s7", "relay-info-remote-id", on="addrelayinfo"),
        tab("Status"),
        {"type": "status", "c": [F("Requests", "number", "u65", "requests", ro=1), F("Responses", "number", "u66", "responses", ro=1)]},
        ENABLE, BROKEN, ABOUT,
        doit("Reset Counters", 1, **{"global": 1}),
        is_true("Add Relay Info", "addrelayinfo"),
    ]),
], group="IP")


# ---- certificates ----
CERTIFICATE = "certificate"
STORES = {"ipsec": 1, "wpa-eap": 2, "capsman": 3, "fetch": 4, "sstp": 5, "ovpn": 6, "mqtt": 7, "email": 8, "netwatch": 9,
          "radius": 10, "container": 11, "userman": 12, "lora": 13, "openflow": 14, "tr069": 15, "dot1x": 16, "dns": 17,
          "www": 18, "api": 19, "reverse-proxy": 20, "wiliot": 21, "logging": 22}
STORE_NAMES = static(**{f"n{number}": name for name, number in STORES.items()})
LOGGING = {"syslog": "logging"}
KEY_SIZES = static(n415="prime256v1", n715="secp384r1", n716="secp521r1", n1024="1024", n1536="1536", n2048="2048",
                   n4096="4096", n8192="8192", n16384="16384")
KEY_TYPES = static(n1="RSA", n2="DSA", n3="EC")
DIGESTS = static(n4="md5", n64="sha1", n672="sha256", n673="sha384", n674="sha512")
KEY_USES = static(n0="digital signature", n1="content commitment", n2="key encipherment", n3="data encipherment",
                  n4="key agreement", n5="key cert. sign", n6="crl sign", n7="encipher only", n8="decipher only",
                  n21="dvcs", n23="ocsp sign", n24="timestamp", n28="email protect", n29="code sign",
                  n30="tls client", n31="tls server")


def of_type(slot, *numbers):
    return dynamic(19, 1, pred={"type": "slot", "pred": {"type": "number", "value": list(numbers)}, "slot": slot})


TEMPLATES, AUTHORITIES, REGISTRARS = of_type("type", 0), of_type("Type", 2), of_type("Type", 4)


def stores(key, **attrs):
    """The services that trust a certificate."""
    def write(value, result):
        if not value:
            raise ValueError("Choose at least one service, or switch Trusted off")
        names = value.split(",")
        result[key] = "all" if len(names) == len(STORES) else value
    return F("Trust Store", "set", "u2d", key, **{"def": NONE}, alias=LOGGING, values=STORE_NAMES, write=write,
             read=lambda row: ",".join(STORES) if row.get(key, "all") == "all" else row[key], **attrs)


def form(fields, work):
    """A button with a form. work(values) gets what was entered, in the words of the console."""
    page = {"type": "item", "c": fields}

    def run(msg, reply, _row):
        from openros_winbox_objects import WRITE_LOCK
        import openros_safemode as safe
        values = request_attrs(page, msg, Names())
        with safe.consistent(), WRITE_LOCK:
            work(values)
    return run


def certified(name):
    """Run one command of the certificate store and note it in the history."""
    def work(values):
        import openros_certificates as store
        from openros_admin import record
        if name not in ("import", "add-acme") and not values.get(".id"):
            raise ValueError("Select a certificate")
        for key in ("trusted", "no-key-export"):
            if key in values:
                values[key] = values[key] == "true"
        result = store.change(name, values)
        record(CERTIFICATE, name, "winbox")
        return result
    return work


def _revoke(msg, reply, _row):
    from openros_winbox_objects import selected
    from openros_winbox_forms import records
    row = selected(records((19, 1)), msg.one(U, STD_ID))
    certified("issued-revoke")({".id": row.data[".id"]})


def enrolling(name, fields=None):
    """A command that waits for another server. When that takes long it goes on alone, and a failure is in the log."""
    page = {"type": "item", "c": fields or []}

    def run(msg, _reply, _row):
        from openros_winbox_objects import selected
        from openros_winbox_forms import records
        values = (request_attrs(page, msg, Names()) if fields else
                  {".id": selected(records((19, 1)), msg.one(U, STD_ID)).data[".id"]})
        failed, waited = [], threading.Event()

        def work():
            try:
                certified(name)(values)
            except (ValueError, OSError, KeyError, RuntimeError) as error:
                failed.append(error)
                if waited.is_set():
                    from openros_logging import note
                    note("certificate", "error", f"{name} failed: {error}")
        thread = threading.Thread(target=contextvars.copy_context().run, args=(work,), daemon=True)
        thread.start()
        thread.join(20)
        waited.set()
        if failed:
            raise ValueError(str(failed[0]))
    return run


def signing(name):
    """A command that takes long, because it makes a key first. The answer tells how far it is."""
    def work(task):
        import openros_certificates as store
        from openros_admin import record

        def progress(step):
            task.answer = {"progress": step}
        values = task.attrs
        if not values.get(".id"):
            raise ValueError("Select a template")
        if name == "sign":
            store.sign(values[".id"], values.get("ca", ""), values.get("ca-crl-host", "").split(","), progress)
        else:
            store.request(values[".id"], values.get("key-passphrase", ""), values.get("challenge-password", ""),
                          values.get("key-size", ""), progress)
        record(CERTIFICATE, name, "winbox")
        progress("done")
    return work


def export_type(value, result):
    result["type"] = "pkcs12" if value == "true" else "pem"


PROGRESS = [F("Progress", "string", "s25", "progress")]
FILES_NEW = {"type": "supportmsgid"}
IMPORT = [
    F("Name", "string", "sfe0010", "name", opt=1),
    F("Old File Name", "string", "sa", "file-name", title="File Name", on="oldfileman",
      values=dynamic(72, pred={"type": "slot", "pred": {"type": "number", "value": [1]}, "slot": "family"})),
    F("File Name", "string", "sa", "file-name", on="newfileman",
      values=dynamic(72, 5, pred={"type": "slot", "pred": {"type": "number", "value": [1]}, "slot": "family"})),
    F("Passphrase", "secret", "s10", "passphrase"),
    F("Trusted", "bool", "bc", "trusted", **{"def": 1}),
    stores("trust-store"),
    F("No Key Export", "bool", "b2c", "no-key-export"),
    {"name": "newfileman", "type": "cond", "hide": 1, "c": [{"pred": FILES_NEW}]},
    {"name": "oldfileman", "type": "cond", "hide": 1, "c": [{"pred": {"type": "not", "pred": FILES_NEW}}]},
]
EXPORT = [
    F("Certificate", "enm", "ufe0001", ".id", values=dynamic(19, 1)),
    F("Type", "enm", "b0", "type", values=static("PEM", "PKCS12"), write=export_type),
    F("Export Passphrase", "secret", "s10", "export-passphrase", min=8, opt=1),
    F("File Name", "string", "sfe0010", "file-name", opt=1),
]
ENROLL = [
    F("Certificate", "enm", "ufe0001", ".id", values=dynamic(19, 1)),
    F("SCEP URL", "string", "s143", "scep-url", cols=10, min=1),
    F("Challenge Password", "secret", "s12f", "challenge-password"),
]
ORDER = [
    F("Name", "string", "sfe0010", "name", min=1),
    F("Directory URL", "string", "s1f6", "directory-url", cols=10),
    F("Domain", "string", "s1f5", "domain-names", min=1),
    F("EAB KID", "string", "s1f7", "eab-kid"),
    F("EAB Key", "string", "s1f9", "eab-key-b64"),
]
PIN = [F("PIN", "secret", "s24")]
NO_CARD = refuse("There is no smart card in this router")


def lines(row):
    """The parts of a distinguished name, one for each line."""
    return "\n".join(re.split(r",(?=[A-Za-z0-9.]+=)", row.get("issuer", "")))


def bare(key):
    return lambda row: row.get(key, "").replace(":", "").lower()


def names_and_key(on, **width):
    """The fields that a certificate and an entry of the built-in list have in common."""
    return [
        F("Country", "string", "s6c", "country", on="sealed"),
        F("State", "string", "s6d", "state", on="sealed"),
        F("Locality", "string", "s6e", "locality", on="sealed"),
        F("Organization", "string", "s6f", "organization", on="sealed", width=80),
        F("Unit", "string", "s70", "unit", on="sealed"),
        LINE,
        F("Common Name", "string", "s71", "common-name", on="sealed", width=80),
        F("Subject Alt. Name", "multi", "M84", "subject-alt-name", on="sealed", **width, c=[F("", "tuple", sep=":", separate=1, c=[
            F("Subject Alt. Name Type", "enm", "u7f", values=static(n1="IP", n2="DNS", n3="Email")),
            F("Subject Alt. Name", "union", single=1, c=[F("", "ip6addr", "a7e"), F("", "ipaddr", "u7d"), F("", "string", "s7c")])])]),
        LINE,
        F("Digest Algorithm", "enm", "u85", "digest-algorithm", on="sealed", opt=1, values=DIGESTS, **{"def": 672}),
        F("Key Type", "enm", "u87", "key-type", opt=1, ro=1, values=KEY_TYPES),
        F("Key Size", "enm", "u67", "key-size", **{"def": 2048}, on="sealed_and_hide", values=KEY_SIZES, **width),
        F("Key Size", "enm", "u67", "key-size", on="notsealed", ro=1, values=KEY_SIZES, **width, c=[F("", "number")]),
        F("Days Valid", "number", "u75", "days-valid", **{"def": 365}, on="sealed", **width),
    ]


KEY_USAGE = [
    tab("Key Usage"),
    F("Key Usage", "set", "u7b", "key-usage", **{"def": 109}, on="sealed", alias={"key-cert-sign": "key cert. sign"},
      values=KEY_USES),
]
SEALED = [
    when("has_acme_status", "ACME Status", {"type": "not", "pred": {"type": "string", "value": ""}}, hidedynamicly=1),
    when("sealed", "type", {"type": "number", "value": [0]}, makero=1),
    when("sealed_and_hide", "type", {"type": "number", "value": [0]}, hidedynamicly=1),
    when("notsealed", "type", {"type": "not", "pred": {"type": "number", "value": [0]}}, hidedynamicly=1),
]
KIND = [
    F("id", "number", "ufe0001", **{"def": NONE}, nonpublic=1, ro=1),
    F("type", "number", "u5b", "template", nonpublic=1, write=ignore,
      read=lambda row: "0" if row.get("template") is True else "1"),
    F("Type", "number", "u25", "authority", nonpublic=1, ro=1,
      read=lambda row: "16" if row.get("template") is True else "2" if row.get("authority") else "8"),
]


def status(on):
    return [
        F("CA CRL Host", "string", "s77", "ca-crl-host", on="notsealed", ro=1),
        F("ACME Status", "string", "s1fa", "acme-status", on="has_acme_status", ro=1),
        F("Directory URL", "string", "s1f6", "directory-url", on="has_acme_status", ro=1),
        {**LINE, **on},
        F("SCEP URL", "string", "s143", "scep-url", on="notsealed", ro=1, **({"width": 120} if on else {})),
        {**LINE, **on},
        F("CA", "enm", "u191", "ca", on="notsealed", opt=1, ro=1, values=AUTHORITIES, **({"width": 80} if on else {})),
        {**LINE, **on},
        F("Serial Number", "string", "s78", "serial-number", ro=1, **on),
        F("Fingerprint", "string", "s8c", "fingerprint", on="notsealed", ro=1, read=bare("fingerprint"),
          **({"width": 80} if on else {})),
        F("Req. Fingerprint", "string", "s131", on="notsealed", ro=1),
        F("CA Fingerprint", "string", "s13b", on="notsealed", ro=1),
        F("SKID", "raw", "r8a", "skid", ro=1, **on),
        F("AKID", "raw", "r8b", "akid", ro=1, **on),
        {**LINE, **on},
        F("Invalid Before", "dateandtime", "u88", "invalid-before", opt=1, ro=1, width=80, **on),
        F("Invalid After", "dateandtime", "u89", "invalid-after", opt=1, ro=1, width=80, **on),
        F("Expires After", "age", "u61", "expires-after", on="notsealed", opt=1, ro=1),
        {**LINE, **on},
        F("Revoked Time", "dateandtime", "u192", "revoked", on="notsealed", opt=1, ro=1),
    ]


def both(value, result):
    """OpenROS checks lists for VPN peers and for TLS clients under a switch of their own."""
    result["use-crl"] = result["check-client-crl"] = value


SCEP, RA = "certificate/scep-server", "certificate/scep-ra"


def scep_usual(attrs):
    """A new server is at its path of the web service, and has a name that the path makes."""
    path = attrs.get("path", "")
    name = re.sub(r"[^A-Za-z0-9_-]", "-", path.strip("/"))[:40] or "scep"
    return {"name": f"{name}-{hashlib.sha256(path.encode()).hexdigest()[:6]}", "disabled": "no", "days-valid": "1", "request-lifetime": "3600",
            **attrs}


def scep_server(verb_, attrs, row):
    return menu(SCEP)(verb_, scep_usual(attrs) if verb_ == "add" else attrs, row)


MINUTES = [F("Minutes Valid", "number", "u33", "minutes-valid", **{"def": 5})]


def new_password(values):
    execute("certificate/otp/generate", {"minutes-valid": str(values.get("minutes-valid") or 5)})


def ra_server(value, result):
    raise ValueError("Set the authority up in the console. It needs the DNS name of the server and the fingerprint of its CA")


def slash(value, result):
    result["path"] = value if value.startswith("/scep/") else value.removeprefix("/")


def requests():
    issuers = {row["name"]: row.get("ca-certificate", "") for row in printed(SCEP)}
    return [{**row, "authority": issuers.get(row.get("authority"), ""), "status": row["status"].split(" ")[0]}
            for row in printed("certificate/scep-request")]



def _flush(msg, reply, _row):
    """Forget the downloaded lists. A list that a CA of this router signed cannot be had again, so it stays."""
    change = verb(menu("certificate/crl"), "flush")
    outside = [row for row in printed("certificate/crl") if row.get("url") and row.get("fingerprint")]
    if not outside:
        raise ValueError("There are no downloaded lists")
    for row in outside:
        change(msg, reply, row)


def _expired(row):
    return row.get("status") == "expired"


CERTIFICATES = W("Certificates", [
    T("Certificates", "map", (19, 1), CERTIFICATE, name="Certificate", nameval="Name", prefix="cert", refetchonchange=1,
      run={1: form(IMPORT, certified("import")), 5: form(EXPORT, certified("export-certificate")), 7: NO_CARD, 8: NO_CARD,
           12: enrolling("add-scep", ENROLL), 14: enrolling("add-acme", ORDER), 15: enrolling("acme-renew")}, c=[
        tab("General"),
        F("Name", "string", "sfe0010", "name", width=80),
        *KIND,
        F("Issuer", "multistring", "S8e", "issuer", cols=20, on="notsealed", ro=1, rows=4, width=120, _sep="\n", read=lines,
          c=[F("", "string")]),
        {**LINE, "on": "notsealed"},
        *names_and_key("notsealed", width=80),
        LINE,
        F("Trusted", "bool", "bc", "trusted", **{"def": 1}, width=80),
        stores("trust-store", width=60),
        *KEY_USAGE,
        tab("Status", on="notsealed"),
        *status({"on": "notsealed"}),
        flag("private key", "b5c", "private-key", "K"),
        flag("crl", "b5e", "crl", "L"),
        flag("authority", "bfb", "authority", "A"),
        flag("issued", "b5f", "issued", "I", band=3),
        F("revoked", "flag", "b35", "revoked", hint="R", band=3, read=lambda row: bool(row.get("revoked")), write=ignore),
        flag("expired", "b60", "expired", "E"),
        F("smart card key", "flag", "bd3", hint="C"),
        flag("trusted", "bc", "trusted", "T"),
        F("acme", "flag", "b1fb", "acme-status", hint="a", read=lambda row: bool(row.get("acme-status")), write=ignore),
        flag("dynamic", "b2e", "dynamic", "D"),
        ABOUT,
        {"type": "statusbar", "c": [F("", "string", "s12d", "status", write=ignore, read=lambda row: (
            row.get("status") if row.get("status") in ("unreadable", "not yet valid") else ""))]},
        {"type": "buttonsep"},
        *(F(label, "contextmenu", group="System", link=[{"dst": kind}], open="Certificates", tab=label)
          for label, kind in (("Sign", "Certificate"), ("Sign via SCEP", "Certificate"),
                              ("Create Cert. Request", "Certificate Template"))),
        doit("Import", 1, **{"global": 1}, c=IMPORT),
        {"type": "buttonsep"},
        doit("Card Reinstall", 7, **{"global": 1}, c=PIN), doit("Card Verify", 8, **{"global": 1}, c=PIN),
        F("Export", "contextmenu", group="System", link=[{"dst": "Certificate"}], open="Certificates", tab="Export"),
        doit("Revoke", 2, path=[19, 3], confirm="Revoke this certificate? This cannot be undone."),
        F("Add ACME", "contextmenu", group="System", link=[], open="Certificates", tab="Add ACME Certificate"),
        doit("Renew ACME", 15, path=[19, 1]),
        *SEALED,
    ]),
    command("Create Cert. Request", "action", (19, 1), signing("create-certificate-request"), start=6, poll=11, cancel=10,
            hide=1, nonpublic=1, request=[
        F("Certificate Template", "enm", "ufe0001", ".id", values=TEMPLATES),
        F("Key Passphrase", "secret", "s68", "key-passphrase"),
        F("Challenge Passphrase", "secret", "s73", "challenge-password"),
        F("Key Size", "number", "u67", "key-size", **{"def": 2048}, values=KEY_SIZES, width=60),
    ], c=PROGRESS),
    command("Sign", "action", (19, 1), signing("sign"), start=9, poll=11, cancel=10, hide=1, nonpublic=1, request=[
        F("Certificate", "enm", "ufe0001", ".id", values=TEMPLATES),
        F("CA", "opt", c=[F("", "enm", "u191", "ca", values=AUTHORITIES)]),
        F("CA CRL Host", "multistring", "S20", "ca-crl-host", [F("", "string")]),
    ], c=PROGRESS),
    T("Sign via SCEP", "doit", (19, 1), cmd=12, hide=1, nonpublic=1, c=[
        {**ENROLL[0], "values": TEMPLATES}, *ENROLL[1:],
    ]),
    T("Add ACME Certificate", "doit", (19, 1), cmd=14, hide=1, nonpublic=1, c=[
        *ORDER,
    ]),
    T("Export", "doit", (19, 1), cmd=5, hide=1, nonpublic=1, c=EXPORT),
    T("Settings", "item", (19, 13), "certificate/settings", name="Certificate Settings", c=[
        F("Builtin Trust Store Group", "enm", "u8", "builtin-trust-store-group", **{"def": 3221225471}, radio=1,
          values=static(n0="untrusted", n2147483647="default", n3221225471="custom", n4294967295="all")),
        F("Builtin Trust Store Custom", "set", "u7", "builtin-trust-store-custom", columns=4, **{"def": NONE}, on="tscustom",
          alias=LOGGING, values=STORE_NAMES),
        F("Current Defaults", "set", "u6", "current-defaults", columns=4, on="tsdefault", opt=1, ro=1, alias=LOGGING,
          values=STORE_NAMES),
        F("CRL Download", "bool", "b1", "crl-download"),
        F("Use CRL", "bool", "b2", "use-crl", write=both),
        LINE,
        F("CRL Store", "enm", "u3", "crl-store", values=static(n0="system", n1="ram")),
        when("tscustom", "Builtin Trust Store Group", {"type": "number", "value": [3221225471]}, hidedynamicly=1),
        F("tsdefault", "cond", hidedynamicly=1, c=[
            {"on": "Builtin Trust Store Group", "pred": {"type": "number", "value": [2147483647]}},
            {"on": "Current Defaults", "pred": {"type": "not", "pred": {"type": "number", "value": [0]}}}]),
    ]),
    T("SCEP Servers", "map", (19, 4), SCEP, name="SCEP Server", nameval="Path", refetchonchange=1, change=scep_server, c=[
        F("CA Certificate", "enm", "u1", "ca-certificate", values=AUTHORITIES, width=80),
        F("Next CA Certificate", "enm", "u3", "next-ca-certificate", opt=1, values=AUTHORITIES, width=80),
        F("Path", "string", "s2", "path", min=1, width=60, read=lambda row: "/" + row["path"].lstrip("/"), write=slash),
        F("Days Valid", "number", "u4", "days-valid", **{"def": 1}, width=60),
        F("Request Lifetime", "interval", "u5", "request-lifetime", **{"def": 3600}, min=300, width=80, write=whole("request-lifetime")),
        ENABLE, ABOUT,
    ]),
    T("SCEP RA", "map", (19, 11), RA, name="SCEP RA", nameval="Name", prefix="ra", change=menu(RA), c=[
        F("Name", "string", "sfe0010", "name", width=100),
        F("Server", "union", None, "server", write=ra_server, single=1, width=100, c=[F("", "ipaddr", "uc"), F("", "ip6addr", "ad")]),
        F("Path", "string", "s2", "path", width=100),
        F("Certificate Template", "enm", "u16", values=TEMPLATES, width=80),
        F("CA Identity", "string", "s11", "ca-identity"),
        F("Fingerprint Algorithm", "enm", "u4", values=static("", "MD5", "SHA1")),
        LINE,
        F("RA Path", "string", "s28"),
        F("RA Transaction Lifetime", "interval", "u2a", "ra-transaction-lifetime", **{"def": 3600}, min=300,
          write=whole("ra-transaction-lifetime")),
        F("On Smart Card", "bool", "b17"),
        LINE,
        F("Req. Fingerprint", "string", "s5", "req-fingerprint", ro=1),
        F("CA Fingerprint", "string", "sf", "ca-fingerprint", ro=1),
        {"type": "statusbar", "c": [F("", "string", "s1", "server", ro=1)]},
        ENABLE,
        F("smart card key", "flag", "b17", hint="C"),
    ]),
    T("Requests", "map", (19, 5), "certificate/scep-request", name="SCEP Request", nameval="Req. Fingerprint", removable=1, ro=1,
      rows=requests, run={1: verb(menu("certificate/scep-request"), "grant")}, c=[
        F("Authority", "union", None, "authority", width=80, c=[F("", "enm", "u1", values=AUTHORITIES),
                                                              F("", "enm", "u8", values=REGISTRARS)]),
        {"type": "statusbar", "c": [F("Status", "enm", "u2", "status", width=80, alias={"approved": "granted",
                                      "submitted": "authorized", "issued": "granted", "rejected": "denied"},
                                      values=static("", "pending", "granted", "denied", "authorized"))]},
        F("Created", "dateandtime", "u3", "created", width=120),
        F("Transaction ID", "string", "s5", "transaction-id"),
        F("Req. Fingerprint", "string", "sa", "req-fingerprint", width=120),
        LINE,
        F("Country", "string", "s6c", "country"),
        F("State", "string", "s6d", "state"),
        F("Locality", "string", "s6e", "locality"),
        F("Origanization", "string", "s6f", "organization"),
        F("Unit", "string", "s70", "unit"),
        LINE,
        F("Common Name", "string", "s71", "common-name", width=100),
        F("Serial Number", "string", "s78", "serial-number"),
        F("Email", "string", "s72", "email"),
        doit("Grant", 1),
    ]),
    T("OTP", "map", (19, 6), "certificate/otp", name="SCEP OTP", nameval="Password", ordered=1, ro=1, removable=1, run={
        1: form(MINUTES, new_password)}, c=[
        F("Password", "string", "s1", "password", width=140),
        F("Expires", "age", "u2", "expires", width=80, read=lambda row: max(0, int(row.get("expires", 0) - time.time()))),
        F("Used", "bool", "b3", "used", width=60),
        doit("Generate", 1, **{"global": 1}, c=MINUTES),
        F("expired", "flag", "bfe0008", "status", hint="E", read=_expired, write=ignore),
    ]),
    T("CRL", "map", (19, 12), "certificate/crl", name="CRL", nameval="URL",
      run={1: _flush, 2: verb(menu("certificate/crl"), "download")}, c=[
        F("URL", "string", "s4", "url", width=200),
        LINE,
        F("Certificate", "enm", "u1", "certificate", opt=1, ro=1, values=dynamic(19, 1), width=100),
        LINE,
        F("Num", "number", "u8", "num", ro=1, width=45),
        F("Revoked", "number", "u7", "revoked", **{"def": NONE}, opt=1, ro=1, width=45),
        LINE,
        F("Next Update", "dateandtime", "u9", "next-update", ro=1, width=150),
        F("Last Update", "dateandtime", "ub", "last-update", ro=1, width=150),
        F("AKID", "raw", "rd", "akid", ro=1),
        F("Signature", "raw", "r6", "signature", ro=1),
        F("expired", "flag", "ba", "status", hint="E", read=_expired, write=ignore),
        AUTOMATIC, BROKEN,
        doit("Download", 2), doit("Flush", 1, confirm="Forget every downloaded list?"),
    ]),
    T("Built In CA", "map", (19, 15), "certificate/built-in", name="Built In CA", nameval="Organization", nonaddable=1, ro=1, c=[
        tab("General"),
        *KIND,
        F("Issuer", "multistring", "S8e", "issuer", cols=20, ro=1, rows=4, _sep="\n", read=lines, c=[F("", "string")]),
        LINE,
        *names_and_key(""),
        *KEY_USAGE,
        tab("Status"),
        *status({}),
        *SEALED,
    ]),
], group="System")
# Revoke is sent to a path of its own, which shows no table.
REVOCATION = W("Certificate Revocation", [T("Revoke", "map", (19, 3), CERTIFICATE, run={2: _revoke}, c=[])], _internal=1)


# ---- hotspot ----
HOTSPOT = "ip/hotspot"


def _noted(path):
    """The rows of a menu with what the router says about them."""
    return lambda: [{**row, ".about": text(row.get("about"))} for row in printed(path)]


HOTSPOTS, PROFILES, USER_PROFILES = dynamic(63, 11), dynamic(63, 14), dynamic(63, 3)
LAN_PORTS = {"type": "pair", "c": [
    dynamic(20, 0, pred={"type": "slot", "pred": {"type": "bitmap", "mask": 2, "value": 2}, "slot": "caps"}),
    dynamic(20, 0, pred={"type": "slot", "pred": {"type": "number", "value": [70]}, "slot": "type"})]}


def needed(key, reason, empty=UNSET):
    """A property that has no empty state on the router."""
    def write(value, result):
        if value in empty or value == "":
            raise ValueError(reason)
        result[key] = value
    return write


def star():
    """The mark of the row with number 0. No row of this router has that number."""
    return F("default", "flag", "ufe0001", "default", hint="*", val=0, read=lambda row: None, write=ignore)


def curves(*pairs):
    return {"type": "graphbox", "graphs": [
        {"name": name, "type": "graph", "curves": [{"name": f"{way} {what}", **more, "value": f"{way} {what}"} for way in ("Rx", "Tx")]}
        for name, what, more in pairs]}


TRAFFIC = [
    tab("Traffic"),
    F("Rx Rate", "bigbitchangerate", value="Bytes In", width=50), F("Tx Rate", "bigbitchangerate", value="Bytes Out", width=50),
    F("Rx Packets", "changerate", postfix="p/s", value="Packets In"),
    F("Tx Packets", "changerate", postfix="p/s", value="Packets Out"),
    curves(("Rate Graph", "Rate", {"ll": 1}), ("Packet Graph", "Packets", {})),
]


def matched(name, flag_, invert, child, key, **attrs):
    return optional(name, flag_, negated(invert, child), key, **attrs)


def anything(key):
    """Read and write a condition whose console form says "all" where the client leaves the field out."""
    return {"read": lambda row: None if row.get(key) == "all" else row.get(key),
            "write": lambda value, result: result.update({key: value or "all"})}


def _reset_counters(msg, reply, row):
    execute(HOTSPOT + "/user/reset-counters", {".id": row[".id"]} if row else {})


def _host_change(verb_, attrs, row):
    raise ValueError("Block a host in IP Bindings, or end its session in Active")


def _reset_hits(msg, reply, row):
    execute(HOTSPOT + "/walled-garden/" + ("reset-counters" if row else "reset-counters-all"), {".id": row[".id"]} if row else {})


def _half(at):
    """The address or the port of the proxy, which are one property on the router."""
    def write(value, result):
        result[f"http-proxy {at}"] = value
    return {"read": lambda row: (row.get("http-proxy") or "0.0.0.0:0").rpartition(":")[at], "write": write}


def _profile_change(verb_, attrs, row):
    halves = (row or {}).get("http-proxy") or "0.0.0.0:0"
    address, port = (attrs.pop(f"http-proxy {at}", None) or old for at, old in ((0, halves.rpartition(":")[0]), (2, halves.rpartition(":")[2])))
    if verb_ in ("add", "set") and f"{address}:{port}" != halves:
        attrs["http-proxy"] = "0.0.0.0:0" if address == "0.0.0.0" else f"{address}:{port}"
    if verb_ == "set" and not attrs:
        return None
    return execute(f"{HOTSPOT}/profile/{verb_}", {**({".id": row[".id"]} if row else {}), **attrs})[1]


def _undo(steps):
    for step in reversed(steps):
        try:
            step()
        except (ValueError, OSError, RuntimeError):
            pass


def hotspot_setup(page, values):
    dev = values.get("interface")
    if not dev:
        raise ValueError("Select an interface")
    if any(server["interface"] == dev for server in printed(HOTSPOT)):
        raise ValueError("This interface already has a hotspot server")
    local, served = _local(dev), any(server["interface"] == dev for server in printed("ip/dhcp-server"))
    if page == 1:
        values.setdefault("network", str(local[0]) if local else "10.5.50.1/24")
        values.setdefault("masquerade", "true")
        return 2
    here = ipaddress.IPv4Interface(values.get("network", ""))
    network = here.network
    if network.prefixlen > 30 or here.ip in (network[0], network[-1]):
        raise ValueError("Enter the address of this router in the guest network, with room for guests")
    from openros_management import management_config
    if management_config().get("OPENROS_LISTEN", "127.0.0.1") in ("0.0.0.0", str(here.ip)):
        raise ValueError("The router is managed on this address. Guests need an interface of their own")
    if page == 2 and not served:
        values.setdefault("ranges", _gaps(network, [here.ip]))
        return 3
    if page in (2, 3):
        if page == 3 and not values.get("ranges"):
            raise ValueError("Enter the addresses to give out")
        values.setdefault("certificate", "none")
        kept = "This interface has a DHCP server already, which stays as it is. " if page == 2 else ""
        return 4, kept + "Guests sign in over HTTPS. Without a certificate the router makes one, which browsers warn about"
    if values.get("certificate") == "import-other-certificate":
        raise ValueError("Import the certificate in System, Certificates first and select it here")
    if page == 4:
        return 6
    if values.get("smtp", "0.0.0.0") not in ("", "0.0.0.0"):
        raise ValueError("The router does not redirect mail. Leave the address of the SMTP server empty")
    if page == 6:
        values.setdefault("dns", _dns()["servers"])
        return 7
    name = values.get("dns-name", "")
    if page == 7:
        return 8
    if name and not re.fullmatch(r"(?=.{1,253}$)[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+", name):
        raise ValueError("Enter a full name such as login.example.com, or leave it empty")
    if page == 8:
        return 9
    if not 12 <= len(values.get("password", "").encode()) <= 128:
        raise ValueError("Use 12 to 128 characters for the password of the user")
    from openros_winbox_objects import WRITE_LOCK
    import openros_safemode as safe
    steps = []
    with safe.consistent(), WRITE_LOCK:
        try:
            _make_hotspot(dev, here, served, values, steps)
        except Exception:
            _undo(steps)
            raise
    return None


def _dns():
    row = printed("ip/dns")[0]
    servers = row.get("servers") or ""
    return {"servers": servers if isinstance(servers, str) else ",".join(servers),
            "allow-remote-requests": {"all": "yes", "dhcp-servers": "dhcp-servers"}.get(row.get("answers"), "no")}


def _make_hotspot(dev, here, served, values, steps):
    """Create what the wizard asked for. steps gets a function for each thing made, which takes it away again."""
    from openros_management import cli
    network, address, name = here.network, str(here.ip), values.get("dns-name", "")

    def add(menu_, attrs):
        made = execute(menu_ + "/add", attrs)[1]
        steps.append(lambda: execute(menu_ + "/remove", {".id": made[".id"]}))

    if here not in _local(dev):
        cli("ip", "address", "add", f"address={here}", f"interface={dev}")
        steps.append(lambda: cli("ip", "address", "remove", f"address={here}", f"interface={dev}"))
    before = _dns()
    opened = before["allow-remote-requests"]
    # Guests ask this router for names before they sign in. This opens the service for networks with a DHCP server only.
    wanted = {"servers": values.get("dns", ""), "allow-remote-requests": "dhcp-servers" if opened == "no" else opened}
    if wanted != before:
        cli("ip", "dns", "set", *(f"{key}={value}" for key, value in wanted.items()))
        steps.append(lambda: cli("ip", "dns", "set", *(f"{key}={value}" for key, value in before.items())))
    if not served:
        pool, server = _free("ip/pool", "hs-pool-"), _free("ip/dhcp-server", "dhcp")
        cli("ip", "dhcp-server", "setup", "add", f"interface={dev}", f"network={network}", f"gateway={address}",
            "ranges=" + values["ranges"], f"address-pool={pool}", f"name={server}", f"dns={address}", "lease-time=30m", "disabled=no")
        for path, key, value in (("ip/pool", "name", pool), ("ip/dhcp-server/network", "address", str(network)),
                                 ("ip/dhcp-server", "name", server)):
            made = next(row[".id"] for row in printed(path) if row[key] == value)
            steps.append(lambda path=path, made=made: execute(path + "/remove", {".id": made}))
    if values.get("masquerade") == "true":
        add("ip/firewall/nat", {"chain": "srcnat", "action": "masquerade", "src-address": str(network),
                                "comment": "guests of " + dev})
    certificate = values.get("certificate", "none")
    if certificate == "none":
        certificate = _free(CERTIFICATE, "hotspot-login")
        add(CERTIFICATE, {"name": certificate, "common-name": name or address, "usage": "tls-server",
                          "subject-alt-name": (f"DNS:{name}," if name else "") + f"IP:{address}"})
    profile, server = _free(HOTSPOT + "/profile", "hsprof"), _free(HOTSPOT, "hotspot")
    add(HOTSPOT + "/profile", {"name": profile, "hotspot-address": address, "dns-name": name, "ssl-certificate": certificate})
    add(HOTSPOT + "/user", {"name": values.get("user", "admin"), "password": values["password"]})
    add(HOTSPOT, {"name": server, "interface": dev, "profile": profile, "disabled": "no"})


HOTSPOT_SETUP = [
    tab("Select the interface of the guests"),
    F("HotSpot Interface", "enm", "u1", "interface", values=LAN_PORTS),
    tab("Set the address of this router for guests"),
    F("Local Address of Network", "network", "ub", "network", **{"def": 0x0132050A}, defmask=0x00FFFFFF, hostnonzero=1,
      maskid="uc", zeroinvalid=1),
    F("Masquerade Network", "bool", "bd", "masquerade", **{"def": 1}),
    tab("Set the addresses that guests get"),
    F("Address Pool of Network", "multinetwork", "Ue", "ranges", [F("", "network", range=1)], min=1),
    tab("Select the certificate of the sign-in page"),
    F("Select Certificate", "enm", "u49", "certificate",
      values={"type": "pair", "c": [of_type("type", 1), static(n0="import other certificate", n4294967295="none")]}),
    tab("Import a certificate"),
    F("Passphrase", "string", "s4b"),
    tab("Set the mail server for guests, if there is one"),
    F("IP Address of SMTP Server", "ipaddr", "u23", "smtp"),
    tab("Set the DNS servers of this router"),
    F("DNS Servers", "multiipaddr", "U1f", "dns", [F("", "ipaddr")]),
    tab("Set the DNS name of the sign-in page"),
    F("DNS Name", "string", "s51", "dns-name"),
    tab("Create the first guest user"),
    F("Name of Local HotSpot User", "string", "s29", "user", **{"def": "admin"}, min=1),
    F("Password for the User", "string", "s2a", "password"),
]
SOURCE = {"id": "u32", "maskid": "u33", "range": 1}
TARGET = {"id": "u34", "maskid": "u35", "range": 1}


def directory(name, id, **attrs):
    """A folder of sign-in pages, chosen from the file list of an older or a newer client."""
    return [F(prefix + name, "string", id, title=name, on=on, **attrs,
              values=dynamic(*path, pred={"type": "slot", "pred": {"type": "number", "value": [5]}, "slot": "type"}))
            for prefix, on, path in (("Old ", "oldfileman", (72,)), ("", "newfileman", (72, 5)))]


# In the order of the numbers that the client knows.
MAC_FORMS = ("XX:XX:XX:XX:XX:XX", "XXXX:XXXX:XXXX", "XXXXXX:XXXXXX", "XX-XX-XX-XX-XX-XX", "XXXXXX-XXXXXX", "XXXXXXXXXXXX", "XX XX XX XX XX XX")
HOTSPOT_WINDOW = W("Hotspot", [
    T("Servers", "map", (63, 11), HOTSPOT, name="Hotspot Server", icons={"0": 84}, nameval="Name", prefix="server",
      change=menu(HOTSPOT, disabled="no"),
      run={1: refuse("The sign-in page is part of the router. There are no page files to reset")}, c=[
        F("Name", "string", "sfe0010", "name", min=1, width=115),
        F("Interface", "enm", "u1", "interface", values=LAN_PORTS, width=100),
        F("Address Pool", "enm", "u2", "address-pool", read=lambda row: row.get("address-pool") or "none", values=default(0, "none", POOLS), width=80),
        F("Profile", "enm", "u8", "profile", values=PROFILES, width=80),
        LINE,
        spare("Idle Timeout", "interval", "uc", "idle-timeout"),
        spare("Keepalive Timeout", "interval", "ub", "keepalive-timeout"),
        spare("Login Timeout", "interval", "ue", "login-timeout"),
        F("Addresses Per MAC", "number", "u6", "addresses-per-mac", on="pool", opt=1, width=65,
          write=needed("addresses-per-mac", "Set Addresses Per MAC to a number from 1 to 255")),
        LINE,
        F("IP of DNS Name", "ipaddr", "ua", "ip-of-dns-name", ro=1),
        F("Proxy Status", "string", "sd", "status", ro=1),
        ENABLE, BROKEN,
        F("HTTPS", "flag", "b9", "https", hint="S", read=lambda row: text(row.get("https", "")) == "true", write=ignore),
        doit("Reset HTML", 1, confirm="Reset the sign-in page of this server?"),
        when("pool", "Address Pool", {"type": "not", "pred": {"type": "number", "value": [0]}}),
    ]),
    T("Hotspot Setup", "setup", (63,), HOTSPOT, rows=_setup_rows, run={STEP: wizard(HOTSPOT_SETUP, hotspot_setup)}, c=HOTSPOT_SETUP),
    T("Server Profiles", "map", (63, 14), HOTSPOT + "/profile", name="Hotspot Server Profile", icons={"0": 84}, nameval="Name",
      prefix="hsprof", rows=_noted(HOTSPOT + "/profile"), change=_profile_change, c=[
        tab("General"),
        F("Name", "string", "sfe0010", "name", min=1, width=100),
        F("Hotspot Address", "ipaddr", "u68", "hotspot-address", opt=1,
          write=lambda value, result: result.update({"hotspot-address": value or "0.0.0.0"})),
        F("DNS Name", "string", "s79", "dns-name", opt=1, width=80),
        *directory("HTML Directory", "s86", **{"def": "hotspot"}, width=100),
        *directory("HTML Directory Override", "s8b", opt=1),
        F("Install Hotspot Queue", "bool", "ba1", "install-hotspot-queue"),
        F("Rate Limit (rx/tx)", "string", "s88", "rate-limit", on="hsqueue", opt=1, width=100),
        LINE,
        F("HTTP Proxy", "ipaddr", "u83", opt=1, **_half(0)),
        F("HTTP Proxy Port", "number", "u84", max=65535, **_half(2)),
        spare("SMTP Server", "ipaddr", "u87", "smtp-server", zero="0.0.0.0"),
        tab("Login"),
        # A new profile has HTTPS alone. The two ways over HTTP are there for who chooses them, and the item says what PAP means.
        F("Login By", "set", "u7a", "login-by", columns=2, **{"def": 8},
              alias={"mac": "MAC", "cookie": "Cookie", "http-chap": "HTTP CHAP", "https": "HTTPS", "http-pap": "HTTP PAP", "trial": "Trial",
                     "mac-cookie": "MAC Cookie"},
              values=static("MAC", "Cookie", "HTTP CHAP", "HTTPS", "HTTP PAP", "Trial", "MAC Cookie")),
        F("MAC Auth. Mode", "enm", "u8a", "mac-auth-mode", on="mac",
          alias={"mac-as-username": "MAC as username", "mac-as-username-and-password": "MAC as username and password"}, values=static("MAC as username", "MAC as username and password")),
        F("MAC Auth. Password", "secret", "s89", "mac-auth-password", on="macauth"),
        LINE,
        F("HTTP Cookie Lifetime", "interval", "u72", "http-cookie-lifetime", **{"def": 259200}, on="cookie"),
        F("SSL Certificate", "enm", "u85", "ssl-certificate", on="https", values=default(0, "none", of_type("type", 1)),
          write=needed("ssl-certificate", "Select the certificate of the sign-in page", {"none"})),
        LINE,
        F("Split User Domain", "bool", "b76", "split-user-domain", on="nohttp"),
        LINE,
        F("Trial Uptime Limit", "interval", "u97", "trial-uptime-limit", **{"def": 1800}, on="trial"),
        F("Trial Uptime Reset", "interval", "u98", "trial-uptime-reset", **{"def": 86400}, on="trial"),
        F("Trial User Profile", "enm", "u99", "trial-user-profile", on="trial", values=USER_PROFILES),
        tab("RADIUS"),
        F("Use RADIUS", "bool", "b8d", "use-radius"),
        F("Default Domain", "string", "s91", "radius-default-domain", on="radius", opt=1),
        LINE,
        F("Location ID", "string", "s92", "radius-location-id", on="radius", opt=1),
        F("Location Name", "string", "s93", "radius-location-name", on="radius", opt=1),
        F("MAC Format", "enm", "u94", "radius-mac-format", on="radius", alias={form: form for form in MAC_FORMS}, values=static(*MAC_FORMS)),
        LINE,
        F("Accounting", "bool", "b8e", "radius-accounting", **{"def": 1}, on="radius"),
        F("Interim Update", "interval", "u8f", "radius-interim-update", on="account", opt=1,
          read=lambda row: "" if row.get("radius-interim-update") == "received" else row.get("radius-interim-update"),
          write=lambda value, result: result.update({"radius-interim-update": "received" if value in UNSET else value})),
        F("NAS Port Type", "number", "u90", "nas-port-type", **{"def": 19}, on="radius",
          values=static(n15="ethernet", n17="cable", n19="wireless-802.11")),
        ABOUT, star(),
        {"name": "newfileman", "type": "cond", "hide": 1, "c": [{"pred": FILES_NEW}]},
        {"name": "oldfileman", "type": "cond", "hide": 1, "c": [{"pred": {"type": "not", "pred": FILES_NEW}}]},
        when("mac", "Login By", {"type": "bitmap", "mask": 1, "value": 1}),
        F("macauth", "cond", c=[{"on": "Login By", "pred": {"type": "bitmap", "mask": 1, "value": 1}},
                                {"on": "MAC Auth. Mode", "pred": {"type": "number", "value": [0]}}]),
        when("cookie", "Login By", {"type": "bitmap", "mask": 2, "value": 2}),
        when("https", "Login By", {"type": "bitmap", "mask": 8, "value": 8}),
        when("nohttp", "Login By", {"type": "not", "pred": {"type": "bitmap", "mask": 28, "value": 0}}),
        when("trial", "Login By", {"type": "not", "pred": {"type": "bitmap", "mask": 32, "value": 0}}),
        is_true("Use RADIUS", "radius"),
        F("account", "cond", c=[{"on": "Use RADIUS", "pred": {"type": "bool", "value": 1}},
                                {"on": "Accounting", "pred": {"type": "bool", "value": 1}}]),
        is_true("Install Hotspot Queue", "hsqueue"),
    ]),
    T("Users", "map", (63, 1), HOTSPOT + "/user", name="Hotspot User", icons={"0": 84}, nameval="Name", prefix="user",
      rows=_noted(HOTSPOT + "/user"), run={1: _reset_counters}, c=[
        F("def", "bool", "bfe000d", "def", nonpublic=1, read=lambda row: bool(row.get("default")), write=ignore),
        tab("General"),
        F("Server", "enm", "uc", "server", on="nondef", values=default(0, "all", HOTSPOTS), width=80),
        F("Name", "string", "s1", "name", min=1, on="nondefro", width=115),
        F("Password", "secret", "s2", "password", on="nondef"),
        F("OTP Secret", "secret", "se", "otp-secret", on="nondef"),
        spare("Address", "ipaddr", "u3", "address", zero="0.0.0.0", on="nondef", width=95),
        spare("MAC Address", "macaddr", "rb", "mac-address", zero="00:00:00:00:00:00", on="nondef", width=100),
        F("Profile", "enm", "u5", "profile", on="nondef", values=USER_PROFILES, width=70),
        absent("Routes", "string", "s6", "", opt=1),
        F("Email", "string", "sd", "email", on="nondef", opt=1),
        tab("Limits"),
        spare("Limit Uptime", "interval", "u1e", "limit-uptime", zero="0s"),
        spare("Limit Bytes In", "bigunit", "q1f", "limit-bytes-in", zero="0"),
        spare("Limit Bytes Out", "bigunit", "q20", "limit-bytes-out", zero="0"),
        spare("Limit Bytes Total", "bigunit", "q21", "limit-bytes-total", zero="0"),
        tab("Statistics"),
        F("Uptime", "interval", "u14", "uptime", ro=1, width=70),
        F("Bytes In", "bigbytes", "q15", "bytes-in", ro=1),
        F("Packets In", "bigdecimal", "q16", "packets-in", ro=1),
        F("Bytes Out", "bigbytes", "q17", "bytes-out", ro=1),
        F("Packets Out", "bigdecimal", "q18", "packets-out", ro=1),
        REMARK, ABOUT, ENABLE, AUTOMATIC, {"type": "preset"},
        doit("Reset Counters", 1, icon=100),
        doit("Reset All Counters", 1, **{"global": 1}, icon=100),
        is_false("def", "nondef", hide=1), is_false("def", "nondefro"),
    ]),
    T("User Profiles", "map", (63, 3), HOTSPOT + "/user/profile", name="Hotspot User Profile", icons={"0": 84}, nameval="Name",
      prefix="uprof", c=[
        tab("General"),
        F("Name", "string", "s1", "name", min=1, width=100),
        F("Address Pool", "enm", "u13", "address-pool", read=lambda row: row.get("address-pool") or "none", values=default(0, "none", POOLS)),
        LINE,
        F("Session Timeout", "interval", "u2", "session-timeout", opt=1, width=80,
          write=needed("session-timeout", "Every session ends. Set a time from one minute to one day")),
        optional("Idle Timeout", "b65", F("", "interval", "u3", values=static("none")), "idle-timeout", **{"def": 1}, width=80),
        optional("Keepalive Timeout", "b66", F("", "interval", "ue", **{"def": 120}), "keepalive-timeout", **{"def": 1}),
        F("Status Autorefresh", "interval", "u14", "status-autorefresh", **{"def": 60}, min=1),
        LINE,
        F("Shared Users", "number", "uf", "shared-users", **{"def": 1}, opt=1, optval=0, width=60,
          write=needed("shared-users", "Set Shared Users to a number from 1 to 32")),
        F("Rate Limit (rx/tx)", "string", "s10", "rate-limit", opt=1, width=100),
        LINE,
        F("Add MAC Cookie", "bool", "b1f", "add-mac-cookie", **{"def": 1}),
        F("MAC Cookie Timeout", "interval", "u20", "mac-cookie-timeout", **{"def": 259200}, on="maccookie"),
        LINE,
        F("Address List", "multistring", "S1e", c=[F("", "string", values=LISTS)]),
        F("Incoming Filter", "string", "s5", "incoming-filter", opt=1, values=dynamic(20, 2)),
        F("Outgoing Filter", "string", "s6", "outgoing-filter", opt=1, values=dynamic(20, 2)),
        LINE,
        F("Incoming Packet Mark", "string", "s16", "incoming-packet-mark", opt=1, values=dynamic(20, 13)),
        F("Outgoing Packet Mark", "string", "s17", "outgoing-packet-mark", opt=1, values=dynamic(20, 13)),
        LINE,
        F("Open Status Page", "enm", "b15", "open-status-page", **{"def": 1}, values=static("HTTP login", "always"),
          alias={"http-login": "HTTP login"}),
        F("Transparent Proxy", "bool", "b1c", "transparent-proxy"),
        tab("Queue"),
        F("Insert Queue Before", "opt", "b85", "insert-queue-before", c=[F("", "enm", "u21", **{"def": 0}, values=QUEUES)]),
        F("Parent Queue", "opt", "b86", "parent-queue", c=[F("", "enm", "u22", values=default(0, "none", dynamic(20, 9)))]),
        F("Queue Type", "opt", "b87", "queue-type", c=[F("", "enm", "u23", **{"def": 4294967294}, values=dynamic(20, 10))]),
        tab("Advertise", on="transparent"),
        F("Advertise", "bool", "b1b", "advertise"),
        F("Advertise URL", "multistring", "S18", "advertise-url", on="advert", c=[F("", "string")]),
        F("Advertise Interval", "multinumber", "U19", "advertise-interval", on="advert", c=[F("", "interval")]),
        F("Advertise Timeout", "interval", "u1a", "advertise-timeout", **{"def": 60}, on="advert", values=static(n0="immediately", n4294967295="never")),
        tab("Scripts"),
        blank("On Login", "script", "s11", "on-login"),
        blank("On Logout", "script", "s12", "on-logout"),
        star(),
        is_true("Advertise", "advert"), is_true("Add MAC Cookie", "maccookie"),
        is_true("Transparent Proxy", "transparent", hidedynamicly=1),
    ]),
    T("Active", "map", (63, 13), HOTSPOT + "/active", name="Hotspot Active User", autorefresh=2000, icons={"0": 84},
      nameval="User", refreshfilter=6, removable=1, ro=1, c=[
        tab("General"),
        F("Server", "enm", "u12", "server", values=HOTSPOTS, width=80),
        F("User", "string", "s1", "user", width=70),
        F("Domain", "string", "s8", "domain", width=70),
        F("Address", "ipaddr", "u2", "address", width=95),
        F("MAC Address", "macaddr", "rb", "mac-address"),
        F("Login By", "string", "s13", "login-by"),
        F("Uptime", "age", "u3", "uptime", opt=1, ro=1, _past=1, width=70),
        F("Idle Time", "age", "u10", "idle-time", opt=1, ro=1, _past=1, width=80),
        F("Session Time Left", "age", "u4", "session-time-left", opt=1, ro=1, width=80),
        F("Idle Timeout", "interval", "ue", "idle-timeout", opt=1, ro=1),
        F("Keepalive Timeout", "interval", "uf", "keepalive-timeout", opt=1, ro=1),
        LINE,
        F("Limit Bytes In", "bigdecimal", "q1f", "limit-bytes-in", opt=1, ro=1),
        F("Limit Bytes Out", "bigdecimal", "q20", "limit-bytes-out", opt=1, ro=1),
        F("Limit Bytes Total", "bigdecimal", "q21", "limit-bytes-total", opt=1, ro=1),
        tab("Statistics"),
        F("Bytes In", "bigbytes", "q15", "bytes-in"),
        F("Packets In", "bigdecimal", "q16", "packets-in"),
        F("Bytes Out", "bigbytes", "q17", "bytes-out"),
        F("Packets Out", "bigdecimal", "q18", "packets-out"),
        *TRAFFIC,
        REMARK,
        flag("radius", "b6", "radius", "R"), flag("blocked", "b7", "blocked", "B"),
    ]),
    T("Hosts", "map", (63, 8), HOTSPOT + "/host", name="Hotspot Host", autorefresh=2000, icons={"0": 84}, nameval="Address",
      refreshfilter=6, removable=1, ro=1, change=_host_change, c=[
        tab("General"),
        F("MAC Address", "macaddr", "r1", "mac-address", width=115),
        F("Address", "ipaddr", "u2", "address", width=100),
        F("To Address", "ipaddr", "u3", "to-address", read=lambda row: row.get("to-address") or row.get("address"), width=100),
        F("Server", "enm", "u7", "server", values=HOTSPOTS, width=80),
        LINE,
        F("Bridge Port", "enm", "u1f", values=INTERFACES),
        F("VLAN ID", "number", "u22"),
        tab("Statistics"),
        F("Uptime", "age", "ub", opt=1, ro=1),
        F("Idle Time", "age", "uc", opt=1, width=80),
        F("Idle timeout", "interval", "ud", opt=1, ro=1),
        F("Keepalive Timeout", "interval", "ue", opt=1, ro=1),
        F("Host Dead Time", "age", "uf", opt=1, ro=1),
        LINE,
        F("Bytes In", "bigbytes", "q15", opt=1, ro=1),
        F("Packets In", "bigdecimal", "q17", opt=1, ro=1),
        F("Bytes Out", "bigbytes", "q16", opt=1, ro=1),
        F("Packets Out", "bigdecimal", "q18", opt=1, ro=1),
        *TRAFFIC,
        REMARK,
        flag("authorized", "b6", "authorized", "A"),
        flag("bypassed", "b8", "bypassed", "P"),
        F("", "flag", "b8", inv=1),
        {"type": "numflag", "id": "u9", "band": 1, "c": {"0": ["dynamic", "D"], "1": ["DHCP", "H"], "4": ["static", "S"]}},
        F("Make Binding", "contextmenu", group="IP", open="Hotspot", tab="IP Bindings",
          link=[{"dst": name, "src": name} for name in ("MAC Address", "Address", "To Address", "Server")]),
    ]),
    T("IP Bindings", "map", (63, 10), HOTSPOT + "/ip-binding", name="Hotspot IP Binding", icons={"0": 84}, nameval="Address",
      ordered=1, refetchonchange=1, c=[
        spare("MAC Address", "macaddr", "r1", "mac-address", width=115),
        F("Address", "network", "u7", "address", maskid="u8", opt=1, range=1, width=100),
        spare("To Address", "ipaddr", "u3", "to-address", zero="0.0.0.0", width=100),
        F("Server", "enm", "u5", "server", values=default(0, "all", HOTSPOTS), width=80),
        F("Type", "enm", "u6", "type", values=static("regular", "bypassed", "blocked")),
        REMARK, ENABLE,
        {"type": "numflag", "id": "u6", "band": 1, "c": {"1": ["bypassed", "P"], "2": ["blocked", "B"]}, "ro": 1},
    ]),
    # Nothing looks into the FTP sessions of guests, and the line says so.
    T("Service Ports", "map", (63, 9), HOTSPOT + "/service-port", name="Hotspot Service Port", icons={"0": 84}, nameval="Name",
      rows=lambda: [{".id": "*1", "name": "ftp", "ports": "21", "disabled": "true"}],
      nonaddable=1, ordered=1, c=[
        F("Name", "string", "sfe0010", "name", ro=1, width=100),
        F("Ports", "multinumber", "U2", "ports", [F("", "number", max=65535, min=1)], max=8, width=80),
        ENABLE,
    ]),
    T("Walled Garden", "map", (96, 4), HOTSPOT + "/walled-garden", name="Walled Garden Entry", autorefresh=5000,
      icons={"0": 84}, nameval={"type": "concat", "first": "Dst. Host", "second": "Path", "sep": "/"}, ordered=1,
      run={5: _reset_hits, 6: _reset_hits}, c=[
        F("Action", "enm", "ubc6", "action", compact=1, radio=1, values=static("allow", "deny"), width=60),
        LINE,
        matched("Server", "bc87", "bc23", F("", "enm", "ubc3", values=HOTSPOTS), "server", **anything("server"), width=100),
        matched("Src. Address", "b1a2", "bc8", F("", "network", **SOURCE), "src-address"),
        matched("Dst. Address", "b1a3", "bca", F("", "network", **TARGET), "dst-address", ro=1),
        LINE,
        matched("Method", "bc86", "bc22", F("", "string", "sbc1"), "method", width=65),
        matched("Dst. Host", "bc84", "bc20", F("", "string", "sbbf"), "dst-host", width=100),
        matched("Dst. Port", "b196", "b18", F("", "numberrangelist", "Ubbe", max=65535), "dst-port", width=80),
        matched("Path", "bc85", "bc21", F("", "string", "sbc0"), "path"),
        LINE,
        F("Hits", "number", "u63", "hits", ro=1, width=60),
        ENABLE, REMARK, AUTOMATIC,
        doit("Reset Counters", 5, icon=100), doit("Reset All Counters", 6, **{"global": 1}, icon=100),
    ]),
    T("Walled Garden IP List", "map", (63, 12), HOTSPOT + "/walled-garden/ip", name="Walled Garden IP Entry", icons={"0": 84},
      nameval="Dst. Host", c=[
        F("Action", "enm", "u28", "action", compact=1, radio=1, alias={"allow": "accept", "deny": "drop"},
          values=static(n0="accept", n10="drop", n11="reject"), width=60),
        LINE,
        matched("Server", "bc87", "bc23", F("", "enm", "ubc3", values=HOTSPOTS), "server", **anything("server"), width=100),
        matched("Src. Address", "b1a2", "bc8", F("", "network", **SOURCE), "src-address", width=100),
        matched("Dst. Address", "b1a3", "bca", F("", "network", **TARGET), "dst-address"),
        LINE,
        F("Src. Address List", "opt", "b1b3", "src-address-list", c=[negated("bd5", F("", "string", "s59", sorted=1, values=LISTS))]),
        F("Dst. Address List", "opt", "b1b4", "dst-address-list", c=[negated("bd6", F("", "string", "s5a", sorted=1, values=LISTS))]),
        LINE,
        matched("Protocol", "b194", "b16", F("", "number", "ub", max=255, min=1, values=static(n1="icmp", n6="tcp", n17="udp")),
                "protocol", **anything("protocol"), width=65),
        matched("Dst. Port", "b196", "b18", F("", "numberrange", "u9", highid="ua", max=65535), "dst-port", width=80),
        F("Dst. Host", "string", "s7d2", "dst-host", opt=1),
        ENABLE, REMARK,
    ]),
    T("Cookies", "map", (63, 5), HOTSPOT + "/cookie", icons={"0": 84}, removable=1, ro=1, c=[
        F("User", "string", "s3", "user", width=70),
        F("Domain", "string", "s7", width=70),
        F("MAC Address", "macaddr", "r2", "mac-address", width=120),
        F("Expires In", "age", "u6", "expires-in", width=70),
        flag("MAC Cookie", "b8", "mac-cookie", "M"),
    ]),
], group="IP")


# ---- RADIUS ----
RADIUS, RADIUS_INCOMING = "radius", "radius/incoming"
OWN_CERTIFICATES = of_type("type", 1)


def _source(peer, vrf="main"):
    """The address of this router that a peer sees."""
    import subprocess
    done = subprocess.run(["ip", "-j", "route", "get", str(ipaddress.ip_address(peer)), *(["vrf", vrf] if vrf != "main" else [])],
                          capture_output=True, text=True, timeout=5)
    found = json.loads(done.stdout) if done.stdout.strip().startswith("[") else []
    if done.returncode or not found or not found[0].get("prefsrc"):
        raise ValueError("The router has no route to " + str(peer))
    return found[0]["prefsrc"]


def _radius_service(value, result):
    """An entry without a service is not asked for logins. Its secret checks incoming requests."""
    from openros_access import wanted
    result["service"] = wanted([name for name in value.split(",") if name])


def _radius_timeout(value, result):
    if int(value or 0):
        result["timeout"] = value + "ms"


def _milliseconds(row):
    value = str(row["timeout"])
    return int(value[:-2]) if value.endswith("ms") else int(value) * 1000


def _radius_change(verb_, attrs, row):
    if verb_ == "add":
        attrs.setdefault("service", "incoming")
    return menu(RADIUS, disabled="no")(verb_, attrs, row)


def _reset_incoming(msg, reply, _row):
    execute(RADIUS_INCOMING + "/reset-status")


def over_tls(*fields):
    """Fields of the encrypted transport, which only the client windows know."""
    return [*fields, among("Protocol", "radsec", 1), among("Protocol", "udp", 0)]


def _radius_rows():
    import openros_radius_counters as counters
    theirs = counters.hostapd()
    return [{**row, **counters.read(row[".id"], row["address"], row["authentication-port"], theirs)} for row in printed(RADIUS)]


def _reset_radius(msg, reply, _row):
    import openros_radius_counters as counters
    counters.reset()


RADIUS_WINDOW = W("RADIUS", [
    T("RADIUS", "map", (5, 1), RADIUS, name="RADIUS Server", autorefresh=1000, nameval="Address", ordered=1,
      rows=_radius_rows, change=_radius_change, run={1: _reset_radius}, c=[
        tab("General"),
        F("Service", "set", "u1", "service", width=120, read=lambda row: "" if row["service"] == "incoming" else row["service"],
          write=_radius_service,
          values=static(n0="ppp", n8="login", n9="hotspot", n10="wireless", n12="dhcp", n13="ipsec", n14="dot1x")),
        LINE,
        F("Called ID", "string", "s2", opt=1, width=80),
        F("Domain", "string", "s3", opt=1, width=60),
        F("Address", "addr", "m10", "address", allow="46v", req=1, width=80),
        F("Protocol", "enm", "ue", "protocol", compact=1, radio=1, values=static("udp", "radsec"), width=55),
        LINE,
        F("Secret", "secret", "s5", "secret", on="udp", width=80),
        F("Authentication Port", "number", "u6", "authentication-port", **{"def": 1812}, max=65535, min=1, on="udp"),
        F("Accounting Port", "number", "u7", "accounting-port", **{"def": 1813}, max=65535, min=1, on="udp"),
        F("Timeout", "number", "u8", "timeout", max=60000, min=10, on="udp", postfix="ms", write=_radius_timeout,
          read=_milliseconds),
        LINE,
        F("RadSec Timeout", "number", "u13", max=60000, min=10, on="radsec", postfix="ms"),
        F("Certificate", "enm", "uf", on="radsec", values=default(0, "none", OWN_CERTIFICATES), width=100),
        LINE,
        F("Accounting Backup", "bool", "b9", "accounting-backup"),
        F("Realm", "string", "sa", "realm", opt=1),
        F("Require Message Auth", "enm", "u11", values=static("", "no", "yes for request resp")),
        F("Src. Address", "union", None, "src-address", opt=1, single=1, c=[F("", "ipaddr", "ub"), F("", "ip6addr", "ad")]),
        ENABLE, REMARK, ABOUT,
        tab("Status"),
        {"type": "status", "c": [
            F("Pending", "number", "u69", "pending", ro=1), F("Requests", "number", "u65", "requests", ro=1),
            F("Accepts", "number", "u66", "accepts", ro=1), F("Rejects", "number", "u67", "rejects", ro=1),
            F("Resends", "number", "u6b", "resends", ro=1), F("Timeouts", "number", "u6a", "timeouts", ro=1),
            F("Bad Replies", "number", "u68", "bad-replies", ro=1), F("Last Request RTT", "number", "u64", "rtt", ro=1)]},
        {"type": "statusbar", "c": [F("Status", "string", "s12", width=200)]},
        doit("Reset Status", 1),
        *over_tls(),
    ]),
    T("Incoming", "item", (5, 3), RADIUS_INCOMING, name="RADIUS Incoming",
      run={1: _reset_incoming}, c=[
        F("Accept", "bool", "b1", "accept"),
        F("Port", "number", "u2", "port", max=65535, min=1),
        F("VRF", "enm", "u3", "vrf", values=TABLES),
        LINE,
        {"type": "status", "c": [
            F("Requests", "number", "u64", "requests", ro=1), F("Bad Requests", "number", "u65", "invalid", ro=1),
            F("Acks", "number", "u66", "acknowledged", ro=1), F("Naks", "number", "u67", "rejected", ro=1)]},
        doit("Reset Status", 1),
    ]),
])


# ---- User Manager ----
MANAGER = "user-manager"
MEMBERS, GROUPS, PLANS, LIMITS, REPLIES = (dynamic(100, n) for n in (4, 5, 7, 9, 6))
VENDORS = {"standard": "0", "cisco": "9", "microsoft": "311", "mikrotik": "14988"}
PORT_TYPES = ("async", "sync", "ISDN sync", "ISDN sync V120", "ISDN sync V110", "virtual", "piafs", "HDLC", "X25", "X75",
              "G3 Fax", "SDSL", "ADSL CAP", "ADSL DMT", "IDSL", "ethernet", "DSL", "cable", "wireless", "wireless 802.11")
CAUSES = static(**{f"n{number}": label for number, label in enumerate((
    "User Request", "Lost Carrier", "Lost Service", "Idle Timeout", "Session Timeout", "Admin Reset", "Admin Reboot",
    "Port Error", "Nas Error", "Nas Request", "Nas Reboot", "Port Unneeded", "Port Preempted", "Port Suspended",
    "Service Unavailable", "Callback", "User Error", "Host Request", "Supplicant Restart", "Reauthentication Failure",
    "Port Reinitialized", "Port Administratively Disabled"), 1)})
CHARACTERS = static(n0="numbers", n1="uppercase", n2="lowercase")
DAYS = ("sun", "mon", "tue", "wed", "thu", "fri", "sat")
COLUMNS = {"username": "user", "session-start": "started", "session-end": "ended", "user-ip": "user-address",
           "calling-station-id": "calling-station-id", "uptime": "uptime", "download": "download", "upload": "upload",
           "session-id": "acct-session-id", "nas-ip": "nas-ip-address", "nas-port-type": "nas-port-type",
           "nas-port-id": "nas-port-id", "term.-cause": "terminate-cause", "nas-identifier": "nas-identifier"}


def manager(table, **new):
    return menu(f"{MANAGER}/{table}", **new)


def _manager_change(verb_, attrs, row):
    """The service counts sessions under a switch of its own. Switching it on here does both."""
    if verb_ == "set" and attrs.get("enabled") == "true":
        attrs.setdefault("accounting-enabled", "yes")
    return menu(MANAGER)(verb_, attrs, row)


def replies(id, **attrs):
    """Attributes of an answer, each as name:value."""
    return F("Attributes", "multi", id, "attributes", **attrs,
             c=[F("", "tuple", sep=":", separate=1, c=[F("", "enm", "ufe0001", values=REPLIES), F("", "string", "s64")])])


def _details(row, kinds):
    """What a user gets with an accepted login: name, value, type and the bytes on the wire."""
    from openros_subscriber import octets
    found = []
    for part in filter(None, row.get("attributes-details", "").split(",")):
        name, _, value = part.partition(":")
        kind = kinds.get(name, "string")
        found.append(f"{name}:{value}:{kind}:0x{octets(kind, value, name).hex()}")
    return ",".join(found)


def members():
    rows = printed(MANAGER + "/user")
    if any(row.get("attributes-details") for row in rows):
        kinds = {row["name"]: row.get("value-type") for row in printed(MANAGER + "/attribute")}
        rows = [{**row, "details": _details(row, kinds)} for row in rows]
    return rows


BATCH = [
    F("Number Of Users", "number", "u7d2", "number", min=1),
    F("Username Length", "number", "u7d1", "length", **{"def": 6}, max=32, min=3),
    F("Username Prefix", "string", "s7d5", "prefix"),
    F("Username Characters", "set", "u7d3", "characters", **{"def": 7}, values=CHARACTERS),
    F("Password Length", "enm", "u7d6", "password-length", **{"def": NONE}, c=[F("", "number")],
      values=static(n4294967294="empty", n4294967295="same as username")),
    F("Password Characters", "set", "u7d4", "password-characters", **{"def": 7}, values=CHARACTERS),
    F("Comment", "string", "sfe0009", "comment"),
    F("Profile", "enm", "u7d7", "profile", opt=1, values=PLANS),
    F("Group", "enm", "u7d8", "group", values=GROUPS),
    F("Caller ID", "string", "s3", "caller-id", values=static("bind")),
    F("Shared Users", "number", "u2", "shared-users", **{"def": 1}, opt=1),
    F("Disabled", "bool", "bfe000a", "disabled"),
]


def _batch(values):
    from openros_admin import record
    from openros_subscriber import batch
    if values.pop("password-length", "same-as-username") != "same-as-username":
        raise ValueError("Nobody could read a random password back. Use the user name as the password")
    values.pop("password-characters", "")
    batch(int(values.pop("number", 0)), int(values.pop("length", 6)), values.pop("prefix", ""),
          set(values.pop("characters", "").split(",")), values.pop("profile", ""), values)
    record(MANAGER + "/user", "add-batch-users", "winbox")


REPORT = [
    F("Columns", "set", "u7d1", "columns", values=static(
        "username", "session start", "session end", "user ip", "calling station id", "uptime", "download", "upload",
        "session id", "nas ip", "nas port type", "nas port id", "term. cause", "nas identifier")),
    F("Report Template", "string", "s7d3", "template", strict=1,
      values=dynamic(100, 15, pred={"type": "slot", "pred": {"type": "number", "value": [0]}, "slot": "tmplType"})),
]
REPORT_NAME = "sessions"


def _report(values):
    """The sessions as a web page in the files of the router."""
    from html import escape
    from openros_certificates import _write_file as write_file
    chosen = [name for name in COLUMNS if name in values.get("columns", "").split(",")]
    if not chosen:
        raise ValueError("Choose the columns of the report")
    if values.get("template", REPORT_NAME) not in ("", REPORT_NAME):
        raise ValueError("Use the report template named " + REPORT_NAME)

    def line(cell, words):
        return "<tr>" + "".join(f"<{cell}>{escape(text(word))}</{cell}>" for word in words) + "</tr>"
    body = [line("th", (name.replace("-", " ") for name in chosen))]
    body += [line("td", (row.get(COLUMNS[name], "") for name in chosen)) for row in printed(MANAGER + "/session")]
    write_file("user-manager-report.html", ("<!doctype html><meta charset=\"utf-8\"><title>Sessions</title>\n<table border=\"1\">\n"
                                           + "\n".join(body) + "\n</table>\n").encode())


def _database(name):
    def work(values):
        if name != "cleanup" and not values.get("name"):
            raise ValueError("Enter a name")
        # The client asks before it loads, so there is nothing left to confirm.
        manager("database")(name, {**values, **({"overwrite": "yes"} if name == "load" else {})}, None)
    return form(DATABASE_FORMS.get(name, []), work)


def named(label, family, key="name"):
    """A field for the name of a file, with the lists of the older and the newer clients."""
    return [
        F("Old " + label, "string", "s7d1", key, title=label, on="oldfileman",
          values=dynamic(72, pred={"type": "slot", "pred": {"type": "number", "value": [family]}, "slot": "type"})),
        F(label, "string", "s7d1", key, on="newfileman",
          values=dynamic(72, 5, pred={"type": "slot", "pred": {"type": "number", "value": [family]}, "slot": "type"})),
    ]


FILE_LISTS = [{"name": "newfileman", "type": "cond", "hide": 1, "c": [{"pred": FILES_NEW}]},
              {"name": "oldfileman", "type": "cond", "hide": 1, "c": [{"pred": {"type": "not", "pred": FILES_NEW}}]}]
REPLACE = F("Overwrite", "bool", "b7d2", "overwrite")
DATABASE_FORMS = {"load": [*named("Name", 8), *FILE_LISTS], "save": [*named("Name", 8), REPLACE, *FILE_LISTS]}


def _database_path(value, result):
    if value != printed(MANAGER + "/database")[0]["db-path"]:
        raise ValueError("The database has a fixed place on OpenROS")


def _session_state(row):
    """What happened to a session, as the marks that the accounting packets left."""
    found, cause = ["start"], row.get("terminate-cause", "")
    if row.get("last-interval"):
        found.append("interim")
    if row.get("status") == "closed":
        found.append({"NAS disconnect acknowledged": "close-acked", "local-inactivity": "expired"}.get(cause, "stop"))
    return ",".join(found)


def _port_type(row):
    number = str(row.get("nas-port-type", ""))
    return PORT_TYPES[int(number)] if number.isdecimal() and int(number) < len(PORT_TYPES) else None


def kept(reason, path):
    """A table whose rows can go only on the original."""
    def change(verb_, attrs, row):
        if verb_ == "remove":
            raise ValueError(reason)
        return menu(path)(verb_, attrs, row)
    return change


def short(value):
    """A rate as the console takes it, which allows nine digits and a unit."""
    number = int(value or 0)
    for unit, size in (("G", 10 ** 9), ("M", 10 ** 6), ("k", 1000)):
        if number and number % size == 0:
            return f"{number // size}{unit}"
    return str(number)


def both_ways(name, kind, first, second, key, part=short, labels=("Rx", "Tx"), **width):
    """A pair of values, one for each direction."""
    def write(value, result):
        ends = [part(end or "0") for end in (value.split(",") + ["0"])[:2]]
        result[key] = "" if ends == ["0", "0"] else "/".join(ends)
    rest = name.split(" ", 1)[1]
    return F(name, "tuple", None, key, separate=1, write=write, read=lambda row: row.get(key, "").replace("/", ","), c=[
        F(f"{labels[0]} {rest}", kind, first, **width), F(f"{labels[1]} {rest}", kind, second, **width)])


def plain_seconds(value):
    return str(int(seconds(value)))


def span(key, word):
    """A time that has a word for zero."""
    def write(value, result):
        result[key] = "0" if value == word else plain_seconds(value)
    return write


def _clock(value):
    """Minutes of a day. The last second of a day stands for its end."""
    whole_ = int(seconds(value or "0"))
    whole_ = 86400 if whole_ == 86399 else whole_
    if whole_ % 60 or whole_ > 86400:
        raise ValueError("Use whole minutes of one day")
    return f"{whole_ // 3600:02d}:{whole_ // 60 % 60:02d}"


def _binding_change(verb_, attrs, row):
    """The console needs both ends of a time window, and none for the whole day."""
    if {"from-time", "till-time"} & attrs.keys():
        now = row or {}
        first = _clock(attrs.get("from-time", now.get("from-time") or "0"))
        last = _clock(attrs.get("till-time", now.get("till-time") or "24:00"))
        attrs["from-time"], attrs["till-time"] = ("", "") if first == "00:00" and last in ("00:00", "24:00") else (first, last)
    if set(attrs.get("weekdays", "").split(",")) == set(DAYS):
        attrs["weekdays"] = ""
    return manager("profile-limitation")(verb_, attrs, row)


def _packets(row):
    return ",".join(kind for kind in row.get("packet-types", "").lower().split(",") if kind in ("access-accept", "access-challenge"))


def _vendor(value, result):
    result["vendor-id"] = VENDORS.get(value, value)


def attributes_():
    return [{**row, "standard": text(row.get("custom")) != "true"} for row in printed(MANAGER + "/attribute")]


# The client has words for the two last seconds that fit into such a field.
UNLIMITED, NOT_YET = "2106-02-07 06:28:15", "2106-02-07 06:28:14"
STATES = {"pending": "waiting", "active": "running", "expired": "used"}


def count(name, id, key=None):
    return F(name, "number", id, key, ro=1)


USER_MANAGER = W("User Manager", [
    T("Routers", "map", (100, 3), MANAGER + "/router", name="Router", autorefresh=1000, nameval="Name", prefix="router",
      refreshfilter=2, change=manager("router", disabled="no"), run={1: verb(manager("router"), "reset-counters")}, c=[
        F("Name", "string", "sfe0010", "name", width=100),
        F("Address", "addr", "m5", "address", allow="46/", req=1, width=100),
        F("Protocol", "enm", "u6", "protocol", radio=1, values=static("udp", "radsec"), width=55),
        F("Shared Secret", "secret", "s1", "secret", on="udp"),
        F("CoA Port", "number", "u4", "coa-port", **{"def": 3799}, max=65535, min=1, on="udp", width=80),
        LINE,
        count("Access Requests", "u67", "access-requests"), count("Access Failures", "u68", "access-failures"),
        LINE,
        count("Broken Requests", "u65", "broken-requests"), count("Unknown Requests", "u66", "unknown-requests"),
        LINE,
        count("Accounting Requests", "u69", "accounting-requests"), count("Accounting Failures", "u6a", "accounting-failures"),
        LINE,
        count("Disconnect Ack", "u6b", "disconnect-ack"), count("Disconnect Nak", "u6c", "disconnect-nak"),
        count("CoA Ack", "u6d", "coa-ack"), count("CoA Nak", "u6e", "coa-nak"),
        LINE,
        count("Sent From Cache", "u6f", "sent-from-cache"),
        ENABLE, REMARK,
        doit("Reset Counters", 1, nonglobal=1),
        *over_tls(),
    ]),
    T("Settings", "item", (100, 1), MANAGER, autorefresh=1000, refreshfilter=2, change=_manager_change, c=[
        F("Enabled", "bool", "b1", "enabled"),
        F("Authentication Port", "number", "u2", "authentication-port", max=65535, min=1),
        F("Accounting Port", "number", "u3", "accounting-port", max=65535, min=1),
        F("Certificate", "enm", "u4", "ttls-certificate", values=default(NONE, "none", OWN_CERTIFICATES),
          read=lambda row: row.get("ttls-certificate") or "none",
          write=lambda value, result: result.update({"ttls-certificate": "" if value == "none" else value})),
        absent("RadSec Certificate", "enm", "u7", "none", values=default(NONE, "none", OWN_CERTIFICATES)),
        F("Use Profiles", "bool", "b5", "use-profiles"),
        fixed("Require Message Auth", "enm", "u6", "require-message-auth", "yes-access-request",
              values=static("", "no", "yes access request")),
        LINE,
        count("Active Sessions", "u64", "active-sessions"),
        F("Database", "contextmenu", autostart=1, link=[], open="User Manager", tab="Database"),
        F("Advanced", "contextmenu", autostart=1, link=[], open="User Manager", tab="Advanced"),
    ]),
    T("Advanced", "item", (100, 2), MANAGER + "/advanced", hide=1, c=[
        tab("Web"),
        absent("Private Username", "string", "s1", ""),
        F("Private Password", "secret", "s2"),
        tab("Paypal"),
        absent("Allow Paypal", "bool", "b64"),
        absent("Use Sandbox", "bool", "b65"),
        LINE,
        absent("User", "string", "s66", ""),
        F("Password", "secret", "s67"),
        absent("Signature", "string", "s68", ""),
        F("Currency", "string", "s69", "currency"),
    ]),
    T("Database", "item", (100, 13), MANAGER + "/database", hide=1, run={
        1: _database("save"), 2: _database("load"), 4: _database("cleanup"),
        3: refuse("OpenROS has no older database to take over")}, c=[
        F("DB Path", "string", "s1", "db-path", write=_database_path),
        LINE,
        F("Found Legacy DB Path", "string", "s4", opt=1, ro=1, read=lambda row: ""),
        F("DB Size", "bigbytes", "q2", "db-size", ro=1),
        F("Free Disk Space", "bigbytes", "q3", "free-disk-space", ro=1),
        doit("Load", 2, title="Load a saved database", confirm="Replace all users, profiles and routers?",
             errorprefix="Could not load the database", **{"global": 1}, c=DATABASE_FORMS["load"]),
        doit("Save", 1, title="Save the database", errorprefix="Could not save the database", **{"global": 1},
             c=DATABASE_FORMS["save"]),
        doit("Optimize DB", 4, confirm="Pack the closed sessions?", errorprefix="Could not optimize the database"),
        {"type": "buttonsep"},
        doit("Migrate Legacy Db", 3, confirm="Take over the users of an older version?",
             errorprefix="Could not take over the older data", **{"global": 1}, ok="Migrate",
             c=[*named("Database Path", 5, "path"), REPLACE, *FILE_LISTS]),
    ]),
    T("Generate Report", "doit", (100, 15), cmd=1, run={
        1: form(REPORT, _report), 2: refuse("OpenROS does not write the passwords of users into files")}, c=REPORT),
    T("Users", "map", (100, 4), MANAGER + "/user", name="User", autorefresh=1000, nameval="Name", prefix="user", refreshfilter=2,
      rows=members, change=manager("user", disabled="no"), c=[
        tab("General"),
        F("Name", "string", "sfe0010", "name", width=100),
        F("Password", "secret", "s1", "password"),
        F("OTP Secret", "secret", "s8", "otp-secret"),
        F("Group", "enm", "u5", "group", values=GROUPS, width=80),
        LINE,
        F("Caller ID", "string", "s3", "caller-id", values=static("bind"), width=60),
        F("Shared Users", "number", "u2", "shared-users", opt=1, width=55, read=lambda row: row.get("shared-users") or None,
          write=lambda value, result: result.update({"shared-users": value or "0"})),
        replies("M6", width=80),
        tab("Status"),
        F("Total Uptime", "interval", "u1f4", "total-uptime", ro=1, width=80),
        F("Total Download", "bigbytes", "q1f5", "total-download", ro=1, width=80),
        F("Total Upload", "bigbytes", "q1f6", "total-upload", ro=1, width=80),
        F("Active Sessions", "number", "u1f8", "active-sessions", ro=1, width=55),
        count("Active Sub Sessions", "u1fa", "active-sub-sessions"),
        LINE,
        F("Actual Profile", "enm", "u1f9", "actual-profile", **{"def": NONE}, opt=1, ro=1, values=PLANS),
        F("Attributes Details", "multi", "M7", "details", ro=1, c=[F("", "tuple", sep=":", c=[
            F("", "enm", "ufe0001", values=REPLIES), F("", "tuple", sep=":", c=[F("", "string", "s64"), F("", "tuple", sep=":0x", c=[
                F("", "enm", "u6", values=static(n1="ip address", n2="string", n3="uint32", n4="hex", n5="ip6 prefix", n100="macro")),
                F("", "raw", "r65")])])])]),
        F("Generate Voucher", "contextmenu", link=[{"dst": "User"}], open="User Manager", tab="Generate Voucher"),
        ENABLE, REMARK,
    ]),
    T("Generate Voucher", "doit", (100, 15), cmd=2, hide=1, nonpublic=1, c=[
        F("User", "enm", "ufe0001", values=MEMBERS),
        F("Voucher Template", "string", "s7d3", strict=1,
          values=dynamic(100, 15, pred={"type": "slot", "pred": {"type": "number", "value": [1]}, "slot": "tmplType"})),
    ]),
    T("Add Batch Users", "doit", (100, 4), cmd=1, run={1: form(BATCH, _batch)}, c=BATCH),
    T("User Groups", "map", (100, 5), MANAGER + "/user/group", name="User Group", nameval="Name", prefix="group",
      change=manager("user/group"), c=[
        F("Name", "string", "sfe0010", "name", width=100),
        F("Outer Auths", "set", "u2", "outer-auths", width=150,
          values=static("PAP", "CHAP", "MSCHAP1", "MSCHAP2", "EAP TLS", "EAP TTLS", "EAP PEAP", "EAP MSCHAP2")),
        LINE,
        F("Inner Auths", "set", "u3", "inner-auths", width=150,
          values=static("TTLS PAP", "TTLS CHAP", "TTLS MSCHAP1", "TTLS MSCHAP2", "PEAP MSCHAP2")),
        replies("M4", width=200),
        flag("default", "bfe000d", "default", "*"),
        REMARK,
    ]),
    T("Sessions", "map", (100, 12), MANAGER + "/session", name="Session", removable=1, ro=1,
      nameval={"type": "concat", "first": "User", "second": "Acct Session ID", "sep": "/"},
      change=kept("Close the session instead. Its record stays until the router packs it away", MANAGER + "/session"),
      run={1: verb(manager("session"), "close-session")}, c=[
        F("User", "enm", "u1", "user", values=MEMBERS, width=80),
        F("Acct Session ID", "string", "s8", "acct-session-id", opt=1, width=80),
        F("Acct Multi Session ID", "string", "s1c", "acct-multi-session-id", opt=1),
        F("NAS Port Type", "enm", "u3", "nas-port-type", **{"def": NONE}, opt=1, read=_port_type, values=static(*PORT_TYPES)),
        F("NAS Port ID", "string", "s7", "nas-port-id", opt=1),
        F("NAS IP Address", "union", None, "nas-ip-address", single=1, width=80,
          c=[F("", "ipaddr", "u6", opt=1), F("", "ip6addr", "a19")]),
        F("NAS Identifier", "string", "s1d", "nas-identifier", opt=1, width=80),
        F("Calling Station ID", "string", "s4", "calling-station-id", width=100),
        F("User Address", "ipaddr", "u5", "user-address", opt=1, width=100),
        LINE,
        F("Started", "dateandtime", "uc", "started", tz=1, width=100),
        F("Ended", "dateandtime", "ud", "ended", opt=1, tz=1, width=100),
        F("Terminate Cause", "enm", "ue", "terminate-cause", opt=1, values=CAUSES, width=100),
        LINE,
        F("Uptime", "interval", "u15", "uptime", opt=1, width=100),
        F("Download", "bigbytes", "q16", "download", opt=1),
        F("Upload", "bigbytes", "q17", "upload", opt=1),
        LINE,
        F("Status", "set", "ub", "status", read=_session_state, values=static("", "Start", "Stop", "Interim", "Close Acked", "Expired")),
        F("Last Accounting Packet", "dateandtime", "u11", "last-accounting-packet", tz=1),
        F("active", "flag", "bf", "status", hint="A", read=lambda row: row.get("status") == "active", write=ignore),
        doit("Close Session", 1),
    ]),
    T("Profiles", "map", (100, 7), MANAGER + "/profile", name="Profile", nameval="Name", prefix="prof", change=manager("profile"), c=[
        F("Name", "string", "sfe0010", "name", width=100),
        F("Validity", "interval", "u1", "validity", values=static("unlimited"), write=span("validity", "unlimited"), width=80),
        F("Name For Users", "string", "s4", "name-for-users", width=100),
        F("Starts When", "enm", "u2", "starts-when", read=preset("starts-when", "assigned"), alias={"first-accounting": "first auth"},
          values=static("first auth", "assigned"), width=55),
        F("Price", "fixedpoint", "u3", "price", low=0, scale=100, width=80),
        F("Override Shared Users", "enm", "u5", "override-shared-users", read=preset("override-shared-users", "off"),
          values=static(n0="unlimited", n4294967295="off"), c=[F("", "number")], width=80),
        REMARK,
    ]),
    T("User Profiles", "map", (100, 8), MANAGER + "/user-profile", name="User Profile", nameval="User",
      change=manager("user-profile"), run={1: verb(manager("user-profile"), "activate")}, c=[
        F("User", "enm", "u1", "user", values=MEMBERS, width=100),
        F("Profile", "enm", "u2", "profile", values=PLANS, width=100),
        LINE,
        F("State", "enm", "u3", "state", ro=1, read=lambda row: STATES.get(row["state"], row["state"]),
          values=static("waiting", "running", "running active", "used"), width=100),
        F("End Time", "dateandtime", "u4", "end-time", ro=1, tz=1, width=100,
          read=lambda row: row.get("end-time") or (UNLIMITED if row["state"] == "active" else NOT_YET),
          values=static(n4294967294="not yet running", n4294967295="unlimited")),
        doit("Activate", 1),
    ]),
    T("Limitations", "map", (100, 9), MANAGER + "/limitation", name="Limitation", nameval="Name", prefix="lim",
      change=manager("limitation"), c=[
        F("Name", "string", "sfe0010", "name", width=100),
        both_ways("Download/Upload Limit", "bigunit", "q1", "q2", "download-upload-limit", str, ("Download", "Upload"), width=80),
        F("Transfer Limit", "bigunit", "q3", "transfer-limit", postfix="B"),
        F("Session Limit", "interval", "u5", "session-limit", write=whole("session-limit"), width=80),
        LINE,
        both_ways("Rx/Tx Rate Limit", "unit", "u50", "u51", "rx-tx-rate-limit", width=80),
        both_ways("Rx/Tx Min Rate Limit", "unit", "u58", "u59", "rx-tx-min-rate"),
        F("Rate Limit Priority", "number", "u5a", "rate-limit-priority"),
        LINE,
        both_ways("Rx/Tx Rate Limit Burst", "unit", "u52", "u53", "rx-tx-rate-limit-burst", width=80),
        both_ways("Rx/Tx Rate Limit Burst Threshold", "unit", "u54", "u55", "rx-tx-rate-limit-burst-threshold"),
        both_ways("Rx/Tx Rate Limit Burst Time", "interval", "u56", "u57", "rx-tx-rate-limit-burst-time", plain_seconds),
        LINE,
        F("Reset Counters Start Time", "dateandtime", "u13", "reset-counters-start-time", opt=1),
        F("Reset Counters Interval", "interval", "u14", "reset-counters-interval", read=preset("reset-counters-interval", "disabled"),
          values=static(n0="disabled", n4294967292="monthly", n4294967293="weekly", n4294967294="daily", n4294967295="hourly")),
        REMARK,
    ]),
    T("Profile Limitations", "map", (100, 10), MANAGER + "/profile-limitation", name="Profile Limitation", nameval="Profile",
      change=_binding_change, c=[
        F("Profile", "enm", "u1", "profile", values=PLANS, width=80),
        F("Limitation", "enm", "u2", "limitation", values=LIMITS, width=80),
        F("From Time", "interval", "u3", "from-time", read=lambda row: row.get("from-time") or "0s", width=80),
        F("Till Time", "interval", "u4", "till-time", width=80,
          read=lambda row: "23:59:59" if row.get("till-time") in (None, "", "24:00", "24:00:00") else row["till-time"]),
        F("Weekdays", "set", "u5", "weekdays", compact=1, read=lambda row: row.get("weekdays") or ",".join(DAYS),
          values=static("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat")),
        REMARK,
    ]),
    T("Attributes", "map", (100, 6), MANAGER + "/attribute", name="Attribute", nameval="Name", prefix="attr", rows=attributes_,
      change=manager("attribute"), c=[
        F("Name", "string", "sfe0010", "name", width=60),
        F("Vendor ID", "number", "u1", "vendor-id", write=_vendor, width=60,
          values=static(n0="standard", n9="Cisco", n311="Microsoft", n14988="Mikrotik")),
        F("Type ID", "number", "u2", "type-id", max=255, min=1, width=60),
        F("Value Type", "enm", "u6", "value-type", width=100,
          values=static(n1="ip address", n2="string", n3="uint32", n4="hex", n5="ip6 prefix", n100="macro")),
        F("Packet Types", "set", "u3", "packet-types", read=_packets, width=80,
          values=static("access accept", "access challenge")),
        F("Standard Name", "string", "s4", "standard-name", ro=1, width=80),
        builtin("standard"),
    ]),
    T("Payment", "map", (100, 14), MANAGER + "/payment", name="Payment", nameval="User", removable=1, ro=1,
      change=kept("A receipt stays in the books", MANAGER + "/payment"), c=[
        F("User", "enm", "uf", "user", values=MEMBERS, width=80),
        F("Profile", "enm", "u10", "profile", values=PLANS, width=80),
        F("Price", "fixedpoint", "u3", "price", scale=100, width=80),
        F("Currency", "string", "s4", "currency", width=45),
        F("Transaction Start", "dateandtime", "u1", "transaction-start", tz=1, width=100),
        F("Transaction End", "dateandtime", "u2", "transaction-end", opt=1, tz=1, width=100),
        F("Transaction Status", "enm", "u6", "transaction-status", alias={"recorded": "approved"}, width=80, values=static(
            "started", "pending", "approved", "declined", "error", "timeout", "aborted", "user approved")),
        F("Method", "enm", "u9", values=static("", "paypal", "authorize net")),
        F("User Message", "string", "s8", "user-message"),
    ]),
    T("Reports", "map", (100, 15), name="", hide=1, nameval="Name", nonpublic=1, ro=1,
      rows=lambda: [{".id": "*1", "name": REPORT_NAME, "kind": "0"}], c=[
        F("Name", "string", "sfe0010", "name"),
        F("tmplType", "number", "u7d2", "kind", nonpublic=1),
    ]),
])


# ---- port access ----
DOT1X = "interface/dot1x/"
ETHERNETS = dynamic(20, 0, pred={"type": "slot", "pred": {"type": "number", "value": [1]}, "slot": "type"})


def live(path, added):
    """The window has no way to turn a new item on, so it is on at once."""
    def change(verb_, attrs, row):
        return menu(path, disabled="no")("add", added(attrs), None) if verb_ == "add" else menu(path)(verb_, attrs, row)
    return change


def _new_supplicant(attrs):
    if attrs.get("eap-methods") == "eap-mschapv2":
        return attrs
    raise ValueError("Add a client with this method in the console. It needs the CA and the DNS name of the login server. "
                     "Everything else can be changed here")


def _login_wait(value, result):
    if float(value) != int(float(value)):
        raise ValueError("Use full seconds")
    result["auth-timeout"] = str(int(float(value)))


def _again(value, result):
    if not value:
        raise ValueError("A device signs in again at least once a day. Enter a time of 1m to 1d")
    result["reauth-timeout"] = plain_seconds(value)


DOT1X_WINDOW = W("Dot1X", [
    T("Client", "map", (130, 4), DOT1X + "client", name="Dot1X Client", autorefresh=1000, nameval="Interface",
      change=live(DOT1X + "client", _new_supplicant), c=[
        F("Interface", "enm", "u1", "interface", values=ETHERNETS, width=100),
        F("EAP Methods", "multinumber", "U3", "eap-methods", width=200, c=[
            F("", "enm", values=static(n13="EAP TLS", n21="EAP TTLS", n25="EAP PEAP", n26="EAP MSCHAPv2"))]),
        F("Identity", "string", "s6", "identity", min=1, width=100),
        F("Password", "secret", "s7", "password"),
        F("Anon. Identity", "string", "s4", "anon-identity"),
        F("Certificate", "enm", "u5", "certificate", values=default(NONE, "none", OWN_CERTIFICATES), width=100,
          read=lambda row: row.get("certificate") or "none",
          write=lambda value, result: result.update({"certificate": "" if value == "none" else value})),
        {"type": "statusbar", "c": [F("Status", "string", "s2", "status", ro=1, width=100)]},
        BROKEN, ENABLE, REMARK,
    ]),
    T("Server", "map", (130, 2), DOT1X + "server", name="Dot1X Server", nameval="Interface",
      change=live(DOT1X + "server", dict), c=[
        F("Interface", "enm", "u1", "interface", values={"type": "pair", "c": [ETHERNETS, dynamic(20, 90)]}, width=200),
        LINE,
        F("Auth. Types", "set", "u6", "auth-types", **{"def": 1}, values=static("dot1x", "mac auth"), width=60),
        LINE,
        F("Accounting", "bool", "b2", "accounting", **{"def": 1}, width=60),
        F("Interim Update", "interval", "u3", "interim-update", opt=1, width=80, read=lambda row: row.get("interim-update") or None,
          write=lambda value, result: result.update({"interim-update": plain_seconds(value or "0")})),
        LINE,
        F("MAC Auth. Mode", "enm", "u9", on="mac", values=static("mac as username", "mac as username and password")),
        F("RADIUS MAC Format", "enm", "ua", on="mac", values=static(
            n0="XX:XX:XX:XX:XX:XX", n3="XX-XX-XX-XX-XX-XX", n5="XXXXXXXXXXXX", n7="xx:xx:xx:xx:xx:xx",
            n10="xx-xx-xx-xx-xx-xx", n12="xxxxxxxxxxxx")),
        {**LINE, "on": "mac"},
        F("Auth. Timeout", "fixedpoint", "u4", "auth-timeout", **{"def": 6000}, postfix="s", scale=100, width=80,
          read=preset("auth-timeout", 30), write=_login_wait),
        F("Retrans. Timeout", "fixedpoint", "u5", **{"def": 3000}, postfix="s", scale=100, width=80),
        F("Reauth. Timeout", "opt", "bc", "reauth-timeout", width=80, write=_again, c=[F("", "interval", "ub", max=31536000, min=1)]),
        F("Reject VLAN ID", "opt", "b8", c=[F("", "number", "u7", max=4094, min=1)]),
        F("Guest VLAN ID", "opt", "be", c=[F("", "number", "ud", max=4094, min=1)]),
        F("Server Fail VLAN ID", "opt", "b10", c=[F("", "number", "uf", max=4094, min=1)]),
        BROKEN, ENABLE, REMARK,
        when("mac", "Auth. Types", {"type": "bitmap", "mask": 2, "value": 2}, hidedynamicly=1),
    ]),
    T("State", "map", (130, 1), DOT1X + "state", autorefresh=1000, ro=1, c=[
        F("Interface", "enm", "u1", "interface", values=INTERFACES, width=120),
        F("Status", "string", "s2", "status", width=120),
    ]),
    T("Active", "map", (130, 3), DOT1X + "server/active", name="Dot1X Interface", nameval="Interface", ro=1, c=[
        F("Interface", "enm", "u1", "interface", values=INTERFACES, width=120),
        F("Username", "string", "s2", "username", width=100),
        F("Client MAC Address", "macaddr", "r3", "client-mac-address", width=120),
        F("Session ID", "string", "s4", "session-id"),
        F("VLAN ID", "number", "u5", "vlan-id", width=60),
        F("Auth. Info", "string", "s6", "auth-info", width=60),
    ]),
])


# ---- management server of a provider ----
TR069 = "tr069-client"


def _remote_state(row):
    if text(row.get("enabled")) != "true":
        return "disabled"
    return {"retry": "error", "idle": "running"}.get(row.get("status"), "initializing")


def _tr069_change(verb_, attrs, row):
    """The console asks who may call the router and at which address. Both follow from the address of the server."""
    now, login = {**printed(TR069)[0], **attrs}, ("connection-request-username", "connection-request-password")
    if verb_ == "set" and attrs.get(login[1]):
        import socket
        from urllib.parse import urlsplit
        host = urlsplit(now.get("acs-url", "")).hostname
        if not host:
            raise ValueError("Enter the ACS URL first")
        try:
            server = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)[0][4][0]
        except OSError:
            raise ValueError("The name of the ACS has no address, so its requests cannot be told from others") from None
        here = _source(server)
        attrs.update({"connection-request-enabled": "yes", "connection-request-address": server,
                      "connection-request-url": f"https://{f'[{here}]' if ':' in here else here}/cwmp/request"})
    elif verb_ == "set" and attrs.get(login[0]) == "" or attrs.get(login[1]) == "":
        attrs["connection-request-enabled"] = "no"
    return menu(TR069)(verb_, attrs, row)


TR069_WINDOW = W("TR069", [
    T("TR069 Client", "item", (131, 1), TR069, change=_tr069_change, c=[
        F("Enabled", "bool", "bfe000a", "enabled", inv=1),
        F("ACS URL", "string", "s1", "acs-url"),
        blank("Username", "string", "s2", "username", opt=1),
        F("Password", "secret", "s3", "password", opt=1),
        LINE,
        F("Periodic Inform Enabled", "bool", "b7", "periodic-inform-enabled"),
        F("Periodic Inform Interval", "interval", "u8", "periodic-inform-interval", on="periodicinfo",
          write=whole("periodic-inform-interval")),
        LINE,
        blank("Connection Request Username", "string", "sa", "connection-request-username", opt=1),
        F("Connection Request Password", "secret", "sb", "connection-request-password", opt=1),
        F("Provisioning Code", "string", "sc", "provisioning-code", opt=1),
        LINE,
        F("Client Certificate", "enm", "u9", "client-certificate", values=default(NONE, "none", dynamic(19, 1)),
          read=lambda row: row.get("client-certificate") or "none",
          write=lambda value, result: result.update({"client-certificate": "" if value == "none" else value})),
        LINE,
        F("Last Session Error", "string", "s4", "last-session-error", ro=1),
        F("Retry Count", "number", "u6", "retry-count", ro=1),
        {"type": "statusbar", "c": [F("", "enm", "u5", "status", ro=1, read=_remote_state,
                                      values=static("disabled", "initializing", "error", "waiting url", "running"))]},
        is_true("Periodic Inform Enabled", "periodicinfo"),
    ]),
])


WINDOWS = [DHCP_SERVER, DHCP_CLIENT, DHCP_RELAY, CERTIFICATES, REVOCATION, HOTSPOT_WINDOW, RADIUS_WINDOW, USER_MANAGER, DOT1X_WINDOW,
           TR069_WINDOW]
