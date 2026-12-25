# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox windows of the Dude menu."""
from datetime import datetime, timezone
import re
import socket

import openros_dude as dude
import openros_sections as sections
from openros_winbox_extra_fields import (
    G, NONE, deck, field_is, group, period, shown_only, slot, typed, when)
from openros_winbox_forms import F, LINE, T, W, default, dynamic, negated, optional, pair, seconds, slug, static, tab, text

GROUP = {"group": "Dude", "prio": 998}
DEVICES, TYPES, PROBES, NOTES, PROFILES, MAPS, IMAGES = (
    dynamic(103, 15), dynamic(103, 14), dynamic(103, 13), dynamic(103, 24), dynamic(103, 58), dynamic(103, 10),
    dynamic(103, 5, pred=typed("Type", 1)))
AGENTS = default(NONE, "default", default(0, "server", dynamic(103, 15, pred=slot("Router OS", {"type": "bool", "value": 1}))))
STATES = ("unknown", "up", "partially down", "down", "acked")
SHAPES = static("rectangle", "diamond", "oval", "cloud", "hexagon", "hexagon2", "triangle", "triangle2")
SHAPE = {"ellipse": "oval"}
PREFERENCES = static("DNS,SNMP,NETBIOS,IP", "SNMP,NETBIOS,DNS,IP", "DNS,IP", "SNMP,IP", "NETBIOS,IP", "IP")
SCANS = static("fast (scan by ping)", "reliable (scan each service)")


# ---- rows and values ----
def live(menu, work=lambda rows: rows):
    """The rows of a menu while the Dude runs. A stopped Dude shows no tables at all."""
    def rows():
        if not dude.read(dude.SETTINGS)[0]["enabled"]:
            # The object service reads the window modules, so it cannot be imported before them.
            from openros_winbox_objects import ObjectError
            raise ObjectError("The Dude is disabled. Enable it in the Dude settings", 0xFE0006)
        return list(work(sections.read(menu)))
    return rows


def _elapsed(value):
    """Time since a moment, or nothing when it never came."""
    if not value:
        return None
    return max(0, round((datetime.now(timezone.utc) - datetime.fromisoformat(value)).total_seconds()))


def _shown(name):
    """The router itself is "local" in the Dude's own settings and has its host name in the list of devices."""
    return socket.gethostname() if name == "local" else name


def _kept(name):
    return "local" if name == socket.gethostname() else name


def _device(id, key="device", **attrs):
    def write(value, out):
        out[key] = _kept(value)
    return F("Device", "enm", id, key, values=DEVICES, read=lambda row: _shown(row.get(key)), write=write, width=150, **attrs)


def _only(name, type, id, fixed, *accepted, **attrs):
    """A choice of which OpenROS has some values only. The others are refused."""
    def write(value, out):
        if value not in (fixed, *accepted):
            raise ValueError(f"{name}: this choice is not available on OpenROS")
    return F(name, type, id, read=lambda row: fixed, write=write, **attrs)


def _agent(id):
    return _only("Agent", "enm", id, "default", "server", values=AGENTS)


def _ref(name, id, key, word, source, **attrs):
    """A choice from a table with a word for none."""
    def write(value, out):
        out[key] = "" if value.strip() == word.strip() else value
    return F(name, "enm", id, key, values=default(NONE, word, source), read=lambda row: row.get(key) or word, write=write, **attrs)


def _poll(name, id, key, type="interval", **attrs):
    """A number that has a default when it is not set."""
    def write(value, out):
        out[key] = "0" if value == "" else str(round(seconds(value))) if type == "interval" else value
    return F(name, type, id, key, write=write, **attrs)


def _switch(id, name="Enabled", **attrs):
    """The opposite of the disabled property."""
    def write(value, out):
        out["disabled"] = "false" if value == "true" else "true"
    return F(name, "bool", id, read=lambda row: "false" if row.get("disabled") in (True, "true") else "true", write=write, **attrs)


def _several(name, id, key, source, known=None, **attrs):
    """A list of names from another table. known() limits what is shown to names the table has."""
    def read(row):
        names = [part.strip() for part in text(row.get(key)).split(",") if part.strip()]
        found = known() if known else names
        return ",".join(name for name in names if name in found)
    return F(name, "multinumber", id, key, [F("", "enm", values=source)], read=read, **attrs)


def _names(menu):
    return lambda: {row.get("name") for row in sections.read(menu)}


def color(name, id, **attrs):
    return F(name, "number", id, **{"def": 0}, max=0xFFFFFF, postfix="hex", radix=16, **attrs)


def paint(name, flag, id, init=0):
    return optional(name, flag, F("", "number", id, **{"def": init}, max=0xFFFFFF, postfix="hex", radix=16))


def _merge(menu, *lists):
    """Save a change without losing the list entries that the client cannot show."""
    def change(verb, attrs, row):
        if row is not None:
            for key, hidden in lists:
                if key in attrs:
                    old = [part.strip() for part in text(row.get(key)).split(",") if part.strip()]
                    kept = [part for part in old if hidden(part)]
                    attrs[key] = ",".join([*filter(None, attrs[key].split(",")), *kept])
            attrs = {".id": row[".id"], **attrs}
        return sections.change(menu, verb, attrs)
    return change


# ---- Settings, SNMP Profiles, Syslog Rules ----
def _status(row):
    return "stopped" if row["status"] == "disabled" else "running" if row["status"] == "sampling" else row["status"]


SETTINGS = [F("Enabled", "bool", "b1", "enabled"),
            *shown_only(F("Data Directory", "string", "s2", "data-directory")),
            F("Status", "string", "s3", "status", read=_status, ro=1)]


def _tries(value, out):
    out["try-timeout"] = str(round(seconds(value + "ms")))
    if int(out["try-timeout"]) * 1000 != int(value):
        raise ValueError("Use whole seconds, such as 3000 ms, for the try timeout")


SNMP = [
    G("Name", "string", "sfe0010", "name", init="SNMP Profile", width=100),
    G("Version", "enm", "u113c68", "version", init=0, radio=1, values=static(n0="1", n1="2c", n3="3", n4294967295="none"), width=50),
    deck("Version", ((0, 1, 3), [G("Port", "number", "u113c6a", "port", init=161, max=65535, width=50),
                                 G("Community", "string", "s113c69", "community", init="public", width=100)])),
    deck("Version", ((3,), [
        G("Security", "enm", "u113c6b", "security", init=0, radio=1, values=static("none", "authorize", "private")),
        deck("Security", ((1, 2), [G("Auth Method", "enm", "u113c6c", "auth-method", init=0, radio=1, values=static("md5", "sha1")),
                                   F("Auth Password", "string", "s113c6d", "auth-password")])),
        deck("Security", ((2,), [G("Crypt Method", "enm", "u113c6e", "crypt-method", init=0, radio=1, values=static("des", "aes")),
                                 F("Crypt Password", "string", "s113c6f", "crypt-password")]))])),
    G("Tries", "number", "u113c71", "tries", init=3, max=100, min=1),
    G("Try Timeout", "number", "u113c72", "try-timeout", init=3000, max=10000, min=10, postfix="ms",
      read=lambda row: str(row["try-timeout"] * 1000), write=_tries),
]


def _community(verb, attrs, row):
    """The client sends every field of a new profile. OpenROS takes only those the version uses."""
    version = attrs.get("version") or (row or {}).get("version")
    if verb == "add" and version != "3":
        attrs = {k: v for k, v in attrs.items() if k not in ("security", "auth-method", "auth-password", "crypt-method", "crypt-password")}
    return sections.change("dude/snmp-profiles", verb, {**({".id": row[".id"]} if row else {}), **attrs})


RULES = [
    optional("Source Address", "b101776", negated("b101774", F("", "network", "u101771", maskid="u101772", range=1)),
             "source-address", width=120),
    optional("Regexp", "b101777", negated("b101775", F("", "string", "s101773")), "regexp", width=100),
    F("Action", "enm", "u101778", "action", radio=1, values=static("accept", "passthrough", "drop"),
      read=lambda row: {"notify": "passthrough", "discard": "drop"}.get(row["action"], row["action"])),
    F("Notification", "enm", "u101779", "notification", values=NOTES),
]


# ---- Probes ----
def _compared(*kinds):
    """How a value is compared. Texts have other tests than numbers."""
    names = (dict(n1="==(equal)", n2="!=(not equal)", n7="match regexp", n8="not match regexp") if "text" in kinds else
             dict(n1="==(equal)", n2="!=(not equal)", n3="<(less)", n4="<=(less or equal)", n5=">(more)", n6=">=(more or equal)"))
    words = {"equal": "==(equal)", "not-equal": "!=(not equal)", "less": "<(less)", "less-or-equal": "<=(less or equal)",
             "more": ">(more)", "more-or-equal": ">=(more or equal)", "match": "match regexp", "not-match": "not match regexp"}
    return F("Compare Method", "enm", "u1036c6", "compare-method", values=static(**names),
             alias={key: label for key, label in words.items() if label in names.values()})


def _value(name, type, id, *kinds, **attrs):
    """The value to compare with. Every kind of value has a field of its own in the client."""
    ticks = kinds == ("timeticks",)

    def read(row):
        value = row.get("compare-value")
        if value is None or row.get("oid-type") not in kinds:
            return None
        return f"{int(value) / 100:.2f}" if ticks and value.isdecimal() else value

    def write(value, out):
        if out.get("oid-type", kinds[0]) in kinds:
            out["compare-value"] = str(round(seconds(value) * 100)) if ticks and value else value
    return F(name, type, id, "compare-value", read=read, write=write, **attrs)


def _exchange(first):
    return [first, F("Receive", "string", "s1036bb", "receive"),
            F("Send", "string", "s1036bc", "send-2"), F("Receive", "string", "s1036bd", "receive-2"),
            F("Send", "string", "s1036be", "send-3"), F("Receive", "string", "s1036bf", "receive-3")]


def _port(**attrs):
    return F("Port", "number", "u1036b2", "port", max=65535, **attrs)


PROBE = [
    G("Name", "string", "sfe0010", "name", init="Probe", width=100),
    F("Type", "enm", "u1036b0", "type", radio=1, width=100, values=static(
        n1="ICMP", n2="Random", n3="TCP", n4="DNS", n5="SNMP", n6="UDP", n7="Logic", n8="Function")),
    _agent("u1036b1"),
    deck("Type",
         ((1,), [G("Packet Size", "number", "u1036b3", "packet-size", init=32, max=65535, min=28),
                 G("TTL", "number", "u1036b4", "ttl", init=64, max=255),
                 G("Retry Count", "number", "u1036b5", "retry-count", init=3, max=100, min=1),
                 G("Retry Interval", "number", "u1036b6", "retry-interval", init=1000, max=10000, min=10, postfix="ms")]),
         ((2,), [G("Probability", "number", "u1036b7", "probability", init=50, max=100, postfix="%")]),
         ((3,), [_port(**{"def": 80}), F("Connect Only", "bool", "b1036b8", "connect-only"),
                 *_exchange(optional("Send", "b1036b9", F("Send", "string", "s1036ba"), "send", inv=1))]),
         ((4,), [_port(), F("Dns Name", "string", "s1036c0", "dns-name"),
                 F("Allowed Addresses", "multiipaddr", "U1036c1", "allowed-addresses", [F("", "ipaddr")])]),
         ((5,), [_ref("Snmp Profile", "u1036c3", "snmp-profile", "default", PROFILES),
                 F("Treat service as available only if up", "bool", "b1036c2"),
                 F("Oid Type", "enm", "u1036c5", "oid-type", values=static(
                     n2="integer", n4="octet string", n6="object id", n64="ip address", n65="counter", n66="gauge",
                     n67="timeticks", n68="opaque", n70="counter64", n71="unsigned integer")),
                 deck("Oid Type",
                      ((2,), [_compared(), _value("Integer Value", "integer", "u1036c7", "integer")]),
                      ((64,), [_compared(), _value("IP Address Value", "ipaddr", "u1036c8", "ip-address")]),
                      ((65,), [_compared(), _value("Counter Value", "number", "u1036c7", "counter")]),
                      ((66,), [_compared(), _value("Gauge Value", "number", "u1036c7", "gauge")]),
                      ((67,), [_compared(), _value("Timeticks Value", "interval", "u1036c7", "timeticks", scale=100)]),
                      ((70,), [_compared(), _value("64Bit Counter Value", "bignumber", "q1036c9", "counter64")]),
                      ((71,), [_compared(), _value("Unsigned Integer Value", "number", "u1036c7", "unsigned-integer")]),
                      ((4,), [_compared("text"), _value("String Value", "string", "s1036ca", "octet-string")]),
                      ((6,), [_compared("text")]),
                      ((68,), [_compared("text"), _value("Opaque Value", "string", "s1036ca", "opaque")]))]),
         ((6,), [_port(), *_exchange(F("Send", "string", "s1036ba", "send"))]),
         ((7,), [F("Logic Type", "enm", "u1036cc", "logic-type", radio=1, values=static("and", "or", "not")),
                 _several("Probes To Use", "U1036cd", "probes", PROBES)]),
         ((8,), [G("Available", "string", "s1036ce", init="1"), G("Error", "string", "s1036cf", init='""'),
                 G("Value", "string", "s1036d0", init="2+2")])),
]
USED = {"icmp": "packet-size ttl retry-count retry-interval", "random": "probability", "dns": "port dns-name allowed-addresses",
        "tcp": "port connect-only send receive send-2 receive-2 send-3 receive-3",
        "udp": "port send receive send-2 receive-2 send-3 receive-3",
        "snmp": "snmp-profile oid-type compare-method compare-value", "logic": "logic-type probes"}


def _probe(verb, attrs, row):
    """A new probe keeps only what its type uses, since the client can send the fields of every type."""
    if verb == "add":
        used = {"name", "type", *USED.get(attrs.get("type"), "").split()}
        attrs = {key: value for key, value in attrs.items() if key in used}
    return sections.change(dude.PROBES, verb, {**({".id": row[".id"]} if row else {}), **attrs})


# ---- Tools, Mibs, Files, Versions ----
JOBS = static("ping", "traceroute", "winbox", "snmpwalk", "execute", "terminal", "remote", "torch", "bandwidth test", "scan", "spectral scan")


def _job(name, **attrs):
    return F(name, "enm", "u107530", read=lambda row: "execute" if row["type"] == "execute" else None, **{"def": 4}, values=JOBS, **attrs)


def _tool(verb, attrs, row):
    if verb == "add":
        attrs = {"type": "execute", "device": "all", **attrs}
    return sections.change("dude/tools", verb, {**({".id": row[".id"]} if row else {}), **attrs})


TOOL = [
    F("builtin", "flag", "b107531", read=lambda row: "false", hint="*"),
    _job("Type", ro=1), _job("type", nonpublic=1),
    G("Name", "string", "sfe0010", "name", init="Tool", width=150),
    deck("Type", ((4,), [F("Command", "script", "s107532", "command", width=300)])),
    F("Device", "enm", "u107533", "device", values=default(NONE, "all", pair(TYPES, DEVICES)), width=150,
      read=lambda row: _shown(row["device"]), write=lambda value, out: out.update(device=_kept(value))),
]
SYNTAX = {"OBJECT IDENTIFIER": "object identifier", "OCTET": "octet string", "DisplayString": "octet string", "INTEGER": "integer",
          "IpAddress": "ip address", "Counter32": "counter", "Gauge32": "gauge", "TimeTicks": "timeticks", "Opaque": "opaque",
          "Counter64": "64bit counter", "BITS": "bit string", "Unsigned32": "32bit unsigned integer", "Integer32": "32bit integer",
          "TRAP-TYPE": "trap type", "NOTIFICATION-TYPE": "notification type", "OBJECT-GROUP": "object group",
          "NOTIFICATION-GROUP": "notification group", "MODULE-IDENTITY": "module identity",
          "AGENT-CAPABILITIES": "agent capabilities", "MODULE-COMPLIANCE": "module compliance"}
ACCESS = {"read-only": "read only", "read-write": "read write", "write-only": "write only", "not-accessible": "no access",
          "read-create": "create", "accessible-for-notify": "notify"}


def _nodes(rows):
    """The client puts a node under its parent by the parent's number."""
    numbers = {row["name"]: int(row[".id"].lstrip("*"), 16) for row in rows}
    return ({**row, "parent-id": numbers.get(row["parent"], "")} for row in rows)


def _ranges(row):
    return ",".join(part.strip().replace("..", "-") for part in row["ranges"].split("|") if re.fullmatch(r"\s*\d+(\.\.\d+)?\s*", part))


NODES, MODULES = dynamic(103, 53), dynamic(103, 54)
MIB_NODE = [
    tab("General"),
    F("Name", "string", "sfe0010", "name", ro=1, width=300),
    F("Parent", "enm", "u10afc8", "parent-id", [F("", "number")], ro=1, values=MODULES),
    F("Number", "number", "u10afcc", "number", ro=1, width=50),
    F("Modules", "multinumber", "U10afcd", "modules", [F("", "enm", values=MODULES)], ro=1),
    F("Type", "enm", "u10afce", "type", ro=1, width=80, read=lambda row: SYNTAX.get(row["type"], "other"), values=static(
        n0="other", n1="object identifier", n2="octet string", n3="integer", n4="network address", n5="ip address", n6="counter",
        n7="gauge", n8="timeticks", n9="opaque", n10="null", n11="64bit counter", n12="bit string", n13="nsap address",
        n14="unsigned integer", n15="32bit unsigned integer", n16="32bit integer", n20="trap type", n21="notification type",
        n22="object group", n23="notification group", n24="module identity", n25="agent capabilities", n26="module compliance", n27=" ")),
    F("Access", "enm", "u10afcf", "access", ro=1, width=80, read=lambda row: ACCESS.get(row["access"]), values=static(
        n0=" ", n18="read only", n19="read write", n20="write only", n21="no access", n48="create", n67="notify")),
    F("Status", "enm", "u10afd0", "status", ro=1, width=80,
      values=static(n0=" ", n23="mandatory", n24="optional", n25="obsolete", n39="deprecated", n57="current")),
    F("Description", "multilinestring", "s10afd9", "description", lines=5, ro=1, width=400),
    tab("Advanced"),
    F("Hint", "string", "s10afd7", "hint", ro=1), F("Unit", "string", "s10afd8", "unit", ro=1),
    F("Default Value", "string", "s10afda", "default-value", ro=1),
    F("Indexes", "multinumber", "U10afd4", "indexes", [F("", "enm", values=NODES)], ro=1, _sep=", "),
    F("Augments", "enm", "u10afd5", "augments", ro=1, values=NODES),
    F("Varbinds", "multinumber", "U10afd6", "varbinds", [F("", "enm", values=NODES)], ro=1, _sep=", "),
    F("Ranges", "numberrangelist", "U10afd3", "ranges", ro=1, read=_ranges),
    F("Enums", "multistring", "S10afd2", "enums", [F("", "string")], ro=1, _sep=", "),
]
KINDS = {"image": "pbm png jpg jpeg gif svg ico bmp", "sound": "wav mp3 ogg", "certificate": "crt pem cer p12 pfx", "backup": "backup",
         "log": "log txt", "package": "npk", "compressed": "gz xz zip tar tgz bz2 zst", "executable": "exe bin", "mib": "mib my",
         "pdf": "pdf", "font": "ttf otf woff woff2", "ps": "ps eps"}


def _kind(row):
    if row.get("type") == "directory":
        return "directory"
    end = row["name"].rpartition(".")[2].lower()
    return next((kind for kind, ends in KINDS.items() if end in ends.split()), "unknown")


FILE = [
    F("Name", "string", "sfe0010", "name", width=300), F("Parent", "enm", "u10697a", nonpublic=1, values=dynamic(103, 5)),
    F("Type", "enm", "u10697b", "type", read=_kind, width=80, values=static(
        "unknown", "image", "sound", "certificate", "backup", "log", "package", "compressed", "executable", "mib", "pdf",
        "directory", "font", "ps")),
    F("Size", "bytes", "u10697c", "size", width=80), F("Creation Time", "dateandtime", "u10697d", "creation-time"),
    F("Modification Time", "dateandtime", "u10697e", "modification-time"),
    deck("Type", ((6,), [F("Package Name", "string", "s106980"), F("Package Version", "string", "s106981"),
                         F("Package Arch", "string", "s106982")])),
]


# ---- Notifications ----
def _mail(key):
    """E-mail leaves through the account under Tools, so its addresses show here and change there."""
    def read(row):
        return sections.read("tool/e-mail")[0].get(key) if row.get("type") == "email" else None

    def write(value, out):
        if value and value != sections.read("tool/e-mail")[0].get(key):
            raise ValueError("Set the sender and the recipient of notifications in Tools Email")
    return {"read": read, "write": write}


NOTIFICATION = [
    G("Name", "string", "sfe0010", "name", init="Notification", width=150), _switch("b103e80", **{"def": 1}),
    F("Type", "enm", "u103e81", "type", read=lambda row: row.get("type", "log"), width=100, values=static(
        n1="email", n2="syslog", n3="popup", n4="flash", n5="beep", n6="sound", n7="execute on server", n8="execute locally",
        n9="group", n10="log", n11="speak")),
    deck("Type",
         ((5,), []),
         ((1,), [F("Server", "union", None, None, [F("", "ipaddr", "u103e84"), F("", "ip6addr", "a103e9a"),
                                                   F("", "string", "s103e9b", min=1)], opt=1, single=1),
                 F("Server Port", "number", "u103e85", max=65535), F("User", "string", "s103e86", opt=1),
                 F("Password", "password", "s103e87", opt=1),
                 F("Tls Mode", "enm", "u103e88", values=static(n0="no", n1="tls-only", n2="yes")),
                 F("From", "string", "s103e99", opt=1, **_mail("from")), F("To", "string", "s103e89", **_mail("to")),
                 F("Cc", "multistring", "S103e8a", None, [F("", "string")]), F("Subject", "script", "s103e8b", "subject")]),
         ((8, 7), []), ((4,), []),
         ((9,), [_several("Notifications", "U103e8f", "members", NOTES)]),
         ((10,), [F("Log Prefix", "string", "s103e90", "log-prefix")]),
         ((3,), []),
         ((6,), [F("Sound", "enm", "u103e8e", values=dynamic(103, 5, pred=typed("Type", 2)))]),
         ((11,), [G("Rate", "number", "u103e93", init=10, max=20), G("Volume", "number", "u103e94", init=100, max=100, postfix="%")]),
         ((2,), [F("Syslog Server", "ipaddr", "u103e8c", "syslog-server"),
                 G("Syslog Port", "number", "u103e8d", "syslog-port", init=514, max=65535)])),
    deck("Type", ((1, 8, 7, 10, 3, 11, 2), [F("Text", "script", "s103e83", "text")])),
]


def _notification(verb, attrs, row):
    if verb == "add":
        kind = attrs.setdefault("type", "log")
        used = {"email": "subject text", "syslog": "syslog-server syslog-port text", "group": "members", "log": "log-prefix text"}
        attrs = {k: v for k, v in attrs.items() if k in ("name", "type", "disabled", *used.get(kind, "").split())}
    return sections.change("dude/notifications", verb, {**({".id": row[".id"]} if row else {}), **attrs})


# ---- Links and Networks ----
IF_TYPES = dict(
    n1="other", n2="regular1822", n3="hdh1822", n4="ddn-x25", n5="rfc877-x25", n6="ethernet-csmacd", n7="iso88023-csmacd",
    n8="iso80024-tokenBus", n9="iso88025-tokenRing", n10="iso88026-man", n11="starLan", n12="proteon-10Mbit", n13="proteon-80Mbit",
    n14="hyperchannel", n15="fddi", n16="lapb", n17="sdlc", n18="ds1", n19="e1", n20="basicISDN", n21="primaryISDN",
    n22="propPointToPointSerial", n23="ppp", n24="software loopback", n25="eon", n26="ethernet-3Mbit", n27="nsip", n28="slip",
    n29="ultra", n30="ds3", n31="sip", n32="frame-relay", n63="isdn", n71="ieee80211", n118="hdlc", n131="tunnel", n135="l2vlan",
    n188="radioMAC", n209="bridge")
LINK = shown_only(
    _device("u1055f1"),
    F("Mastering Type", "enm", "u1055f0", read=lambda row: "simple", values=static("simple", "snmp", "routeros"), width=80),
    F("Speed", "bignumber", "q1055f3", "speed", read=lambda row: str(int(row["speed"]) * 10 ** 6) if row.get("speed") else None, opt=1, width=100),
    F("Type", "enm", "u1055f6", "type", values=dynamic(103, 34), width=100))


def _snmp_type(value, out):
    out["snmp-type"] = next((key[1:] for key, name in IF_TYPES.items() if slug(name) == value), value)


LINK_TYPE = [
    G("Name", "string", "sfe0010", "name", init="Link Type", width=150),
    F("Style", "enm", "u1059d8", "style", values=static("solid", "dashed", "dotted", "zigzag"), width=80),
    G("Thickness", "number", "u1059d9", "thickness", init=3, max=10, min=1, width=80),
    F("Snmp Type", "enm", "u1059da", "snmp-type", values=static(**IF_TYPES), write=_snmp_type, width=120,
      read=lambda row: IF_TYPES.get("n" + row.get("snmp-type", ""))),
    F("Snmp Speed", "bignumber", "q1059db", "snmp-speed", write=lambda value, out: out.update({"snmp-speed": "" if value == "0" else value}), width=100),
]


# ---- Network Maps ----
def _zoom(value, out):
    if value == "fit":
        raise ValueError("Choose a zoom in percent")
    out["default-zoom"] = value.rstrip("%")


def _map_status(row):
    if row["status"] == "alarm":
        return "down" if row["alarms"] >= row["elements"] - row["links"] - row["networks"] else "partially-down"
    return "up" if row["status"] in ("active", "pending", "limited") else "unknown"


def _refresh(id):
    return G("Label Refresh Interval", "enm", id, "label-refresh-interval", [F("", "interval")], init=0, values=static(n0="default"),
             read=lambda row: row.get("label-refresh-interval") or "default",
             write=lambda value, out: out.update({"label-refresh-interval": "" if value == "default" else value}))


def look(shape, id):
    return optional("Shape", shape, F("", "enm", id, values=SHAPES))


MAP = [
    tab("General"), {"type": "networkmap"},
    G("Name", "string", "sfe0010", "name", init="Network Map", width=150),
    F("Default Zoom", "enm", "u1061a9", "default-zoom", read=lambda row: f"{row['default-zoom']}%", write=_zoom, values=static(
        n10="10%", n25="25%", n33="33%", n50="50%", n75="75%", n100="100%", n200="200%", n400="400%", n4294967295="Fit")),
    F("Status", "enm", "u1061fb", "status", read=_map_status, ro=1, values=static(*STATES), width=100),
    tab("Polling"),
    F("Enabled", "bool", "b1061f4", "enabled"),
    F("Probe Interval", "interval", "u1061f5", "probe-interval", min=1, opt=1),
    F("Probe Timeout", "interval", "u1061f6", "probe-timeout", min=1, opt=1),
    _poll("Probe Down Count", "u1061f7", "probe-down-count", "number", max=100, opt=1),
    F("Use Notifications", "bool", "b1061f8", "use-notifications"),
    _several("Notifications", "U1061f9", "notifications", NOTES, _names("dude/notifications")),
    tab("Appearance"),
    _refresh("u1061ad"),
    group("Background",
          paint("Color", "b1061b4", "u1061d3", 0xFFFFFF), F("Image", "enm", "u1061aa", values=default(NONE, "none", IMAGES)),
          G("Scale", "number", "u1061ab", init=100, postfix="%"), F("Tile", "bool", "b1061ac")),
    group("Device",
          paint("Unknown Color", "b1061b8", "u1061d7"), paint("Up Color", "b1061b5", "u1061d4"),
          paint("Down Partial Color", "b1061b6", "u1061d5"), paint("Down Complete Color", "b1061b7", "u1061d6"),
          paint("Acked Color", "b1061b9", "u1061d8"), optional("Label", "b1061c5", F("", "string", "s1061e4")), look("b1061c6", "u1061e5")),
    group("Network", paint("Color", "b1061ba", "u1061d9"), optional("Label", "b1061c8", F("", "string", "s1061e7")), look("b1061c9", "u1061e8")),
    group("Submap",
          paint("All Unknown Color", "b1061bb", "u1061da"), paint("All Up Color", "b1061bc", "u1061db"),
          paint("Some Partially Down Color", "b1061bd", "u1061dc"), paint("Some Completely Down Color", "b1061be", "u1061dd"),
          paint("Some Acknowledged Color", "b1061bf", "u1061de"), optional("Label", "b1061cb", F("", "string", "s1061ea")), look("b1061cc", "u1061eb")),
    group("Static", paint("Color", "b1061c0", "u1061df"), look("b1061ce", "u1061ed")),
    group("Link",
          paint("Link Color", "b1061c1", "u1061e0"), paint("Link Full Color", "b1061c3", "u1061e2"), paint("Link Label Color", "b1061c2", "u1061e1"),
          optional("Label", "b1061d0", F("", "string", "s1061ef")), optional("Thickness", "b1061d2", F("", "number", "u1061f1", max=10, min=1))),
]


def _placed(rows):
    """Items without a saved position stand in rows of eight."""
    count = {}
    for row in rows:
        if row["type"] != "link":
            spot = count[row["network-map"]] = count.get(row["network-map"], -1) + 1
            row = {"item-x": 80 + spot % 8 * 160, "item-y": 60 + spot // 8 * 120, **row}
        yield row


def _item(row):
    return {"link": None, "service": "static"}.get(row["type"], row["type"])


ELEMENT = [
    tab("General"),
    F("Network Map", "enm", "u105dc0", "network-map", ro=1, values=MAPS, width=100),
    optional("Label Template", "b105dcd", F("", "string", "sfe0010", cols=20), "label-template"),
    F("Label", "script", "s105dc1", "label", ro=1, width=300),
    F("Type", "enm", "u105dc2", "type", read=lambda row: "link" if row["type"] == "link" else "item", ro=1,
      values=static("item", "link", "dependency"), width=100),
    deck("Type", ((0,), [F("Item Type", "enm", "u105dc3", "type", read=_item, ro=1, values=static("device", "network", "submap", "static"), width=100),
                         F("Item X", "number", "u105dc5", "item-x", max=65535, width=50),
                         F("Item Y", "number", "u105dc6", "item-y", max=65535, width=50)]),
         ((1,), [])),
    tab("Appearance"),
    _refresh("u105dc7"),
    deck("Type",
         ((0,), [deck("Item Type",
                      ((0,), [paint("Up Color", "b105dc8", "u105dd2"), paint("Down Partial Color", "b105dc9", "u105dd3"),
                              paint("Down Complete Color", "b105dca", "u105dd4"), paint("Unknown Color", "b105dcb", "u105dd5"),
                              paint("Acked Color", "b105dcc", "u105dd6")]),
                      ((1,), [paint("Network Color", "b105dc8", "u105dd2")]),
                      ((2,), [paint("All Up Color", "b105dc8", "u105dd2"), paint("Some Partially Down Color", "b105dc9", "u105dd3"),
                              paint("Some Completely Down Color", "b105dca", "u105dd4"), paint("All Unknown Color", "b105dcb", "u105dd5"),
                              paint("Some Acked Color", "b105dcc", "u105dd6")]),
                      ((3,), [paint("Static Color", "b105dc8", "u105dd2")]))]),
         ((1,), [paint("Link Color", "b105dc8", "u105dd2"), paint("Link Full Color", "b105dca", "u105dd4"),
                 paint("Link Label Color", "b105dc9", "u105dd3")])),
    optional("Shape", "b105dce", F("", "enm", "u105dd7", values=SHAPES, alias=SHAPE), "shape"),
    optional("Image", "b105dd0", F("", "enm", "u1061aa", values=default(NONE, "none", IMAGES)), "image"),
    optional("Image Scale", "b105dd1", F("", "number", "u105dda", **{"def": 100}, postfix="%"), "image-scale"),
]


def _preference(name, id):
    """The router names what it finds after the first name it knows. Only the last choice asks for something else."""
    def write(value, out):
        if value not in ("ip", "dns,snmp,netbios,ip"):
            raise ValueError("Name found devices after what is known first, or after their address")
        out["device-name-preference"] = "address" if value == "ip" else ""
    return F(name, "enm", id, "device-name-preference", values=PREFERENCES, write=write,
             read=lambda row: "ip" if row.get("device-name-preference") == "address" else None)


def _mode(value, out):
    if not value.startswith("fast"):
        raise ValueError("OpenROS finds devices by ping. Add services to a device to test each of them")
    out["mode"] = "fast"


def _extent(value, out):
    if "-" in value:
        raise ValueError("Enter one network, such as 192.0.2.0/24")
    out["network"] = value


DISCOVERY = [
    tab("General"),
    F("Network Map", "enm", "u106598", "network-map", values=MAPS, width=150),
    F("Network", "network", "u106599", "network", maskid="u10659a", range=1, write=_extent, width=150),
    _agent("u106591"),
    F("Black List", "string", "s1065ad", "black-list", values=dynamic(20, 34)),
    _preference("Device Name Preference", "u10659d"),
    F("Mode", "enm", "u10659e", "mode", radio=1, values=SCANS, write=_mode, read=lambda row: slug(SCANS["map"][0]) if row["mode"] == "fast" else None),
    F("Scan Interval", "interval", "u10659b", "scan-interval", write=lambda value, out: out.update({"scan-interval": "" if value == "0s" else value})),
    tab("Advanced"),
    *(G(name, "bool", id, name.lower().replace(" ", "-"), init=1) for name, id in (
        ("Identify Device Types", "b10659f"), ("Add Networks", "b1065a2"), ("Add Links", "b1065a3"), ("Layer 2 Structure", "b1065a4"),
        ("PPP Links", "b1065a5"), ("Graph Services", "b1065a6"), ("Graph Links", "b1065a7"))),
    F("Add Serviceless", "bool", "b1065a8", "add-serviceless", read=lambda row: text(row.get("add-serviceless", True))),
]


# ---- Charts ----
def _sources(verb, attrs, row):
    raise ValueError("Data sources come from the router's own readings and from Dude functions. Add or change a function instead")


CHART_LINE = [
    F("Chart", "enm", "u10c350", "chart", values=dynamic(103, 42), width=100),
    F("Source", "enm", "u10c351", "data-source", values=dynamic(103, 41), width=200),
    F("Line Style", "enm", "u10c352", values=static("none", "1 pt", "2 pt", "3 pt"), width=70),
    G("Line Color", "number", "u10c353", init=0xFF0000, max=0xFFFFFF, postfix="hex", radix=16, width=70),
    G("Line Opacity", "number", "u10c354", init=30, max=100, postfix="%", width=70),
    G("Fill Color", "number", "u10c355", init=0xFF0000, max=0xFFFFFF, postfix="hex", radix=16, width=70),
    G("Fill Opacity", "number", "u10c356", init=10, max=100, postfix="%", width=70),
]
SOURCE = [
    F("Enabled", "bool", "b10bf68", read=lambda row: "true"), G("Name", "string", "sfe0010", "name", init="Data Source", width=200),
    F("Type", "enm", "u10bf69", "type", read=lambda row: "function" if row["type"] == "function" else "builtin",
      values=static(n0="builtin", n1="snmp oid", n2="function"), width=70),
    F("Unit", "string", "s10bf6a", "unit", width=30),
    F("Device", "enm", "u10bf6f", "device", values=default(NONE, "none", DEVICES)),
    F("Code", "script", "s10bf70", "code"), F("Interval", "interval", "u10bf71", "interval", min=1),
    F("Last Value Time", "dateandtime", "u10bf72", "last-value-time", opt=1, ro=1, width=130),
    F("Last Value", "string", "s10bf73", "last-value", ro=1, width=100),
    F("Raw Value Keep Time", "interval", "u10bf6b", opt=1), F("10 Min Value Keep Time", "interval", "u10bf6c", opt=1),
    F("2 Hour Value Keep Time", "interval", "u10bf6d", opt=1), F("1 Day Value Keep Time", "interval", "u10bf6e", opt=1),
]


def _coded(rows):
    code = {"fn-" + row["name"]: row["code"] for row in sections.read("dude/functions")}
    return ({**row, "code": code.get(row["name"], "")} for row in rows)


# ---- Devices ----
def _polling(ids, count):
    """When to probe and whom to tell. A device, a service and the server share these."""
    interval, timeout, use, notes = ids
    return [_poll("Probe Interval", interval, "probe-interval", min=1, opt=1), _poll("Probe Timeout", timeout, "probe-timeout", min=1, opt=1),
            _poll("Probe Down Count", count, "probe-down-count", "number", max=100, opt=1),
            F("Use Notifications", "bool", use, "use-notifications", read=lambda row: text(row.get("use-notifications", True))),
            _several("Notifications", notes, "notifications", NOTES)]


def _ipv4(row):
    return ",".join(part.split("/")[0] for part in row["addresses"].split(",") if ":" not in part)


DEVICE = [
    tab("General"),
    G("Name", "string", "sfe0010", "name", init="Device", width=150),
    F("Addresses", "multiipaddr", "U101f40", "addresses", [F("", "ipaddr")], read=_ipv4, width=150),
    F("DNS Names", "multistring", "S101f41", "dns-names", [F("", "string")]),
    _only("DNS Lookup", "enm", "u101f42", "none", values=static("none", "address to name", "name to address")),
    F("DNS Lookup Interval", "number", "u101f43", min=1, postfix="min"),
    _only("MAC Lookup", "enm", "u101f45", "none", values=static("none", "ip to mac", "mac to ip")),
    _ref("Type", "u101f4c", "type", " ", TYPES, width=100),
    _several("Parents", "U101f57", "parents", DEVICES),
    *(F(f"Custom Field {n}", "string", f"s101f5{7 + n:x}", f"custom-field-{n}") for n in (1, 2, 3)),
    _agent("u101f4d"),
    _ref("Snmp Profile", "u101f4e", "snmp-profile", "default", PROFILES),
    F("User Name", "string", "s101f46"), F("Password", "password", "s101f47"), F("Router OS", "bool", "b101f4a"),
    F("Secure Mode", "bool", "b101f49"), F("Dude Server", "bool", "b101f4b"),
    tab("Polling"), _switch("b101f51"), *_polling(("u101f52", "u101f53", "b101f55", "U101f56"), "u101f54"),
    tab("Status"),
    F("Status", "enm", "u101f5b", "monitoring", ro=1, values=static(*STATES), width=70),
    F("RouterOS Connection", "bool", "b101f62", read=lambda row: text("cached" in row.get("routeros-connection-status", "")), ro=1),
    F("RouterOS Connection Status", "string", "s101f63", "routeros-connection-status", ro=1, width=200),
    F("ROS Version", "string", "s101f64", ro=1, width=100), F("Architecture", "string", "s101f65", ro=1, width=60),
    F("RouterOS Board", "string", "s101f66", "routeros-board", ro=1, width=100),
    F("Upgrade Status", "string", "s101f67", ro=1, width=150), F("Packages", "string", "s101f68", ro=1, width=250),
]


def _own(change):
    """The entry of the router itself is made by the Dude."""
    def checked(verb, attrs, row):
        if row is not None and row.get("dynamic"):
            raise ValueError("This entry is made by the Dude and cannot be changed")
        return change(verb, attrs, row)
    return checked


def _types(key, name, id):
    return _several(name, id, key, PROBES, _names("dude/probes"), width=200)


def _not_probe(name):
    return name not in _names("dude/probes")()


DEVICE_TYPE = [
    G("Name", "string", "sfe0010", "name", init="Device Type", width=150),
    _ref("Image", "u102713", "image", "none", IMAGES),
    F("Scale", "number", "u102714", "scale", max=1000, min=1), F("Url", "string", "s102715", "url"),
    _types("required-services", "Required Services", "U102710"), _types("allowed-services", "Allowed Services", "U102711"),
    _types("ignored-services", "Ignored Services", "U102712"),
]


def _members(row):
    return ",".join(_shown(name) for name in row["devices"].split(",") if not name.startswith("group:"))


def _group(verb, attrs, row):
    if "devices" in attrs:
        attrs["devices"] = ",".join(map(_kept, attrs["devices"].split(",")))
    return _merge("dude/devices/device-group", ("devices", lambda name: name.startswith("group:")))(verb, attrs, row)


# ---- Services, Functions ----
def _probed(rows):
    return (row for row in rows if "data-source" not in row)


def _service(verb, attrs, row):
    return sections.change(dude.SERVICES, verb, {**({".id": row[".id"]} if row else {}), **attrs})


SERVICE = [
    tab("General"), _device("u102ee1"), F("Probe", "enm", "u102ee3", "probe", values=PROBES, width=80), _agent("u102ee2"),
    _switch("b102ee0"), _poll("Probe Port", "u102ee4", "port", "number", max=65535, opt=1),
    *_polling(("u102ee5", "u102ee6", "b102ee8", "U102ee9"), "u102ee7"),
    tab("Status"),
    F("Status", "enm", "u102eed", "status", read=lambda row: "unknown" if row["status"] == "disabled" else row["status"], ro=1,
      values=static("unknown", "up", "down", "acked", "unstable"), width=70),
    F("Problem Description", "string", "s102ef5", "problem-description", ro=1, width=200),
    F("Probes Down", "number", "u102ef4", "probes-down", ro=1),
    F("Time Last Up", "interval", "u102ef0", read=lambda row: _elapsed(row.get("time-last-up")), ro=1),
    F("Time Last Down", "interval", "u102ef1", read=lambda row: _elapsed(row.get("time-last-down")), ro=1),
]
FUNCTION = [
    F("builtin", "flag", "b10cb20", read=lambda row: "false", hint="*"),
    G("Name", "string", "sfe0010", "name", init="Function", width=150),
    F("Description", "string", "s10cb22", "description", width=300),
    F("Code", "script", "s10cb21", "code", on="nobuiltin"),
    when("nobuiltin", field_is("builtin", "bool", 0)),
]


# ---- Server Config ----
def _keep(*ids):
    return [F(name + " Value Keep Time", "interval", id, min=1) for name, id in zip(("Raw", "10 Min", "2 Hour", "1 Day"), ids)]


def _texts(what, label, tip):
    return F(what + " Label", "script", label), F(what + " Tooltip", "script", tip)


CONFIG = [
    tab("General"),
    F("Default Snmp Profile", "enm", "u100fa9", "default-snmp-profile", values=PROFILES),
    _only("Default Agent", "enm", "u100faa", "server", values=AGENTS["values"]),
    tab("Polling"),
    F("Polling Enabled", "bool", "b100fab", "polling-enabled"), period("Probe Interval", "u100fac", "probe-interval", min=1),
    period("Probe Timeout", "u100fad", "probe-timeout", read=lambda row: row.get("probe-timeout", 5), min=1),
    F("Probe Down Count", "number", "u100fae", "probe-down-count", min=1),
    tab("Syslog"), F("Syslog Enabled", "bool", "b100fb2"), F("Syslog Port", "number", "u100fb3", max=65535),
    tab("Map"),
    color("Background Color", "u100fb6"), F("Label Refresh Interval", "interval", "u100fbb", min=1),
    group("Device Appearance",
          color("Status Unknown Color", "u100fbf"), color("Up Color", "u100fbc"), color("Partially Down Color", "u100fbd"),
          color("Completely Down Color", "u100fbe"), color("Acknowledged Color", "u100fc0"), *_texts("Device", "s100fcd", "s100fce"),
          F("Device Shape", "enm", "u100fcf", values=SHAPES)),
    group("Network Appearance", color("Network Color", "u100fc1"), *_texts("Network", "s100fd2", "s100fd3"),
          F("Network Shape", "enm", "u100fd4", values=SHAPES)),
    group("Submap Appearance",
          color("All Unknown Color", "u100fc2"), color("All Up Color", "u100fc3"), color("Some Partially Down Color", "u100fc4"),
          color("Some Completely Down Color", "u100fc5"), color("Some Acknowledged Color", "u100fc6"),
          *_texts("Submap", "s100fd7", "s100fd8"), F("Submap Shape", "enm", "u100fd9", values=SHAPES)),
    group("Static Appearance", color("Static Color", "u100fc7"), F("Static Shape", "enm", "u100fdc", values=SHAPES)),
    group("Link Appearance", color("Link Color", "u100fc8"), color("Link Full Color", "u100fca"), color("Link Label Color", "u100fc9"),
          *_texts("Link", "s100fdf", "s100fe0"), F("Link Thickness", "number", "u100fe2", max=10, min=1)),
    tab("Chart"), *_keep("u100fe7", "u100fe8", "u100fe9", "u100fea"),
    tab("Discover"),
    F("Discover Black List", "string", "s101018", sorted=1, values=dynamic(20, 34)),
    F("Discover Name Preference", "enm", "u100ff3", values=PREFERENCES), F("Discover Mode", "enm", "u100ff4", radio=1, values=SCANS),
    F("Discover Recursive Hops", "number", "u100ffd"),
    F("Discover Biggest Network Size Allow Hop To", "number", "u100ffe", max=32, min=1), LINE,
    *(F(name, "bool", f"b100ff{n:x}") for n, name in enumerate((
        "Identify Device Type", "Add Networks", "Add Links", "Layer 2 Structure", "PPP Links", "Graph Services", "Graph Links",
        "Add Serviceless"), 5)),
    F("Max Simultaneous", "number", "u100fff", max=100, min=1),
    F("Ignore Services", "multinumber", "U101001", None, [F("", "enm", values=PROBES)]),
    F("Ignore Device Types", "multinumber", "U101002", None, [F("", "enm", values=TYPES)]),
    tab("RouterOS"),
    F("Connection Interval", "interval", "u10100a", min=1),
    F("Connection Interval Authentication Failed", "interval", "u10100b", min=1),
    tab("Misc"), F("Mac Mapping Refresh Interval", "interval", "u10100f", min=1),
]
ORIGINS = {"arp": "local arp", "ndp": "local arp", "dhcp": "ros dhcp lease", "dhcp-reservation": "ros dhcp lease", "mndp": "ros neighbor"}
MAPPING = [
    F("Address", "ipaddr", "u10d2f0", "address", width=120), F("MAC", "macaddr", "r10d2f1", "mac", width=130),
    F("Source Device", "enm", "u10d2f2", "source-device", values=DEVICES, width=150),
    F("Source Type", "enm", "u10d2f3", read=lambda row: ORIGINS.get(row["source-type"].split(",")[0]), width=100, values=static(
        "none", "local arp", "snmp interface", "snmp arp", "snmp dhcp lease", "ros interface", "ros arp", "ros dhcp lease",
        "ros neighbor", "ros wireless registration")),
]
NETWORK = [*shown_only(G("Name", "string", "sfe0010", "name", init="Network", width=150),
                       F("Subnets", "multinetwork", "U102af8", "subnets", [F("", "network")], max=10, width=200)),
           F("Map", "enm", "u102af9", "map", read=lambda row: row["map"].split(",")[0], ro=1, values=MAPS, width=100)]


def _read_only(verb, attrs, row):
    raise ValueError("The Dude finds these entries itself. They cannot be changed")


def table(title, path, menu, c, name=None, work=lambda rows: rows, **attrs):
    attrs.setdefault("nameval", "Name")
    return T(title, "map", path, menu, c, name=name or title, rows=live(menu, work), **attrs)


def window(name, *tabs, **attrs):
    return W(name, tabs, **GROUP, **attrs)


WINDOWS = [
    window("Settings", T("Dude Settings", "item", (103, 100), "dude/settings", SETTINGS), groupIcon=34),
    window("SNMP Profiles", table("SNMP Profile", (103, 58), "dude/snmp-profiles", SNMP, change=_community)),
    window("Syslog Rules", table("Syslog Rule", (103, 67), "dude/syslog-rules", RULES, nameval="Action", ordered=1)),
    window("Probes", table("Probe", (103, 13), "dude/probes", PROBE, change=_probe)),
    window("Tools", table("Tool", (103, 4), "dude/tools", TOOL, nameval="Type", change=_tool)),
    window("Mibs", table("Mib Node", (103, 53), "dude/mibs/mib-node", MIB_NODE, work=_nodes, nonaddable=1, treeon="Parent", change=_read_only),
           table("Mib Module", (103, 54), "dude/mibs/mib-module", [
               *shown_only(F("Name", "string", "sfe0010", "name", width=300)),
               F("Imports", "multinumber", "U10b3b1", "imports", [F("", "enm", values=MODULES)], ro=1, width=200,
                 read=lambda row: ",".join(name for name in row["imports"].split(",") if name not in row["missing-imports"].split(","))),
               F("Missing Imports", "string", "s10b3b2", "missing-imports", ro=1, width=200)], nonaddable=1, change=_read_only)),
    window("Files", table("File", (103, 5), "dude/files", FILE, nonaddable=1, refreshfilter=6, ro=1, treeon="Parent"), nonpublic=1),
    window("Versions", table("Version", (103, 6), "dude/versions", [F("Name", "string", "sfe0010", "name", width=150)], ro=1), nonpublic=1),
    window("Notifications", table("Notification", (103, 24), "dude/notifications", NOTIFICATION, change=_notification,
                                  work=lambda rows: (row for row in rows if "time" not in row))),
    window("Links", table("Link", (103, 31), "dude/links/link", LINK, nameval="Device", nonaddable=1, change=_read_only),
           table("Link Type", (103, 34), "dude/links/link-type", LINK_TYPE, ordered=1)),
    window("Networks", table("Network", (103, 16), "dude/networks", NETWORK, nonaddable=1, change=_read_only)),
    window("Network Maps",
           table("Network Map", (103, 10), "dude/network-maps/network-map", MAP, refreshfilter=6, change=_merge(
               "dude/network-maps/network-map", ("notifications", lambda name: name not in _names("dude/notifications")()))),
           table("Network Map Elements", (103, 74), "dude/network-maps/network-map-elements", ELEMENT, "Network Map Element", work=_placed,
                 nameval="Label", nonaddable=1, refreshfilter=6, change=_own(_merge("dude/network-maps/network-map-elements"))),
           table("Discoveries", (103, 11), "dude/network-maps/discoveries", DISCOVERY, "Discovery", nameval="Network Map", refreshfilter=6)),
    window("Charts", table("Chart", (103, 42), "dude/charts/chart", [G("Name", "string", "sfe0010", "name", init="Chart", width=150)]),
           table("Chart Line", (103, 75), "dude/charts/chart-line", CHART_LINE, nameval="Source"),
           table("Data Source", (103, 41), "dude/charts/data-source", SOURCE, work=_coded, refreshfilter=6, change=_sources)),
    window("Devices",
           table("Device", (103, 15), "dude/devices/device", DEVICE, refreshfilter=6,
                 change=_own(_merge("dude/devices/device", ("addresses", lambda item: ":" in item)))),
           table("Device Type", (103, 14), "dude/devices/device-type", DEVICE_TYPE, ordered=1, change=_merge(
               "dude/devices/device-type", *((key, _not_probe) for key in ("required-services", "allowed-services", "ignored-services")))),
           table("Device Group", (103, 49), "dude/devices/device-group", [
               G("Name", "string", "sfe0010", "name", init="Device Group", width=150),
               F("Devices", "multinumber", "U102328", "devices", [F("", "enm", values=DEVICES)], read=_members)], change=_group),
           T("Mac Mapping", "map", (103, 62), "dude/devices/mac-mapping", MAPPING, ro=1, rows=live("dude/devices/mac-mapping"))),
    window("Services", table("Service", (103, 17), "dude/services", SERVICE, work=_probed, nameval="Probe", refreshfilter=6, change=_service)),
    window("Functions", table("Function", (103, 57), "dude/functions", FUNCTION)),
    window("Server Config", T("Server Configuration", "item", (103, 3), "dude/server-config", CONFIG)),
]
