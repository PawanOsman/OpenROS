# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Rules on the frames that pass a bridge: /interface/bridge/filter and /interface/bridge/nat.

A rule is kept in console form. rule() writes it as text for nft, which checks it once more and replaces
the whole table in one step. nft has no words for spanning tree frames, so those matchers read bytes by position.
"""
import ipaddress as ip
import json
from pathlib import Path
import re

import openros_firewall_rules as rules
from openros_network import atomic, command, name

FILTER, NAT = "interface/bridge/filter", "interface/bridge/nat"
PATHS = (FILTER, NAT)
TABLE, MARKER, TAG = "openros_bridge", "openros_bridge_owner_v1", "openros-l2-"
# The members of the interface lists that the rules in the kernel were written with.
GROUPS = Path("/run/openros-bridge-groups.json")
MATCHERS = ("in-interface out-interface in-bridge out-bridge in-interface-list out-interface-list in-bridge-list "
            "out-bridge-list ingress-priority src-mac-address dst-mac-address mac-protocol src-address "
            "dst-address src-address6 dst-address6 ip-protocol src-port dst-port packet-mark vlan-id vlan-priority vlan-encap "
            "802.3-sap 802.3-type packet-type limit arp-opcode arp-hardware-type arp-packet-type arp-src-address arp-dst-address "
            "arp-src-mac-address arp-dst-mac-address stp-type stp-flags stp-root-priority stp-root-address stp-root-cost "
            "stp-sender-priority stp-sender-address stp-port stp-msg-age stp-max-age stp-hello-time stp-forward-delay").split()
FIELDS = ("*chain *action " + " ".join(MATCHERS) + " jump-target new-packet-mark new-priority ?passthrough ?log log-prefix "
          "?disabled comment !packets !bytes !?dynamic !?invalid")
SCHEMAS = {FILTER: FIELDS, NAT: FIELDS + " to-src-mac-address to-dst-mac-address to-arp-reply-mac-address"}
HINTS = {
    FILTER: "Chains input, forward and output. Any other name makes a chain that jump leads to. A leading ! turns a matcher around. "
            "MAC addresses take a mask, for example 02:00:00:00:00:00/FF:00:00:00:00:00.",
    NAT: "Use srcnat with src-nat and to-src-mac-address, or dstnat with dst-nat and to-dst-mac-address. Rules rewrite single frames.",
}
HOOKS = {FILTER: {key: ("filter", key, -200) for key in ("input", "forward", "output")},
         NAT: {"dstnat": ("filter", "prerouting", -300), "srcnat": ("filter", "postrouting", 300)}}
PROTOCOLS = {"ip": 0x0800, "arp": 0x0806, "rarp": 0x8035, "vlan": 0x8100, "ipx": 0x8137, "ipv6": 0x86dd, "lacp": 0x8809,
             "mpls-unicast": 0x8847, "mpls-multicast": 0x8848, "pppoe-discovery": 0x8863, "pppoe": 0x8864, "dot1x": 0x888e,
             "service-vlan": 0x88a8, "capsman": 0x88bb, "romon": 0x88bf, "lldp": 0x88cc, "homeplug-av": 0x88e1,
             "macsec": 0x88e5, "mvrp": 0x88f5, "packing-simple": 0x9000, "packing-compressed": 0x9001, "loop-protect": 0x9003}
ARP_OPCODES = {"request": 1, "reply": 2, "request-reverse": 3, "reply-reverse": 4, "drarp-request": 5, "drarp-reply": 6,
               "drarp-error": 7, "inarp-request": 8, "inarp-reply": 9, "arp-nak": 10}
PACKET_TYPES = {"host": "host", "broadcast": "broadcast", "multicast": "multicast", "other-host": "other", "otherhost": "other"}
# Place and size of the numbers in a spanning tree frame.
STP = {"stp-type": (20, 1), "stp-flags": (21, 1), "stp-root-priority": (22, 2), "stp-root-cost": (30, 4),
       "stp-sender-priority": (34, 2), "stp-port": (42, 2), "stp-msg-age": (44, 2), "stp-max-age": (46, 2),
       "stp-hello-time": (48, 2), "stp-forward-delay": (50, 2)}
STP_WORDS = {"stp-type": {"config": 0, "tcn": 128}, "stp-flags": {"topology-change": 1, "topology-change-ack": 128}}


def whole(value, low, high, words=()):
    """A number, in hexadecimal too, or one of the words for it."""
    text = str(value).lower()
    if text in words:
        return words[text]
    found = int(text, 16) if re.fullmatch("0x[0-9a-f]{1,8}", text) else int(text) if re.fullmatch("[0-9]{1,10}", text) else -1
    if not low <= found <= high:
        raise ValueError(f"Expected a number from {low} to {high}")
    return found


def ranged(value, low, high, words=()):
    """5 or 5-9 as nft writes it."""
    if str(value).lower() in words:
        return str(words[str(value).lower()])
    first, dash, last = str(value).partition("-")
    first, last = whole(first, low, high), whole(last, low, high) if dash else None
    if last is not None and last < first:
        raise ValueError("Expected the lower end of the range first")
    return str(first) if last in (None, first) else f"{first}-{last}"


def mac(value):
    from openros_engine import hardware
    return hardware(value).lower()


def compared(row, key):
    """The value of a matcher and what nft puts before it when it is turned around."""
    turned, plain = rules.invert(row[key])
    return ("!= " if turned else ""), plain


def masked(row, key, field, *, raw=False):
    """A comparison with a MAC address that can have a mask. raw: the field is bytes that nft does not know as an address."""
    turned, plain = compared(row, key)
    address, _, mask = plain.partition("/")
    address, mask = (int(mac(text).replace(":", ""), 16) for text in (address, mask or "ff:ff:ff:ff:ff:ff"))
    show = hex if raw else lambda number: number.to_bytes(6, "big").hex(":")
    if mask == (1 << 48) - 1:
        return f"{field} {turned}{show(address)}"
    return f"{field} & {show(mask)} {turned or '== '}{show(address & mask)}"


def listed(value, groups):
    """The names in an interface list, as nft writes them. The name for none is one that no interface can have."""
    turned, plain = rules.invert(value)
    return ("!= " if turned else "") + "{ " + ", ".join(f'"{item}"' for item in sorted(groups.get(plain, ())) or ["/"]) + " }"


def groups(found):
    """The members of every interface list that these rules name."""
    return rules.members({rules.invert(row[key])[1] for row in found for key in LISTS if key in row})


LISTS = {"in-interface-list": "iifname", "out-interface-list": "oifname", "in-bridge-list": "meta ibrname",
         "out-bridge-list": "meta obrname"}


def _where(row, chain, members):
    """The matchers on the ports and bridges a frame uses. A chain with a hook knows one side or both."""
    parts = []
    for key, field in LISTS.items():
        if key in row:
            if chain in (("output", "srcnat") if key.startswith("in-") else ("input", "dstnat")):
                raise ValueError(f"The {chain} chain does not know the {key} of a frame")
            parts.append(f"{field} {listed(row[key], members)}")
    for key, field, blocked in (("in-interface", "iifname", ("output", "srcnat")), ("out-interface", "oifname", ("input", "dstnat")),
                                ("in-bridge", "meta ibrname", ("output", "srcnat")), ("out-bridge", "meta obrname", ("input", "dstnat"))):
        if key in row:
            if chain in blocked:
                raise ValueError(f"The {chain} chain does not know the {key} of a frame")
            turned, plain = compared(row, key)
            parts.append(f'{field} {turned}"{name(plain)}"')
    return parts


def _network(value, version):
    if "%" in value:
        raise ValueError("Expected an address without a scope")
    found = ip.ip_network(value, strict=False)
    if found.version != version:
        raise ValueError(f"Expected an IPv{version} address")
    return str(found)


NEEDS = {**dict.fromkeys(("src-address", "dst-address"), ("ip",)), **dict.fromkeys(("src-address6", "dst-address6"), ("ipv6",)),
         **dict.fromkeys(("vlan-id", "vlan-priority", "vlan-encap"), ("vlan", "service-vlan")),
         **{key: ("arp", "rarp") for key in MATCHERS if key.startswith("arp-")}}


def _frame(row):
    parts = [masked(row, key, field) for key, field in (("src-mac-address", "ether saddr"), ("dst-mac-address", "ether daddr"))
             if key in row]
    kind = row.get("mac-protocol")
    if kind is not None:
        turned, plain = compared(row, "mac-protocol")
        # The older kind of frame has its length in this place.
        if plain == "length":
            parts.append("ether type " + (">= 1536" if turned else "< 1536"))
        else:
            number = whole(plain, 0, 65535, PROTOCOLS)
            # nft knows no protocol with a number that is a length.
            parts.append(f"{'ether type' if number >= 1536 else '@ll,96,16'} {turned}{number:#06x}")
        for key, needed in NEEDS.items():
            if key in row and kind not in needed:
                raise ValueError(f"{key} needs mac-protocol={needed[0]}")
    for key, field, low, high, words in (("vlan-id", "vlan id", 0, 4095, ()), ("vlan-priority", "vlan pcp", 0, 7, ()),
                                         ("ingress-priority", "vlan pcp", 0, 7, ()),
                                         ("vlan-encap", "vlan type", 1536, 65535, PROTOCOLS)):
        if key in row:
            turned, plain = compared(row, key)
            parts.append(f"{field} {turned}{whole(plain, low, high, words)}")
    for key, field, version in (("src-address", "ip saddr", 4), ("dst-address", "ip daddr", 4),
                                ("src-address6", "ip6 saddr", 6), ("dst-address6", "ip6 daddr", 6)):
        if key in row:
            turned, plain = compared(row, key)
            parts.append(f"{field} {turned}{_network(plain, version)}")
    if "ip-protocol" in row:
        if kind not in ("ip", "ipv6"):
            raise ValueError("ip-protocol needs mac-protocol=ip or ipv6")
        turned, plain = compared(row, "ip-protocol")
        parts.append(f"meta l4proto {turned}{rules.protocol(plain)}")
    for key, field in (("src-port", "th sport"), ("dst-port", "th dport")):
        if key in row:
            if row.get("ip-protocol") not in ("tcp", "udp", "6", "17"):
                raise ValueError(f"{key} needs ip-protocol=tcp or udp")
            turned, plain = compared(row, key)
            parts.append(f"{field} {turned}{ranged(plain, 0, 65535)}")
    if "packet-mark" in row:
        turned, plain = compared(row, "packet-mark")
        parts.append(f"meta mark & {rules.PACKET_MARK:#010x} {turned or '== '}{rules.mark(plain):#x}")
    for key, place, size in (("802.3-sap", 14, 1), ("802.3-type", 20, 2)):
        if key in row:
            if kind not in (None, "length"):
                raise ValueError(f"{key} matches frames without a protocol number, so leave mac-protocol out")
            turned, plain = compared(row, key)
            parts += ["@ll,96,16 < 1536", *(["@ll,112,8 170"] if size == 2 else []),
                      f"@ll,{place * 8},{size * 8} {turned}{whole(plain, 0, 256 ** size - 1)}"]
    if "packet-type" in row:
        turned, plain = compared(row, "packet-type")
        if plain not in PACKET_TYPES:
            raise ValueError("Expected packet-type=host, broadcast, multicast or other-host")
        parts.append(f"meta pkttype {turned}{PACKET_TYPES[plain]}")
    return parts


def _arp(row):
    parts = []
    for key, field, words in (("arp-opcode", "arp operation", ARP_OPCODES), ("arp-hardware-type", "arp htype", ()),
                              ("arp-packet-type", "arp ptype", ())):
        if key in row:
            turned, plain = compared(row, key)
            parts.append(f"{field} {turned}{whole(plain, 0, 65535, words)}")
    for side, field in (("src", "saddr"), ("dst", "daddr")):
        if f"arp-{side}-address" in row:
            turned, plain = compared(row, f"arp-{side}-address")
            parts.append(f"arp {field} ip {turned}{_network(plain, 4)}")
        if f"arp-{side}-mac-address" in row:
            parts.append(masked(row, f"arp-{side}-mac-address", f"arp {field} ether"))
    return parts


def _spanning(row):
    parts = []
    for key, (place, size) in STP.items():
        if key in row:
            turned, plain = compared(row, key)
            parts.append(f"@ll,{place * 8},{size * 8} {turned}{ranged(plain, 0, 256 ** size - 1, STP_WORDS.get(key, ()))}")
    parts += [masked(row, key, f"@ll,{place * 8},48", raw=True) for key, place in (("stp-root-address", 24), ("stp-sender-address", 36))
              if key in row]
    # The bytes mean this only in a spanning tree frame.
    return ["ether daddr 01:80:c2:00:00:00", f"@ll,112,16 {0x4242}", *parts] if parts else []


def chain_id(path, chain):
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,31}", chain):
        raise ValueError("A chain name has up to 32 letters, digits, - and _")
    return path.rsplit("/", 1)[1] + "_" + chain


TARGETS = {"jump": "jump-target", "mark-packet": "new-packet-mark", "set-priority": "new-priority",
           "src-nat": "to-src-mac-address", "dst-nat": "to-dst-mac-address", "arp-reply": "to-arp-reply-mac-address"}
SPARE = {*TARGETS.values(), "passthrough"}


def settle(row, changes=()):
    """Put aside what the action of a rule does not take, and bring back what it takes. changes: what was just given."""
    aside = {key: value for key, value in (row.pop("idle", None) or {}).items() if key not in changes}
    takes = {TARGETS.get(row["action"]), *(("passthrough",) if row["action"] in ("mark-packet", "set-priority") else ())}
    for key in SPARE & row.keys() - takes:
        aside[key] = row.pop(key)
    for key in aside.keys() & takes:
        row.setdefault(key, aside.pop(key))
    aside = {key: aside[key] for key in sorted(aside) if aside[key] not in ("", None)}
    if aside:
        row["idle"] = aside


def lacking(row):
    """What the action of a rule still needs before it can do anything, or None."""
    key = TARGETS.get(row["action"])
    return key if key not in row else None


def broken(row):
    """Whether a rule that is on cannot work."""
    names = [str(row[key]).removeprefix("!") for key in ("in-interface", "out-interface", "in-bridge", "out-bridge") if key in row]
    return not row["disabled"] and bool(lacking(row) or any(rules.GONE.fullmatch(str(row.get(key, ""))) for key in LISTS)
                                        or any(not (Path("/sys/class/net") / item).exists() for item in names))


def check(row):
    """Refuse a rule that names an interface list which is not there."""
    for key in LISTS.keys() & row.keys():
        rules.check({"in-interface-list": row[key]})


def _action(path, row):
    chain, action = row["chain"], row["action"]
    needed = TARGETS.get(action)
    target = needed if action in ("src-nat", "dst-nat") and path == NAT else None
    for key in TARGETS.values():
        if key in row and key != needed:
            raise ValueError(f"{key} does not go with action={action}")
    if action in ("accept", "drop", "return"):
        return [action]
    if action in ("passthrough", "log"):
        return []
    if action == "jump":
        if row["jump-target"] in HOOKS[path]:
            raise ValueError("Jump to a chain of your own")
        return ["jump " + chain_id(path, row["jump-target"])]
    if action in ("set-priority", "mark-packet"):
        change = (f"meta priority set 0:{whole(row['new-priority'], 0, 7):x}" if action == "set-priority" else
                  f"meta mark set meta mark & {rules.ROUTING_MARK:#x} | {rules.mark(row['new-packet-mark']):#x}")
        return [change, *([] if row.get("passthrough", True) else ["accept"])]
    if target:
        source = action == "src-nat"
        if chain in HOOKS[NAT] and chain != ("srcnat" if source else "dstnat"):
            raise ValueError(f"action={action} belongs in the {'srcnat' if source else 'dstnat'} chain")
        address = mac(row[target])
        if source and (int(address[:2], 16) & 1 or address == "00:00:00:00:00:00"):
            raise ValueError("Expected a unicast source MAC address")
        return [f"ether {'saddr' if source else 'daddr'} set {address}", "accept"]
    raise ValueError(f"action={action} is not available on a bridge of OpenROS")


def rule(path, row, stats=(0, 0), members=None):
    """One rule as nft text."""
    chain_id(path, row["chain"])
    parts = [*_where(row, row["chain"], members or {}), *_frame(row), *_arp(row), *_spanning(row)]
    if "limit" in row:
        turned, amount, every, burst, mode = rules.rate(row["limit"])
        if turned or mode != "packet":
            raise ValueError("Expected limit=rate/time,burst in packets")
        parts.append(rules.limiter(amount, every, burst))
    parts.append(f"counter packets {int(stats[0])} bytes {int(stats[1])}")
    if row.get("log") or row["action"] == "log":
        prefix = rules.log_prefix(row.get("log-prefix", ""))
        parts.append(f'log prefix "{prefix + " " if prefix else ""}{row["chain"]}: "')
    parts += _action(path, row)
    parts.append('comment "' + TAG + row[".id"][1:] + '"')
    return " ".join(parts)


def clean(path, item):
    """A rule as it is saved. Raise when nft could not take it."""
    schema = {field.lstrip("*?"): field for field in SCHEMAS[path].split() if not field.startswith("!")}
    if not isinstance(item, dict) or not re.fullmatch(r"\*[0-9A-F]{1,8}", str(item.get(".id", ""))):
        raise ValueError("invalid bridge rule ID")
    idle = item.get("idle", {})
    if item.keys() - schema.keys() - {".id", "idle"} or not isinstance(idle, dict) or idle.keys() - SPARE:
        raise ValueError("unsupported or read-only bridge rule property")
    row = {".id": item[".id"]}
    for key, field in schema.items():
        value = item.get(key)
        if value is None or value == "":
            if "*" in field:
                raise ValueError("missing " + key)
        elif "?" in field:
            row[key] = value if type(value) is bool else rules.yes(str(value).lower())
        else:
            # Earlier versions kept the VLAN ID as a number.
            value = str(value) if type(value) is int else value
            if not isinstance(value, str) or not value.isprintable() or len(value.encode()) > 512:
                raise ValueError("invalid bridge rule property " + key)
            row[key] = value
    row.setdefault("disabled", False)
    settle(row)
    if idle:
        row["idle"] = {**idle, **row.get("idle", {})}
        settle(row)
    for key in ("mac-protocol", "vlan-encap"):
        # A number that has a name is kept as the name, which is what other matchers ask for.
        turned, plain = rules.invert(row.get(key, ""))
        if re.fullmatch("0x[0-9a-fA-F]{1,4}|[0-9]{1,5}", plain):
            number = whole(plain, 0 if key == "mac-protocol" else 1536, 65535)
            row[key] = ("!" if turned else "") + next((word for word, own in PROTOCOLS.items() if own == number), f"{number:#x}")
    if not lacking(row):
        rule(path, row)
    return row


def snapshot():
    """The handle of the table and the counters of its rules by ID."""
    tables = json.loads(command("nft", "-j", "list", "tables", "bridge"))["nftables"]
    if not any(item.get("table", {}).get("name") == TABLE for item in tables):
        return None, {}
    handle, counters, owned = None, {}, False
    for item in json.loads(command("nft", "-j", "list", "table", "bridge", TABLE))["nftables"]:
        if "table" in item:
            handle = rules.count(str(item["table"]["handle"]), 1, (1 << 64) - 1)
        elif "chain" in item:
            owned |= item["chain"]["name"] == MARKER and not item["chain"].get("hook")
        elif "rule" in item:
            found = re.fullmatch(TAG + r"([0-9A-F]{1,8})", item["rule"].get("comment", ""))
            if not found:
                raise ValueError("unmanaged rule in the reserved firewall table")
            for part in item["rule"]["expr"]:
                if isinstance(part.get("counter"), dict):
                    counters["*" + found[1]] = part["counter"]["packets"], part["counter"]["bytes"]
        elif "metainfo" not in item:
            raise ValueError("unmanaged object in the reserved firewall table")
    if not owned or not handle:
        raise ValueError("firewall table is not owned by OpenROS")
    return handle, counters


def script(tables, current=None, counters=None):
    """The nft commands that replace the table. current is the handle of the one there is."""
    lines = [f"delete table bridge handle {current}"] if current else []
    # A rule that lacks a value waits for it.
    found = [(path, row) for path in PATHS for row in tables.get(path, []) if not row["disabled"] and not lacking(row)]
    if found:
        members = groups([row for _, row in found])
        lines += [f"create table bridge {TABLE}", f"add chain bridge {TABLE} {MARKER}"]
        for path, chain in sorted({(path, row[key]) for path, row in found for key in ("chain", "jump-target") if key in row}):
            hook = HOOKS[path].get(chain)
            place = f" {{ type {hook[0]} hook {hook[1]} priority {hook[2]}; policy accept; }}" if hook else ""
            lines.append(f"add chain bridge {TABLE} {chain_id(path, chain)}{place}")
        for path, row in found:
            lines.append(f"add rule bridge {TABLE} {chain_id(path, row['chain'])} "
                         f"{rule(path, row, (counters or {}).get(row['.id'], (0, 0)), members)}")
    return "\n".join(lines) + "\n" if lines else ""


def apply(tables, forget=()):
    """Put these rules in place. Counters go on, but for the rules whose IDs are in forget."""
    current, counters = snapshot()
    text = script(tables, current, {key: value for key, value in counters.items() if key not in forget})
    if text:
        command("nft", "-f", "-", stdin=text)
    if GROUPS.exists() or any(key in row for path in PATHS for row in tables.get(path, []) for key in LISTS):
        atomic(GROUPS, json.dumps(used(tables)))


def used(tables):
    """The members of the interface lists that rules in use name."""
    found = groups([row for path in PATHS for row in tables.get(path, []) if not row["disabled"] and not lacking(row)])
    return {name: sorted(found[name]) for name in sorted(found)}


def moved(tables):
    """Whether an interface list has other members than the rules in the kernel know."""
    return GROUPS.exists() and json.loads(GROUPS.read_text()) != used(tables)


def chains(path, rows):
    """Names of the chains of a menu: those with a hook, and those that rules made."""
    own = {row[key] for row in rows for key in ("chain", "jump-target") if row.get(key)}
    return [*HOOKS[path], *sorted(own - HOOKS[path].keys())]
