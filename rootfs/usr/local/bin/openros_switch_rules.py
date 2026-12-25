# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Software bridge classification and exclusive tc flower VLAN translations."""
import json
from pathlib import Path
import re
import subprocess

import openros_network as net
import openros_provider as provider
import openros_switch_chip as chip
import openros_switch_dcb as dcb
import openros_switching as switching
import openros_storage as storage

BASE = chip.BASE + "/"
POLICE = BASE + "acl/policer"
FDB = BASE + "fdb/reserved-fdb"
GROUP = BASE + "qos/qos-groups"
DSCP = BASE + "qos/qos-dscp-map"
COLORS = BASE + "qos/policer-qos-map"
PFC = BASE + "qos/priority-flow-control"
EG_TAG, IN, OUT, PAIR, MAC, PROTO = (BASE + "vlan/" + p for p in
    ("eg-vlan-tag", "in-vlan-tran", "eg-vlan-tran", "1-1-vlan-switching", "mac-based-vlan", "protocol-based-vlan"))
TC = (IN, OUT, PAIR, MAC, PROTO)
SINGLE = set()
CLEARS = {GROUP, DSCP, COLORS, FDB, POLICE, *TC}
STATS = " !packets !bytes !counter-status"
RULE = "*+ports #order ?disabled ?hw-offload comment" + STATS + " !drops !in-hardware"
TRANSLATE = (RULE + " action protocol #customer-vid #service-vid #new-customer-vid #new-service-vid "
             "#customer-pcp #service-pcp #new-customer-pcp #new-service-pcp ?pcp-propagation")
PUSH = RULE + " #new-customer-vid #new-service-vid #new-customer-pcp #new-service-pcp"
SHARED = "*+switch *+ports ?disabled comment"
SCHEMAS = {
    GROUP: ("add set remove", "*name #dscp ?change-dscp #priority #pcp ?change-pcp #dei ?change-dei comment !references" + STATS),
    DSCP: (provider.EDIT, SHARED + " *#original-dscp #new-dscp qos-group #priority #pcp #dei" + STATS),
    COLORS: (provider.EDIT, "*name #dscp-for-yellow #dscp-for-red #priority-for-yellow #priority-for-red "
             "#pcp-for-yellow #pcp-for-red #dei-for-yellow #dei-for-red ?disabled comment !references" + STATS),
    FDB: (provider.EDIT, SHARED + " *mac-address *action qos-group ?bypass-ingress-port-policing" + STATS),
    POLICE: (provider.EDIT, SHARED + " *name *#yellow-rate #yellow-burst *#red-rate #red-burst "
             "yellow-action red-action color-map meter-unit ?color-awareness #new-dscp-for-yellow #new-dscp-for-red "
             "#new-pcp-for-yellow #new-pcp-for-red #new-dei-for-yellow #new-dei-for-red "
             "!green-counter !yellow-counter !red-counter !green-bytes !yellow-bytes !red-bytes" + STATS),
    PFC: (provider.EDIT, "*+interface *+switch-id *+port-id name *traffic-class ?rx ?tx ?disabled comment "
          "!state !pfc-cap !actual-prio-pfc !pfc-requests !pfc-indications !tx-pause-frames !rx-pause-frames !active-classes"),
    EG_TAG: (provider.EDIT, "*+switch *+#vlan-id *tagged-ports ?disabled !current-tagged !missing-ports !unexpected-ports "
             "!untagged-ports !?mixed comment"),
    IN: (provider.EDIT, TRANSLATE),
    OUT: (provider.EDIT, TRANSLATE),
    PAIR: (provider.EDIT, "*+dst-port *#customer-vid *#service-vid #customer-pcp #service-pcp service-protocol #order ?disabled ?hw-offload comment"
           + STATS + " !drops !in-hardware"),
    MAC: (provider.EDIT, PUSH + " *src-mac-address protocol"),
    PROTO: (provider.EDIT, PUSH + " *protocol frame-type set-service-vid-for set-customer-vid-for set-qos-for qos-group"),
}
HINTS = {
    GROUP: "Set IP DSCP, skb priority and outer VLAN PCP/DEI independently. VLAN edits require an existing tag at the bridge forward hook. Changes affect all referring rules.",
    DSCP: "Match the original IPv4 or IPv6 DSCP on ingress bridge ports. Use explicit rewrites or one QoS group. A tag-only rewrite matches single-tagged 802.1Q IP frames.",
    COLORS: "Set IP DSCP, skb priority or outer tag PCP and DEI by color. Use a remark action on a bridge policer.",
    POLICE: "Use KiB/s with KiB bursts or pps with packet bursts. Red is measured first. Use forward, drop, or remark with a map or direct values. Color awareness uses distinct DSCPs.",
    FDB: "Destination MAC on bridge-forwarded frames. Forward can apply a QoS group. Bypass covers OpenROS software ingress port policing only. VLAN filters, isolation, ACLs and firewall rules still apply.",
    PFC: "Local DCB pause priorities (0-7 separated by commas). RX and TX must agree. Both off explicitly clears the pause map while active. Disable restores the previous driver settings.",
    EG_TAG: "Change tagged membership on a managed bridge. For mixed rows only tagged-ports can change here. Use Bridge VLANs to edit untagged membership, disable or remove a mixed row.",
    PAIR: "Ingress customer VID becomes service VID, egress reverses it. Use service-protocol=802.1ad for service tags, or 802.1Q. Normal bridge forwarding applies.",
    MAC: "Classify untagged frames by source MAC and optional EtherType. Omit protocol for IPv4, IPv6 and ARP. Customer VID 4095 drops the matching frame.",
    PROTO: "Ethernet II on access ports. Select ip, ipv6, arp or a numeric EtherType. For VLAN and QoS assignments choose untagged, untagged-or-priority-tagged, all (including one customer tag), or none. Customer VID 4095 drops.",
}
for _key in TC:
    HINTS[_key] = HINTS.get(_key, "Replace either or both VIDs on QinQ, push a service tag, or pop. Propagate customer PCP to a service tag on push/replace, service PCP to customer on pop. Rebuilding an outer tag clears its DEI.") + (
        " Uses an exclusive tc hook. Disable before editing. Hardware mode requires driver acceptance with skip_sw.")
DEFAULTS = {
    GROUP: {}, FDB: {"disabled": True}, DSCP: {"disabled": True}, COLORS: {"disabled": True},
    POLICE: {"disabled": True, "yellow-burst": 64, "red-burst": 128, "yellow-action": "pass", "red-action": "drop"},
    **{k: {"disabled": True, "hw-offload": False, "order": 100} for k in TC},
}
RUN = Path("/run/openros-vlan-actions")
TABLE = "openros_bridge_policy"


def _ports(r):
    return chip._ports(r.get("ports") or r.get("dst-port", ""))


REMARK = ("mark", "remark")


def _mark(r):
    values = []
    for field, maximum in (("dscp", 63), ("priority", 7), ("pcp", 7), ("dei", 1)):
        if field in r:
            net.number(r[field], 0, maximum)
            if r.get("change-" + field, True):
                values.append(field)
        elif r.get("change-" + field):
            raise ValueError("Supply the " + field.upper() + " value to write")
    if not values:
        raise ValueError("Supply a DSCP, priority, PCP or DEI value to write")
    return {k: r[k] for k in values}


def _color(row, color, prefix=""):
    return {field: row[prefix + field + "-for-" + color] for field in ("dscp", "priority", "pcp", "dei")
            if prefix + field + "-for-" + color in row}


def _direct(row):
    return {field: row[src] for field, src in (("dscp", "new-dscp"), ("priority", "priority"),
                                               ("pcp", "pcp"), ("dei", "dei")) if src in row}


ETYPES = {"ip": "ip", "ipv6": "ipv6", "arp": "arp", "2048": "ip", "34525": "ipv6", "2054": "arp",
          "0x0800": "ip", "0x86dd": "ipv6", "0x0806": "arp"}


def _etype(value):
    token = value.lower()
    if token in ETYPES:
        return ETYPES[token]
    if not re.fullmatch(r"(?:0x[a-f0-9]{1,4}|[0-9]{1,5})", token):
        raise ValueError("Use ip, ipv6, arp, or a numeric Ethernet II protocol")
    number = int(token, 16 if token.startswith("0x") else 10)
    if not 1536 <= number <= 65535 or number in (0x8100, 0x88a8):
        raise ValueError("Use a non-VLAN Ethernet II protocol")
    return ETYPES.get(str(number), f"{number:04x}")


def _resolve(path, r, groups):
    if path == PROTO and "qos-group" in r:
        if r["qos-group"] not in groups:
            raise ValueError("Unknown QoS group or group still used by a protocol VLAN")
        return {**r, "_qos": groups[r["qos-group"]]}
    return r


def _assignment(r, kind, tagged):
    if kind == "qos":
        key, prop = "set-qos-for", "qos-group"
    else:
        key, prop = "set-" + kind + "-vid-for", "new-" + kind + "-vid"
    mode = r.get(key, "untagged" if prop in r else "none")
    if mode not in ("none", "untagged", "untagged-or-priority-tagged", "all") or (mode != "none") != (prop in r):
        raise ValueError("Select a matching " + key + " scope and assignment")
    return mode == "all" or mode == "untagged-or-priority-tagged" and tagged != "tagged" or (
        mode == "untagged" and tagged == "untagged")


def _validate_vlan(path, r):
    if "protocol" in r:
        _etype(r["protocol"])
    if path == PAIR:
        if r.get("service-protocol", "802.1Q") not in ("802.1Q", "802.1ad"):
            raise ValueError("Choose service-protocol=802.1Q or 802.1ad")
        if ("customer-pcp" in r) != ("service-pcp" in r):
            raise ValueError("Use both PCPs for reversible priority translation")
        return
    if path in (MAC, PROTO):
        if not r.keys() & {"new-customer-vid", "new-service-vid", "_qos"}:
            raise ValueError("Choose a customer or service tag, or assign a protocol QoS group")
        if r.get("new-customer-vid") == 4095 and r.keys() & {"new-service-vid", "new-customer-pcp", "_qos"}:
            raise ValueError("Customer VID 4095 drops the frame and cannot be combined with other actions")
        if r.get("frame-type", "ethernet-ii") not in ("ethernet-ii", "ethernet"):
            raise ValueError("This filter classifies Ethernet II frames")
        if path == PROTO:
            for _ in _classification(path, r):
                pass
        return
    action = r.get("action", "replace")
    service = "service-vid" in r
    if not service and "customer-vid" not in r:
        raise ValueError("Match a VLAN ID before translation")
    targets = r.keys() & {"new-customer-vid", "new-service-vid"}
    double = service and "customer-vid" in r
    if r.get("pcp-propagation"):
        target = "customer" if action == "pop" else "service"
        if "new-" + target + "-pcp" in r or action != "push" and not double:
            raise ValueError("PCP propagation needs two VLANs and no priority override on the receiving tag")
    if action == "replace":
        if not targets or any(field[4:] not in r for field in targets):
            raise ValueError("Each replacement VID needs a matching VID on the original frame")
    elif action == "push":
        if service or targets != {"new-service-vid"}:
            raise ValueError("Push one service tag over a matched customer VID")
    elif action != "pop" or targets and not (double and targets == {"new-customer-vid"}):
        raise ValueError("Pop removes the outer tag and can translate a matched inner VID")


def _validate(tables):
    groups = {r["name"]: _mark(r) for r in tables[GROUP]}
    colors = {r["name"]: r for r in tables[COLORS]}
    ids, slots, used = set(), set(), set()
    for path, rows in tables.items():
        if len(rows) > 128:
            raise ValueError("At most 128 records per switch policy table")
        for r in rows:
            if r[".id"] in ids:
                raise ValueError("Duplicate switch policy ID")
            ids.add(r[".id"])
            if path == GROUP:
                continue
            if path == COLORS:
                for color in ("yellow", "red"):
                    _mark(_color(r, color))
                continue
            ports = _ports(r)
            if not 1 <= len(ports) <= 16:
                raise ValueError("Use one to sixteen switch ports")
            if path in TC:
                r = _resolve(path, r, groups)
                net.number(r["order"], 1, 4000)
                for key in ("customer-vid", "service-vid", "new-customer-vid", "new-service-vid"):
                    if key in r:
                        net.number(r[key], 1, 4095 if path in (MAC, PROTO) and key == "new-customer-vid" else 4094)
                    priority = key.replace("-vid", "-pcp")
                    if priority in r:
                        if key not in r:
                            raise ValueError("A VLAN priority requires a corresponding VID")
                        net.number(r[priority], 0, 7)
                if path == MAC:
                    chip._mac(r["src-mac-address"])
                _validate_vlan(path, r)
                if not r["disabled"]:
                    for dev, hook, pref, _, _ in _actions(path, r):
                        key = (dev, hook, pref)
                        if key in slots:
                            raise ValueError("Choose distinct rule orders for each active hook")
                        slots.add(key)
                continue
            net.name(r["switch"])
            if path == FDB:
                chip._mac(r["mac-address"])
                if (r["action"] not in ("count", "drop", "mark", "forward")
                        or r["action"] == "mark" and not r.get("qos-group")
                        or r["action"] in ("count", "drop") and r.get("qos-group")):
                    raise ValueError("Choose count, drop, mark with a QoS group or forward with an optional group")
                if r.get("bypass-ingress-port-policing") and r["action"] != "forward":
                    raise ValueError("Only a forward record can bypass the local bridge policer")
            if path in (DSCP, FDB) and r.get("qos-group") and r["qos-group"] not in groups:
                raise ValueError("Unknown QoS group or group still in use")
            if path == DSCP:
                net.number(r["original-dscp"], 0, 63)
                if bool(r.get("qos-group")) == bool(_direct(r)):
                    raise ValueError("Choose either a QoS group or a direct rewrite")
                if not r.get("qos-group"):
                    _mark(_direct(r))
            if path == POLICE:
                if r.get("meter-unit", "KiB/s") not in ("KiB/s", "pps"):
                    raise ValueError("Use KiB/s or pps")
                for key in ("rate", "burst"):
                    lower = net.number(r["yellow-" + key], 1, 10000000)
                    net.number(r["red-" + key], lower, 10000000)
                for key in ("red-action", "yellow-action"):
                    if r[key] not in ("pass", "forward", "drop", *REMARK):
                        raise ValueError("Choose forward, drop or remark")
                name = r.get("color-map")
                if name and name not in colors:
                    raise ValueError("Unknown policer map")
                if name and colors[name]["disabled"] and not r["disabled"] and (
                        r.get("color-awareness") or any(r[c+"-action"] in REMARK for c in ("red", "yellow"))):
                    raise ValueError("Enable the selected color map")
                if r.get("color-awareness"):
                    if not name or colors[name].get("dscp-for-red") is None or colors[name].get("dscp-for-yellow") is None or (
                            colors[name]["dscp-for-red"] == colors[name]["dscp-for-yellow"]):
                        raise ValueError("Color awareness requires a map with distinct yellow and red DSCPs")
                for color in ("red", "yellow"):
                    direct = _color(r, color, "new-")
                    if direct:
                        _mark(direct)
                        if name or r[color + "-action"] not in REMARK:
                            raise ValueError("Direct rewrites require remark without a color map")
                    if r[color + "-action"] in REMARK and not direct and not name:
                        raise ValueError("Choose a color map or direct values for remarking")
            if not r["disabled"]:
                for dev in ports:
                    key = path, dev, r["mac-address"].lower() if path == FDB else r.get("original-dscp")
                    if key in used:
                        raise ValueError("Overlapping policy on this port")
                    used.add(key)


DB = provider.Database("switch-rules", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _tag(operation, kind, vid, pcp=None, control="pass"):
    action = ["action", "vlan", operation]
    if operation != "pop":
        action += ["protocol", "802.1ad" if kind == "service" else "802.1Q", "id", str(vid)]
        if pcp is not None:
            action += ["priority", str(pcp)]
    return action + [control]


def _classification(path, r):
    """Compile access-port Ethernet II rules in most-specific order."""
    protocols = (_etype(r["protocol"]),) if "protocol" in r else ("ip", "ipv6", "arp")
    for proto in protocols:
        for category in ("untagged", "priority", "tagged"):
            if path == MAC and category != "untagged":
                continue
            customer, service, qos = (_assignment(r, field, category) for field in ("customer", "service", "qos"))
            if not (customer or service or qos):
                continue
            mode = r["_qos"] if qos else {}
            if "dei" in mode:
                raise ValueError("tc VLAN actions cannot assign DEI. Use the bridge DSCP or FDB table")
            if "pcp" in mode and (not (customer or service) or "new-" + (
                    "service" if service else "customer") + "-pcp" in r):
                raise ValueError("A group PCP requires an assigned VLAN tag without a conflicting PCP override")
            tagged = category != "untagged"
            match = ["num_of_vlans", "1" if tagged else "0"]
            if path == MAC:
                match += ["src_mac", r["src-mac-address"]]
            if tagged:
                match += ["vlan_ethtype", proto]
            if category == "priority":
                match += ["vlan_id", "0"]
            protocol = "802.1Q" if tagged else proto
            if customer and r["new-customer-vid"] == 4095:
                yield protocol, match + ["action", "drop"]
                continue
            actions = []
            if "dscp" in mode:
                if proto not in ("ip", "ipv6"):
                    raise ValueError("A group DSCP requires an IPv4 or IPv6 classifier")
                header = ["ip", "dsfield"] if proto == "ip" else ["ip6", "traffic_class"]
                actions += ["action", "pedit", "ex", "munge", *header, "set", str(mode["dscp"] << 2),
                            "retain", "0xfc", "pipe"]
                if proto == "ip":
                    actions += ["action", "csum", "ip4h", "pipe"]
            if "priority" in mode:
                actions += ["action", "skbedit", "priority", "0:" + str(mode["priority"]), "pipe"]
            if customer:
                pcp = r.get("new-customer-pcp") if service else mode.get("pcp", r.get("new-customer-pcp"))
                actions += _tag("modify" if tagged else "push", "customer", r["new-customer-vid"], pcp, "pipe")
            if service:
                actions += _tag("push", "service", r["new-service-vid"], mode.get("pcp", r.get("new-service-pcp")), "pipe")
            actions[-1] = "pass"
            yield protocol, match + actions


def _translations(r, source, double):
    """When tc must rebuild a tag, expand unknown incoming PCP into eight exact matches."""
    operation = r.get("action", "replace")
    copy = r.get("pcp-propagation")
    rebuild = operation == "replace" and double and "new-customer-vid" in r
    inherit = ("service" if operation == "pop" else "customer") if copy else None
    if rebuild and not copy and "new-service-pcp" not in r:
        inherit = "service"
    variants = [None] if not inherit else [r[inherit + "-pcp"]] if inherit + "-pcp" in r else range(8)
    for value in variants:
        extra = []
        if inherit and inherit + "-pcp" not in r:
            extra = ["cvlan_prio" if double and inherit == "customer" else "vlan_prio", str(value)]
        if rebuild:
            actions = _tag("pop", None, None, control="pipe")
            actions += _tag("modify", "customer", r["new-customer-vid"], r.get("new-customer-pcp"), "pipe")
            actions += _tag("push", "service", r.get("new-service-vid", r["service-vid"]), r.get("new-service-pcp", value))
        elif operation == "pop" and (copy or "new-customer-vid" in r):
            actions = _tag("pop", None, None, control="pipe")
            actions += _tag("modify", "customer", r.get("new-customer-vid", r["customer-vid"]),
                            r.get("new-customer-pcp", value))
        else:
            target = "service" if operation == "push" else source
            actions = _tag("modify" if operation == "replace" else operation, target,
                           r.get("new-" + target + "-vid"), r.get("new-" + target + "-pcp", value))
        yield extra + actions


def _actions(path, r):
    for dev in _ports(r):
        first = 20000 + r["order"] * 10
        flag = "skip_sw" if r["hw-offload"] else "skip_hw"
        if path in (MAC, PROTO):
            for i, (proto, args) in enumerate(_classification(path, r)):
                yield dev, "ingress", first + i, proto, ["flower", flag, *args]
            continue
        if path == PAIR:
            for hook, source, target in (("ingress", "customer", "service"), ("egress", "service", "customer")):
                match = ["flower", flag, "num_of_vlans", "1", "vlan_id", str(r[source + "-vid"])]
                if source + "-pcp" in r:
                    match += ["vlan_prio", str(r[source + "-pcp"])]
                ad = r.get("service-protocol") == "802.1ad"
                protocol = "802.1ad" if ad and source == "service" else "802.1Q"
                yield dev, hook, first, protocol, match + _tag(
                    "modify", target if ad else "customer", r[target + "-vid"], r.get(target + "-pcp"))
            continue
        source = "service" if "service-vid" in r else "customer"
        proto = "802.1ad" if source == "service" else "802.1Q"
        match = ["flower", flag, "vlan_id", str(r[source + "-vid"])]
        if source + "-pcp" in r:
            match += ["vlan_prio", str(r[source + "-pcp"])]
        inner = source == "service" and "customer-vid" in r
        if inner:
            match += ["num_of_vlans", "2", "vlan_ethtype", "802.1Q", "cvlan_id", str(r["customer-vid"])]
            if "customer-pcp" in r:
                match += ["cvlan_prio", str(r["customer-pcp"])]
        elif source == "customer":
            match += ["num_of_vlans", "1"]
        if "protocol" in r:
            match += ["cvlan_ethtype" if inner else "vlan_ethtype", _etype(r["protocol"])]
        for i, actions in enumerate(_translations(r, source, inner)):
            yield dev, "ingress" if path == IN else "egress", first + i, proto, match + actions


def _filters(dev, hook):
    data = json.loads(net.command("tc", "-j", "filter", "show", "dev", dev, hook) or "[]")
    return [r for r in data if r.get("options")]


def _fingerprint(items):
    # Skip driver counters and timestamps but retain filter handles, selectors and action parameters.
    def keep(obj):
        if isinstance(obj, list):
            return [keep(v) for v in obj]
        if isinstance(obj, dict):
            return {k: keep(v) for k, v in obj.items() if k not in (
                "stats", "installed", "used", "firstused", "lastused", "in_hw_count", "ref", "bind")}
        return obj
    return keep(items)


def _program(action, add):
    dev, hook, pref, proto, args = action
    marker = RUN / f"{dev}-{hook}.json"
    if add:
        qdiscs = json.loads(net.command("tc", "-j", "qdisc", "show", "dev", dev) or "[]")
        if not any(r.get("kind") == "clsact" for r in qdiscs):
            net.command("tc", "qdisc", "add", "dev", dev, "clsact")
    before = _filters(dev, hook)
    state = json.loads(marker.read_text()) if marker.exists() else []
    if _fingerprint(before) != state:
        raise ValueError("Selected hook is occupied or changed outside OpenROS")
    found = [r for r in before if int(r.get("pref", -1)) == pref]
    if len(found) != (0 if add else 1):
        raise ValueError("VLAN rule ownership conflict")
    prefix = ["dev", dev, hook, "pref", str(pref), "protocol", proto]
    net.command("tc", "filter", "add" if add else "del", *prefix, *(args if add else []))
    try:
        after = _filters(dev, hook)
        matched = [r for r in after if int(r.get("pref", -1)) == pref]
        if len(matched) != int(add):
            raise ValueError("Driver did not apply the requested VLAN filter")
        if after:
            net.atomic(marker, json.dumps(_fingerprint(after)))
        else:
            marker.unlink(missing_ok=True)
    except Exception:
        net.command("tc", "filter", "del" if add else "add", *prefix, *([] if add else args))
        current = _filters(dev, hook)
        net.atomic(marker, json.dumps(_fingerprint(current)))
        raise


def _tci(values):
    # For an accelerated VLAN the kernel needs the complete 16-bit TCI store.
    # Always preserve VID, plus each priority bit not being assigned.
    mask, bits = 0xffff, 0
    if "pcp" in values:
        mask &= 0x1fff
        bits |= values["pcp"] << 13
    if "dei" in values:
        mask &= 0xefff
        bits |= values["dei"] << 12
    if mask == 0xffff:
        return ""
    return f"@ll,112,16 set (@ll,112,16 & 0x{mask:04x}) | 0x{bits:04x}"


def _ip_headers():
    for family in ("ip", "ip6"):
        yield "ether type " + family, family, False
        yield "vlan type " + family, family, True


def _mark_actions(values):
    if "priority" in values:
        yield f'meta priority set 0:{values["priority"]}'
    if "dscp" in values:
        for header, family, _ in _ip_headers():
            yield f"{header} {family} dscp set {values['dscp']}"
    rewrite = _tci(values)
    if rewrite:
        yield "ether type { 0x8100, 0x88a8 } " + rewrite


def _compile(tables):
    groups = {r["name"]: _mark(r) for r in tables[GROUP]}
    colors = {r["name"]: r for r in tables[COLORS]}
    table = "bridge " + TABLE
    lines = [f"destroy table {table}"]
    active = [(path, r) for path in (POLICE, FDB, DSCP) for r in tables[path] if not r["disabled"]]
    if not active:
        return lines
    lines += [f"add table {table}", f"add chain {table} inbound {{ type filter hook forward priority -75; policy accept; }}"]
    for path, r in active:
        match = f'meta ibrname "{r["switch"]}" iifname {chip._names(r["ports"])}'
        key = r[".id"][1:]
        if path == FDB:
            match += " ether daddr " + r["mac-address"]
            counter = "fdb_" + key
            lines.append(f"add counter {table} {counter}")
            suffix = " drop" if r["action"] == "drop" else ""
            lines.append(f'add rule {table} inbound {match} counter name "{counter}"{suffix}')
            if r.get("qos-group"):
                for action in _mark_actions(groups[r["qos-group"]]):
                    lines.append(f"add rule {table} inbound {match} {action}")
        elif path == DSCP:
            values = groups.get(r.get("qos-group")) or _direct(r)
            counter = "dscp_" + key
            lines.append(f"add counter {table} {counter}")
            rewrite = _tci(values)
            for header, family, tagged in _ip_headers():
                changes = []
                if "dscp" in values:
                    changes.append(f"{family} dscp set {values['dscp']}")
                if "priority" in values:
                    changes.append(f"meta priority set 0:{values['priority']}")
                if tagged and rewrite:
                    changes.append(rewrite)
                if not changes:
                    continue
                lines.append(f'add rule {table} inbound {match} {header} {family} dscp {r["original-dscp"]} counter name "{counter}" '
                             + " ".join(changes) + " return")
        else:
            bucket = "meter_" + key
            lines += [f"add chain {table} {bucket}", f"add rule {table} inbound {match} jump {bucket}"]
            lines += [f"add chain {table} hit_{color}_{key}" for color in ("red", "yellow")]
            color_map = colors.get(r.get("color-map"), {})
            for color in ("red", "yellow", "green"):
                name = color + "_" + key
                lines.append(f"add counter {table} {name}")
                rule = f"add rule {table} {bucket}"
                if color == "green":
                    lines.append(f'{rule} counter name "{name}"')
                    continue
                if r.get("color-awareness"):
                    for header, family, _ in _ip_headers():
                        lines.append(f'{rule} {header} {family} dscp {color_map["dscp-for-" + color]} goto hit_{name}')
                rate, burst = r[color+"-rate"], r[color+"-burst"]
                limit = (f"{rate}/second burst {burst} packets" if r.get("meter-unit") == "pps"
                         else f"{rate} kbytes/second burst {burst} kbytes")
                lines.append(f"{rule} limit rate over {limit} goto hit_{name}")
            for color in ("red", "yellow"):
                name = color + "_" + key
                lines.append(f'add rule {table} hit_{name} counter name "{name}"')
                action = r[color + "-action"]
                if action in REMARK:
                    values = _color(color_map, color) if color_map else _color(r, color, "new-")
                    for marking in _mark_actions(values):
                        lines.append(f"add rule {table} hit_{name} {marking}")
                elif action == "drop":
                    lines.append(f"add rule {table} hit_{name} drop")
    return lines


def _applied(tables):
    groups = {r["name"]: _mark(r) for r in tables[GROUP]}
    return {row[".id"]: (path, _resolve(path, row, groups)) for path in TC
            for row in tables[path] if not row["disabled"]}


def ingress_exemptions(tables):
    return [(r["switch"], r["ports"], r["mac-address"]) for r in tables[FDB]
            if not r["disabled"] and r["action"] == "forward" and r.get("bypass-ingress-port-policing")]


def _apply(tables, old):
    cfg = net.load()
    for path, rows in tables.items():
        for row in rows:
            if path not in (GROUP, COLORS):
                ports = _ports(row)
                owner = row.get("switch") or cfg["ports"].get(ports[0])
                if (cfg["links"].get(owner, {}).get("kind") != "bridge"
                        or any(cfg["ports"].get(p) != owner for p in ports)):
                    raise ValueError("Use member ports of one managed software bridge")
    before, after = (_applied(old) if old else {}), _applied(tables)
    if any(before[k] != after[k] for k in before.keys() & after.keys()):
        raise ValueError("Disable an active VLAN transformation before changing it")
    undo = []
    try:
        for active, other, add in ((before, after, False), (after, before, True)):
            for key in sorted(active.keys() - other.keys()):
                for rule in _actions(*active[key]):
                    _program(rule, add)
                    undo.append((rule, not add))
        if not old or any(old[k] != tables[k] for k in (FDB, DSCP, GROUP, POLICE, COLORS)):
            commands = _compile(tables)
            # Both writers hold the network lock. Update the forwarding rule
            # and the corresponding ingress exception in one nft transaction.
            if old and ingress_exemptions(tables) != ingress_exemptions(old) and chip.DB.path.exists():
                switch = chip.DB.load()
                chip._bindings(switch)
                commands += chip._commands(switch, ingress_exemptions(tables))
            net.command("nft", "-f", "-", stdin="\n".join(commands) + "\n")
    except Exception:
        errors = []
        for rule, add in reversed(undo):
            try:
                _program(rule, add)
            except Exception as exc:
                errors.append(exc)
        if errors:
            raise ValueError("VLAN rollback incomplete. Inspect the affected port filters") from errors[0]
        raise


def check_detach(devices):
    if DB.path.exists():
        for rows in DB.load().values():
            for r in rows:
                if r.get("switch") in devices or set(_ports(r)).intersection(devices):
                    raise ValueError("Remove dependent bridge classification or VLAN rules first")


def _pause_rows():
    return [r for r in dcb.read(dcb.BASE) if r.get("prio-pfc") and not any(r.get(k) for k in dcb.ETS)]


def _tagged():
    from openros_sections import read as view
    return [r for r in view(switching.VLANS) if (r.get("tagged") or r.get("untagged")) and not r.get("dynamic")]


def _kernel_counts():
    raw = json.loads(net.command("nft", "-j", "list", "table", "bridge", TABLE))
    result = {}
    for item in raw.get("nftables", []):
        counter = item.get("counter")
        if not counter or counter.get("table") != TABLE or counter.get("family") != "bridge":
            continue
        result[counter["name"]] = {f: net.number(counter[f], 0, 2**64-1) for f in ("packets", "bytes")}
    return result


def _account(path, rows, tables):
    if path not in (POLICE, DSCP, FDB, GROUP, COLORS):
        return rows
    references = {}
    for source in (POLICE, DSCP, FDB, PROTO):
        for r in tables[source]:
            if source == POLICE:
                name = r.get("color-map")
                if not r.get("color-awareness") and all(r[c + "-action"] not in REMARK for c in ("red", "yellow")):
                    continue
            else:
                name = r.get("qos-group")
            if name:
                references.setdefault((COLORS if source == POLICE else GROUP, name), []).append((source, r))
    try:
        counters = _kernel_counts() if any(not r["disabled"] for p in (POLICE, DSCP, FDB) for r in tables[p]) else {}
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        counters = {}
    if path == GROUP:
        classified = [r.copy() for r in tables[PROTO] if r.get("qos-group") and not r["disabled"]]
        for rule in _vlan_counts(PROTO, classified, tables):
            if rule.get("counter-status") == "live":
                counters["proto_" + rule[".id"][1:]] = rule
    for row in rows:
        if path == POLICE:
            row.setdefault("meter-unit", "KiB/s")
        if path in (GROUP, COLORS):
            sources = references.get((path, row["name"]), [])
            row["references"] = len(sources)
        else:
            sources = [(path, row)]
        names = []
        for source, rule in sources:
            if rule["disabled"]:
                continue
            if source == POLICE:
                colors = ("red", "yellow", "green") if path == POLICE else (
                    c for c in ("red", "yellow") if rule.get("color-awareness") or rule[c + "-action"] in REMARK)
                for color in colors:
                    name = color + "_" + rule[".id"][1:]
                    names.append(name)
                    if path == POLICE and name in counters:
                        row[color + "-counter"] = counters[name]["packets"]
                        row[color + "-bytes"] = counters[name]["bytes"]
            elif source == PROTO:
                names.append("proto_" + rule[".id"][1:])
            else:
                names.append(("fdb_" if source == FDB else "dscp_") + rule[".id"][1:])
        if not names:
            row["counter-status"] = "disabled" if row.get("disabled") else "unused"
        elif all(n in counters for n in names):
            row["counter-status"] = "live"
            for field in ("packets", "bytes"):
                row[field] = sum(counters[n][field] for n in names)
        else:
            row["counter-status"] = "unavailable"
    return rows


def _hook_stats(dev, hook):
    marker = RUN / f"{dev}-{hook}.json"
    owned = json.loads(storage._read(marker))
    current = _filters(dev, hook)
    if _fingerprint(current) != owned:
        raise ValueError("The filter hook changed outside OpenROS")
    stats = json.loads(net.command("tc", "-j", "-s", "filter", "show", "dev", dev, hook) or "[]")
    result = {}
    for rule in stats:
        options = rule.get("options", {})
        if not options or rule.get("kind") != "flower":
            continue
        pref = int(rule["pref"])
        matched = [entry for entry in current if entry.get("pref") == rule["pref"]
                   and entry.get("options", {}).get("handle") == options.get("handle")]
        if len(matched) != 1 or pref in result:
            raise ValueError("Ambiguous live filter handle")
        actions = options.get("actions", [])
        if not actions:
            continue
        # Two consecutive pushes account for the same frame. Count only the
        # first action so QinQ tagging does not double-count packets or bytes.
        values = actions[0].get("stats", {})
        if not {"packets", "bytes"} <= values.keys():
            continue
        result[pref] = {key: net.number(values[key], 0, 2**64-1)
                        for key in ("packets", "bytes", "drops") if key in values}
        if "in_hw" in options or "not_in_hw" in options:
            result[pref]["offloaded"] = bool(options.get("in_hw")) and not options.get("not_in_hw")
    return result


def _vlan_counts(path, rows, tables):
    hooks = {}
    groups = {r["name"]: _mark(r) for r in tables[GROUP]}
    for row in rows:
        if row["disabled"]:
            row["counter-status"] = "disabled"
            continue
        found = []
        for dev, hook, pref, _, _ in _actions(path, _resolve(path, row, groups)):
            key = dev, hook
            if key not in hooks:
                if len(hooks) >= 64:
                    row["counter-status"] = "hook read limit"
                    break
                try:
                    hooks[key] = _hook_stats(dev, hook)
                except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
                    hooks[key] = {}
            if pref not in hooks[key]:
                row["counter-status"] = "unavailable or changed"
                break
            found.append(hooks[key][pref])
        else:
            if found:
                row["counter-status"] = "live"
                for key in ("packets", "bytes", "drops"):
                    if all(key in item for item in found):
                        row[key] = sum(item[key] for item in found)
                if all("offloaded" in item for item in found):
                    row["in-hardware"] = f"{sum(item['offloaded'] for item in found)}/{len(found)}"
    return rows


def read(path):
    if path == PFC:
        result = []
        for r in _pause_rows():
            enabled = [str(i) for i, v in enumerate(dcb._values("prio-pfc", r["prio-pfc"])) if v == "on"]
            pause = bool(enabled) and r.get("pause", True)
            row = {**r, "traffic-class": ",".join(enabled), "tx": pause, "rx": pause}
            if r.get("actual-prio-pfc"):
                row["active-classes"] = ",".join(str(i) for i, v in enumerate(
                    dcb._values("prio-pfc", r["actual-prio-pfc"])) if v == "on")
            for source, target in (("pfc-requests", "tx-pause-frames"), ("pfc-indications", "rx-pause-frames")):
                entries = r.get(source, "").split(",")
                if len(entries) == 8 and all(v.isdecimal() for v in entries):
                    row[target] = sum(int(entries[int(i)]) for i in enabled)
            result.append(row)
        return result
    if path == EG_TAG:
        result = []
        for row in _tagged():
            live = set(filter(None, row.get("current-tagged", "").split(",")))
            wanted = {dev for dev, mode in switching._ports(row).items() if mode == "tagged" and not row.get("disabled")}
            result.append({**row, "switch": row["bridge"], "vlan-id": row["vlan-ids"], "tagged-ports": row.get("tagged", ""),
                           "untagged-ports": row.get("untagged", ""), "mixed": bool(row.get("untagged")),
                           "missing-ports": ",".join(sorted(wanted - live)), "unexpected-ports": ",".join(sorted(live - wanted))})
        return result
    with provider.locked(DB.name):
        tables = DB.load()
        rows = [DB.public(path, row) for row in tables[path]]
    return _vlan_counts(path, rows, tables) if path in TC else _account(path, rows, tables)


def change(path, verb, attrs):
    if path == EG_TAG:
        from openros_sections import _change
        if verb != "add":
            chosen = next((r for r in _tagged() if r[".id"] == attrs.get(".id")), None)
            if not chosen:
                raise ValueError("Select a managed bridge VLAN")
            if chosen.get("untagged") and (verb != "set" or set(attrs) != {".id", "tagged-ports"}):
                raise ValueError("Only tagged-ports may be edited here on a VLAN with untagged members")
        keys = {"switch": "bridge", "vlan-id": "vlan-ids", "tagged-ports": "tagged"}
        if verb in ("add", "set") and "tagged-ports" in attrs and not attrs["tagged-ports"]:
            raise ValueError("Use at least one tagged port or remove the VLAN")
        updated = _change(switching.VLANS, verb, {keys.get(k, k): v for k, v in attrs.items()})
        reverse = {v: k for k, v in keys.items()}
        return {reverse.get(k, k): v for k, v in updated.items()}
    if path == PFC:
        values = dict(attrs)
        if verb != "add" and not any(r[".id"] == attrs.get(".id") for r in _pause_rows()):
            raise ValueError("Select a PFC-only policy")
        if "rx" in values or "tx" in values:
            if verb not in ("add", "set") or values.get("rx", True) != values.get("tx", True):
                raise ValueError("Set rx and tx together to the same value")
            values["pause"] = values.pop("rx", True)
            values.pop("tx", None)
        if "traffic-class" in values:
            classes = {net.number(v.strip(), 0, 7) for v in values.pop("traffic-class").split(",")}
            values["prio-pfc"] = ",".join("on" if n in classes else "off" for n in range(8))
        return dcb.change(dcb.BASE, verb, values)
    with provider.locked("network"):
        return DB.change(path, verb, attrs, apply=_apply, linked=chip.unset)


def boot():
    if DB.path.exists():
        with provider.locked(DB.name):
            _apply(DB.load(), None)
