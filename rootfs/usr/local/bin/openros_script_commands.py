# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Allowlisted OpenROS device commands for the scripting interpreter.

Menu paths, verbs and field names are checked before invoking a backend.
Selectors refer to IDs from the same menu snapshot, never raw CLI arguments.
"""
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import time

import openros_management as management
from openros_script import Address, Duration, ItemId, SAMPLE_VERBS, address_key, binary, nanoseconds, pattern_cost


SINGLE = {"system/identity", "system/clock", "system/resource", "ip/dns"}
COMMON = SINGLE | management.FIREWALL | {"interface", "ip/address", "ip/route", "ip/pool", "system/package",
                                         "system/sections", *management.sections.PACKAGE_VIEWS}
LINK_FIELDS = {
    "bridge": "", "dummy": "", "veth": "peer", "vlan": "interface link vlan-id",
    "bonding": "mode", "macvlan": "interface link mode", "ipvlan": "interface link mode",
    "wireguard": "listen-port", "tunnel": "proto local remote", "vrf": "table",
}
LINKS = {"interface/" + k: k for k in LINK_FIELDS}
LINKS["interface/ethernet"] = "ether"
# Each extra path is backed by the validated network CLI. Specify the exact
# supported verbs, allowed attributes, and fields identifying the object.
EXTRA = {
    "interface/bridge/port": ("add remove", "interface bridge", "interface"),
    "interface/wireguard/peers": ("add set remove",
        "interface public-key allowed-address endpoint-address endpoint-port persistent-keepalive",
        "interface public-key"),
    "ip/dhcp-client": ("add remove enable disable", "interface", "interface"),
    "ip/dhcp-server": ("add set remove enable disable",
        "interface name address-pool lease-time disabled gateway dns-server dns", "interface"),
    "ip/dhcp-server/lease": ("add set remove", "mac-address address server", "mac-address"),
    "ip/dhcp-server/network": ("add set remove", "address gateway dns-server dns", "address"),
    "ip/pool": ("add set remove", "name ranges", "name"),
    "ip/dns": ("set", "servers allow-remote-requests", ""),
    "ipv6/address": ("add remove", "interface address", "interface address"),
    "ipv6/route": ("add remove set", "dst-address gateway interface", "dst-address"),
    "ip/route": ("add remove set", "dst-address gateway interface", "dst-address"),
    "queue/simple": ("add set", "target name max-limit", "target"),
}
READ = {"find", "get", "print"}
SAMPLE = SAMPLE_VERBS
WRITE = {"add", "set", "remove", "enable", "disable", "comment"}
SECRET = {"password", "passphrase", "private-key", "preshared-key", "secret", "key", "psk"}
HOOKS = {"lease-script", "on-event", "on-alert", "on-up", "on-down",
         "up-script", "down-script", "test-script", "script"}
MONITOR = {
    "interface/wifi/network/radio", "interface/wifi/freq-usage", "interface/wireless/freq-usage",
    "interface/wireless/alignment", "interface/wireless/w60g-station", "interface/mesh/fdb",
    "interface/bridge/msti", "interface/bridge/port/mst-override", "interface/bridge/mvrp",
    "interface/dot1x/state", "interface/dot1x/server/active", "interface/monitor-slaves",
    "interface/ethernet/switch/qos/settings", "interface/ethernet/switch/qos/qos-groups",
    "interface/ethernet/switch/qos/priority-flow-control", "interface/ethernet/switch/port/trunk",
    "interface/ethernet/switch/qos/qos-dscp-map", "interface/ethernet/switch/qos/policer-qos-map",
    "interface/lte-cell-monitor", "interface/pppoe-server", "interface/l2tp-server",
    "interface/ovpn-server", "interface/sstp-server", "interface/pptp-server",
    "ip/traffic-flow", "ip/traffic-flow/target", "ip/kid-control", "ip/kid-control/device",
    "ip/firewall/service-port", "ip/port-mapping", "ip/nat-pmp/interfaces", "ip/upnp/interfaces",
    "tool/graphing", "tool/graphing/interface", "tool/graphing/queue", "tool/graphing/resource",
    "tool/bandwidth-test", "tool/ping-speed", "tool/speed-test", "tool/apptraffic/categories",
    "tool/apptraffic/applications", "iot/lora/radios", "system/regulatory", "system/health/settings",
    "system/routerboard/mem-data-rate", "system/routerboard/boot-devices",
    "interface/ethernet/switch/acl/policer", "interface/ethernet/switch/fdb/reserved-fdb",
    "interface/ethernet/switch/vlan/eg-vlan-tag", "interface/ethernet/switch/vlan/in-vlan-tran",
    "interface/ethernet/switch/vlan/eg-vlan-tran", "interface/ethernet/switch/vlan/1-1-vlan-switching",
    "interface/ethernet/switch/vlan/mac-based-vlan", "interface/ethernet/switch/vlan/protocol-based-vlan",
    "tool/traffic-monitor", "ppp/active", "ppp/interface", "ppp/profile",
    "system/about", "system/health", "system/routerboard", "system/resource/irq",
    "system/ptp", "system/ptp/port", "system/ptp/status", "system/leds", "system/leds/settings",
    "system/resource/irq/rps", "system/routerboard/cpu-frequency", "system/routerboard/usb",
    "disk", "disk/smart-info", "disk/partition", "disk/raid", "disk/nvme", "port",
    "interface/wifi/capsman/remote-cap", "caps-man/radio", "caps-man/interface",
    "caps-man/registration-table", "caps-man/rates",
    "system/clock/time-zone", "system/ntp/client", "system/ntp/client/servers",
    "system/ntp/client/peers", "system/ntp/server", "system/logging", "system/logging/action",
    "interface/wifi/radio", "interface/wifi/registration-table",
    "ip/ipsec/statistics", "ip/ipsec/active-peers", "ip/ipsec/policy", "ip/ipsec/installed-sa",
    "openflow/port","openflow/flow","openflow/group","openflow/meter",
    "tool/graphing/interface-graphs","tool/graphing/queue-graphs","tool/graphing/resource-graphs",
    "tool/bandwidth-server/session","system/ups","system/ups/usb-port","app/network",
    "dude/routeros-info/routerboard","dude/routeros-info/neighbors","dude/mibs/mib-node",
    "dude/devices/mac-mapping","iot/wiliot/bluetooth-traffic","iot/wiliot/mqtt-traffic",
}
MONITOR = {key for key in MONITOR if (page := management.sections.registry().get(key))
           and "print" in page["actions"] and page["status"] != "configuration-only"
           and not any(f.get("secret") for f in page["fields"])}
COMMON.update(MONITOR)
SINGLE.update(k for k in MONITOR if management.sections.registry()[k]["single"])

# Only allow declarative networking and monitoring sections. File operations,
# package changes, account management and service-control verbs stay separate.
REGISTERED = {
    key for key, page in management.sections.registry().items()
    if page["actions"] and key.startswith(("interface/", "ip/", "ipv6/", "routing/", "queue/", "mpls/"))
    and page["status"] != "configuration-only" and not any(f.get("secret") for f in page["fields"])
    and not key.startswith(("interface/wifi", "interface/wireless", "interface/pppoe-server", "ip/ipsec/", "ip/hotspot"))
    and not key.startswith(("interface/ethernet/switch/devlink/", "interface/ethernet/switch/vlan/",
                            "interface/lte", "interface/ethernet/switch/acl/", "interface/ovpn-", "ip/reverse-proxy",
                            "ip/nat-pmp", "ip/upnp", "ip/media", "ip/cloud", "interface/ethernet/switch/fdb/reserved-fdb"))
    and not key.startswith(("ip/service/", "ip/dns/adlist", "ip/dns/cache", "ip/port-mapping", "ip/firewall/service-port",
                            "ip/proxy", "ip/packing", "ip/firewall/layer7-protocol", "interface/sstp-",
                            "interface/pptp-", "ip/socks",
                            "interface/macsec", "interface/ppp-server", "interface/l2tp-client", "interface/l2tp-server",
                            "interface/bridge/mvrp", "interface/ethernet/switch/port/", "interface/ethernet/switch/qos/settings",
                            "interface/mesh", "interface/bridge/msti", "interface/bridge/port/mst-override",
                            "ip/kid-control", "interface/dot1x", "ip/traffic-flow", "ip/smb", "ip/tftp"))
    and key not in LINKS and key not in management.FIREWALL and key not in (
        "routing/frr","interface/ethernet/switch/l3hw-settings","interface/ethernet/switch/mirror")
    and not (key.startswith("interface/ethernet/switch/qos/") and key.rsplit("/",1)[1] in (
        "port","profile","tx-queue","tx-manager","maps","vlan-pcp-mapping","ip-dscp-mapping","dcb",
        "qos-groups","qos-dscp-map","policer-qos-map","priority-flow-control"))
    and (key not in COMMON | set(EXTRA) or key in management.DHCP_TABLES)
}
COMMON.update(REGISTERED)
SINGLE.update(k for k in REGISTERED if management.sections.registry()[k]["single"])
# Sampling uses the same typed, filtered rows as print. Keep the device-write
# allowlist independent of the observer so a sample cannot authorize a change.
STATUS_SAMPLE = MONITOR | (COMMON & {
    "interface/detect-internet","ip/route/routes","routing/ospf/lsa","routing/rip/interface",
    "routing/rpki/session","routing/pimsm/interface","routing/pimsm/neighbor",
    "routing/pimsm/uib-g","routing/pimsm/uib-sg","routing/pimsm/bsr","routing/pimsm/rp-set",
    "ipv6/dhcp-relay/binding","system/clock","system/resource",
}) | {"ip/dhcp-client","ipv6/dhcp-client","ppp/active"}
WRITE.update({"make-static", "reset-alert", "move", "renew", "release"})


def review(path, verb):
    """Recognize literal menus in a dry import without fetching any rows."""
    base = "/".join(p.strip("/") for p in path)
    if verb == "export":
        from openros_script_routing import MENUS
        if base in MENUS:
            return
    if base == "ip/dhcp-server/option/matcher":
        base = "ip/dhcp-server/matcher"
    other = {
        "": {"import"},
        "system/script": READ | {"run", "add", "set", "comment", "remove", "import", "run-file", "export"},
        "system/script/environment": READ | {"remove"},
        "system/script/job": READ | {"remove"},
        "system/scheduler": READ | {"add", "set", "comment", "remove", "enable", "disable", "export"},
        "file": READ | {"read", "add", "set", "remove"},
    }
    supported = COMMON | set(LINKS) | set(EXTRA)
    if verb is None:
        if any(p == base or p.startswith(base + "/") for p in supported | set(other)):
            return
    elif base in other:
        if verb in other[base]:
            return
    elif base in supported:
        if verb in READ:
            return
        if verb == "monitor-slaves" and base == "interface/bonding":
            return
        if verb == "monitor-traffic" and base == "interface":
            return
        if verb == "monitor" and (base in STATUS_SAMPLE or base=="interface/ethernet"):
            return
        if verb in WRITE and base not in MONITOR | set(management.sections.PACKAGE_VIEWS) | {"system/sections"}:
            return
    raise ValueError("unsupported script menu or operation")


def _rows(base):
    if base in LINKS and base != "interface/ethernet":
        values = _rows("interface")
        return [r for r in values if r.get("type") == LINKS[base]]
    if base in COMMON or base == "interface/ethernet":
        values = management.rows_for(base)
    elif base == "ipv6/address":
        values = management.rows_for("ipv6/address")
    elif base in EXTRA:
        values = management.cli(*base.split("/"), "print")
    else:
        raise ValueError("unsupported read menu")
    if not isinstance(values, list) or not all(isinstance(r, dict) for r in values):
        raise ValueError("menu did not return structured rows")
    rows = []
    for raw in values:
        row = {k: v for k, v in raw.items() if k not in SECRET and k not in HOOKS}
        if base in ("iot/wiliot/bluetooth-traffic","iot/wiliot/mqtt-traffic"):
            # Keep captured content out of script globals and event callbacks.
            row.pop("data",None)
            row.pop("payload",None)
        if base == "ip/address" and ":" in row.get("address", ""):
            continue
        if base in ("interface", "interface/ethernet"):
            row.setdefault("running", row.get("state") == "up")
            if str(row.get("mtu", "")).isdecimal():
                row["mtu"] = int(row["mtu"])
        if base == "system/clock":
            row["time"] = Duration(row["time"])
            local = time.localtime()
            row.setdefault("dst-active", local.tm_isdst > 0)
            row.setdefault("gmt-offset", local.tm_gmtoff)
        for field in ("address", "gateway", "network", "dst-address", "src-address", "active-address",
                      "ip-address", "ipv6-address", "dhcp-server", "primary-dns", "secondary-dns",
                      "local-address", "remote-address", "router-id", "area-id"):
            if base == "ip/address" and field == "address" and field in row:
                # The 7.24 scripting interface returns this property as a
                # string even when its contents look like an IP prefix.
                row[field] = str(row[field])
                continue
            if isinstance(row.get(field), str):
                try:
                    ipaddress.ip_interface(row[field])
                    row[field] = Address(row[field])
                except ValueError:
                    pass
        for field in ("uptime", "expires-after", "lease-time", "valid-lifetime", "preferred-lifetime",
                      "last-seen", "timeout", "keepalive-timeout", "hold-time"):
            if isinstance(row.get(field), str):
                try:
                    nanoseconds(row[field])
                except ValueError:
                    continue
                row[field] = Duration(row[field])
        if ".id" not in row:
            keys = EXTRA[base][2].split() if base in EXTRA else []
            identity = [row.get(k) for k in keys] if keys else row
            key = json.dumps([base, identity], sort_keys=True)
            row[".id"] = "*" + hashlib.sha256(key.encode()).hexdigest()[:12].upper()
        row[".id"] = ItemId(row[".id"])
        rows.append(row)
    return rows


def _test(row, expression, budget):
    if " in " in expression:
        name, _, prefix = expression.partition(" in ")
        if re.fullmatch(r"[a-zA-Z0-9_.-]+", name):
            if name not in row:
                return False
            network = ipaddress.ip_network(prefix, strict=False)
            try:
                candidate = ipaddress.ip_network(row[name], strict=False)
            except ValueError:
                return False
            return candidate.version == network.version and candidate.subnet_of(network)
    match = re.fullmatch(r"([a-zA-Z0-9_.-]+)(!=|>=|<=|!~|=|~|>|<)(.*)", expression)
    if not match:
        if not re.fullmatch(r"!?[a-zA-Z0-9_.-]+", expression):
            raise ValueError("invalid where condition")
        return bool(row.get(expression.lstrip("!"))) != expression.startswith("!")
    name, op, value = match.groups()
    if name not in row:
        return False
    actual = management.scalar(row[name])
    if op in ("~", "!~"):
        # Each individual match is bounded. Also cap the combined work of
        # many patterns applied to a large collection in one device call.
        budget[0] -= (len(actual) + 1) * pattern_cost(value)
        if budget[0] < 0:
            raise ValueError("where pattern budget exceeded")
        return binary("~", actual, value) != (op == "!~")
    if isinstance(row[name], bool):
        value = {"yes": "true", "no": "false"}.get(value, value)
    if op in (">", "<", ">=", "<="):
        if isinstance(row[name], Address):
            try:
                actual, value = address_key(row[name]), address_key(value)
            except ValueError:
                return False
        elif isinstance(row[name], Duration):
            actual, value = nanoseconds(row[name]), nanoseconds(value)
        elif all(re.fullmatch(r"-?[0-9]{1,20}", token) for token in (actual, value)):
            actual, value = int(actual), int(value)
    return binary(op, actual, value)


def _query(row, words, budget):
    # Whitespace implies AND. Explicit OR separates conjunctions. Parse the
    # complete predicate even if a branch cannot affect the result.
    index = 0

    def expression(depth):
        nonlocal index
        if depth > 24:
            raise ValueError("where nesting limit exceeded")
        groups, conjunction = [], []
        need_term = True
        while index < len(words):
            term = words[index]
            index += 1
            if term == ")":
                if not depth or need_term:
                    raise ValueError("unexpected end of where group")
                return any(groups) or all(conjunction)
            if term in ("or", "||", "and", "&&"):
                if need_term:
                    raise ValueError("incomplete where condition")
                if term in ("or", "||"):
                    groups.append(all(conjunction))
                    conjunction = []
                need_term = True
                continue
            negate = term in ("!", "not")
            if negate:
                if index >= len(words):
                    raise ValueError("incomplete where negation")
                term = words[index]
                index += 1
            if term == "(":
                matched = expression(depth + 1)
            else:
                if index + 1 < len(words) and words[index] in ("=", "!=", ">", "<", ">=", "<=", "~", "!~", "in"):
                    term += (" in " if words[index] == "in" else words[index]) + words[index + 1]
                    index += 2
                matched = _test(row, term, budget)
            conjunction.append(not matched if negate else matched)
            need_term = False
        if need_term or depth:
            raise ValueError("incomplete where condition or unclosed group")
        return any(groups) or all(conjunction)

    return expression(0)


def where(rows, args):
    if not args:
        raise ValueError("expected where condition")
    if len(args) > 96:
        raise ValueError("too many conditions")
    budget = [2_000_000]
    return [r for r in rows if _query(r, args, budget)]


def _select(rows, selector):
    selected = []
    if not selector:
        raise ValueError("empty item selector")
    refs = selector.split(",")
    if len(refs) > 256:
        raise ValueError("too many selected items")
    for ref in refs:
        if ref.isdecimal():
            index = int(ref)
            matches = rows[index:index + 1]
        elif ref.startswith("*"):
            matches = [r for r in rows if r[".id"] == ref]
        elif ref:
            matches = [r for r in rows if ref == r.get("name", r.get("interface"))]
        else:
            matches = []
        if len(matches) != 1:
            raise ValueError("missing or ambiguous item selector")
        if matches[0] not in selected:
            selected.append(matches[0])
    return selected


def _read(base, verb, args):
    return project(_rows(base), verb, args, single=base in SINGLE)


def _interface_sample(base, verb, args):
    """A bounded status read, or a sample of kernel interface counters."""
    from openros_network import name
    status = verb == "monitor" and base in STATUS_SAMPLE
    if not status and (base, verb) not in (("interface", "monitor-traffic"), ("interface/ethernet", "monitor")):
        raise ValueError("monitoring is unavailable on this menu")
    if args.count("once") != 1:
        raise ValueError("interface monitoring requires once")
    selectors = [a for a in args if a not in ("once", "as-value", "without-paging")]
    if not selectors and status and base in SINGLE:
        current = _rows(base)
        if len(current)!=1:
            raise ValueError("status unavailable")
        return current[0]
    if len(selectors) != 1:
        raise ValueError("expected one interface selector or all")
    ref = selectors[0]
    for prefix in ("interface=", "numbers=", ".id="):
        if ref.startswith(prefix):
            ref = ref[len(prefix):]
            break
    aggregate = verb == "monitor-traffic" and "aggregate" in ref.split(",")
    if aggregate:
        ref = ",".join(part for part in ref.split(",") if part != "aggregate")
    available = _rows(base)
    rows = available if ref == "all" or aggregate and not ref else _select(available, ref)
    if status and ref=="all" and not rows:
        return []
    if not 1 <= len(rows) <= 32:
        raise ValueError("select one to 32 interfaces")
    if status:
        result = rows
    elif verb == "monitor":
        result = []
        for row in rows:
            dev = name(row["name"])
            path = Path("/sys/class/net") / dev
            try:
                link = (path / "carrier").read_text().strip() == "1"
            except OSError:
                link = False
            sample = {"name": dev, "status": "link-ok" if link else "no-link"}
            for key in ("auto-negotiation", "advertising", "link-partner-advertising"):
                if key in row:
                    sample[key] = row[key]
            if link:
                try:
                    speed = int((path / "speed").read_text())
                    if speed > 0:
                        sample["rate"] = f"{speed//1000}Gbps" if speed % 1000 == 0 else f"{speed}Mbps"
                except (OSError, ValueError):
                    pass
                try:
                    mode = (path / "duplex").read_text().strip()
                    if mode in ("full", "half"):
                        sample["full-duplex"] = mode == "full"
                except OSError:
                    pass
            result.append(sample)
    else:
        factors = {"bytes": ("bits", 8), "packets": ("packets", 1),
                   "dropped": ("drops", 1), "errors": ("errors", 1)}
        def counters(dev):
            path = Path("/sys/class/net") / name(dev)
            index = int((path / "ifindex").read_text())
            data = {(direction, field): int((path / "statistics" / f"{direction}_{field}").read_text())
                    for direction in ("rx", "tx") for field in factors}
            return index, time.monotonic_ns(), data
        start = {row["name"]: counters(row["name"]) for row in rows}
        time.sleep(0.2)
        result = []
        for dev, (index, begin, old) in start.items():
            current, end, data = counters(dev)
            if current != index or end <= begin or any(data[k] < old[k] for k in old):
                raise ValueError("interface changed while sampling")
            sample = {"name": dev}
            for (direction, field), value in data.items():
                label, scale = factors[field]
                delta = value - old[direction, field]
                sample[f"{direction}-{label}-per-second"] = delta * scale * 10**9 // (end - begin)
            result.append(sample)
        if aggregate:
            total = {"name": "aggregate", **{key: sum(row[key] for row in result)
                     for key in result[0] if key != "name"}}
            result = [*result, total] if ref else [total]
    return result[0] if len(result) == 1 and ref != "all" else result


def _order_key(value):
    if isinstance(value, Address):
        return 1, address_key(value)
    if isinstance(value, Duration):
        return 2, nanoseconds(value)
    if isinstance(value, ItemId) and re.fullmatch(r"\*[0-9a-fA-F]{1,16}", value):
        return 3, int(value[1:], 16)
    if isinstance(value, (int, float)):
        return 0, value
    if isinstance(value, str) and re.fullmatch(r"-?[0-9]{1,20}", value):
        return 0, int(value)
    return 4, str(value)


def _ordered(rows, order):
    fields = [field.removeprefix("-") for field in order]
    if (len(order) > 3 or len(set(fields)) != len(fields)
            or any(not re.fullmatch(r"[A-Za-z0-9_.][A-Za-z0-9_.-]*", k) or k in SECRET for k in fields)):
        raise ValueError("expected up to three distinct order-by properties")
    # Stable sorts from the last key to the first preserve ties. Missing
    # values belong at the end for either direction.
    for spec, field in reversed(list(zip(order, fields))):
        available = [r for r in rows if r.get(field) is not None]
        available.sort(key=lambda row: _order_key(row[field]), reverse=spec.startswith("-"))
        rows = available + [r for r in rows if r.get(field) is None]
    return rows


def project(rows, verb, args, *, single):
    """Selection and formatting only. Access to a menu is decided by the caller."""
    if verb == "get":
        args = [w for w in args if w != "as-value"]
        if not single:
            if not args:
                raise ValueError("expected an item selector")
            ref = args.pop(0).removeprefix("numbers=").removeprefix(".id=")
            rows = _select(rows, ref)
        if len(rows) != 1 or len(args) > 1:
            raise ValueError("get requires one item and at most one property")
        if not args:
            return rows[0]
        prop = args[0].removeprefix("value-name=")
        if prop not in rows[0]:
            raise ValueError("unknown or unavailable property")
        return rows[0][prop]
    count, projection, selector, order = False, None, None, None
    while args:
        term = args[0]
        if term in ("count-only", "as-value", "detail", "without-paging", "brief", "terse", "value-list"):
            count |= term == "count-only"
        elif verb == "print" and term.startswith("order-by="):
            if order is not None:
                raise ValueError("duplicate order-by")
            order = term.partition("=")[2].split(",")
        elif verb == "print" and term.startswith(("proplist=", ".proplist=")):
            if projection is not None:
                raise ValueError("duplicate property list")
            projection = term.partition("=")[2].split(",")
            if (len(projection) > 64 or len(projection) != len(set(projection))
                    or any(not re.fullmatch(r"[a-zA-Z0-9_.-]+", field) or field in SECRET for field in projection)):
                raise ValueError("invalid property list")
        elif verb == "print" and term.startswith("from="):
            if selector is not None or single:
                raise ValueError("invalid print selector")
            selector = term.partition("=")[2]
        else:
            break
        args.pop(0)
    if selector is not None:
        rows = _select(rows, selector)
    if args and args[0] == "where":
        args.pop(0)
        if not args:
            raise ValueError("expected where condition")
    if args:
        rows = where(rows, args)
    if order:
        rows = _ordered(rows, order)
    if count:
        return len(rows)
    if verb == "find":
        return [ItemId(r[".id"]) for r in rows]
    if projection is not None:
        return [{k: r[k] for k in projection if k in r} for r in rows]
    return rows


def _check(attrs, allowed, required=()):
    if attrs.keys() - set(allowed) or set(required) - attrs.keys():
        raise ValueError("unsupported or missing property")


def _cli(base, verb, attrs):
    return management.cli(*base.split("/"), verb, *(f"{k}={v}" for k, v in attrs.items()))


def _change(base, verb, attrs, row):
    if base == "interface/ethernet" and not (verb == "set" and "mac-address" in attrs):
        if verb not in ("set", "enable", "disable"):
            raise ValueError("Choose an Ethernet setting or change its link state")
        if row is None and "name" in attrs:
            matches = _select(_rows(base), attrs.pop("name"))
            if len(matches) != 1:
                raise ValueError("Select one Ethernet device")
            row = matches[0]
        if not row:
            raise ValueError("Select an Ethernet device")
        return management.change(base, verb, {**attrs, ".id": row[".id"]})
    if base in REGISTERED:
        if verb not in management.sections.registry()[base]["actions"]:
            raise ValueError("Unsupported operation")
        if row:
            attrs[".id"] = str(row[".id"])
        elif verb != "add" and base not in SINGLE:
            raise ValueError("Select an existing item")
        return management.change(base, verb, attrs)
    if base in LINKS or base == "interface":
        if verb == "add":
            kind = LINKS.get(base)
            if kind not in LINK_FIELDS:
                raise ValueError("choose a supported virtual interface type")
            _check(attrs, (LINK_FIELDS[kind] + " name disabled").split(), ["name"])
            return _cli(base, verb, attrs)
        if row:
            if "name" in attrs:
                raise ValueError("interface renaming is unavailable")
            attrs["name"] = row["name"]
        if verb == "remove":
            _check(attrs, {"name"}, {"name"})
            if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", attrs["name"]):
                raise ValueError("invalid interface name")
            return _cli("interface", "remove", attrs)
        if verb == "set" and "mac-address" in attrs:
            _check(attrs, {"name", "mac-address", "mtu", "disabled"}, {"name"})
            if not re.fullmatch(r"(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}", attrs["mac-address"]):
                raise ValueError("invalid MAC address")
            return _cli("interface", verb, attrs)
        return management.change("interface", verb, attrs)
    if base == "system/identity" or base in management.FIREWALL or base == "ip/address":
        if row:
            attrs[".id"] = row[".id"]
        if base == "ip/address" and "address" in attrs:
            ipaddress.IPv4Interface(attrs["address"])
        return management.change(base, verb, attrs)
    if base not in EXTRA:
        raise ValueError("read-only menu")
    verbs, fields, selector = EXTRA[base]
    if verb not in verbs.split():
        raise ValueError("unsupported operation")
    keys = selector.split()
    if row:
        for key in keys:
            if key in attrs and attrs[key] != row[key]:
                raise ValueError("cannot change the selector property")
            attrs[key] = row[key]
    allowed = keys if verb in ("remove", "enable", "disable") else fields.split()
    _check(attrs, allowed, keys)
    if not attrs:
        raise ValueError("missing parameters")
    if base in ("ipv6/route", "ip/route"):
        expected = 6 if base.startswith("ipv6") else 4
        if ipaddress.ip_network(attrs["dst-address"], strict=False).version != expected:
            raise ValueError("wrong address family for route")
        if verb == "set":
            if not row or not (attrs.keys() & {"gateway", "interface"}):
                raise ValueError("route set requires a selector and a new gateway or interface")
            verb = "add"  # The network CLI uses ip route replace.
    if base == "queue/simple" and verb == "set":
        if not row:
            raise ValueError("queue set requires a selector")
        attrs = {**{key: row[key] for key in fields.split()}, **attrs}
        verb = "add"
    return _cli(base, verb, attrs)


def command(words: list[str], *, write=True, event=False):
    """Execute a single parsed statement. Caller handles scripts and scheduling."""
    if not words or len(words) > 96 or any(not isinstance(w, str) or not w.isprintable()
                                           or len(w) > 2048 for w in words):
        raise ValueError("invalid command arguments")
    path, args = [], list(words)
    while args and args[0] not in READ | WRITE | SAMPLE:
        parts = args.pop(0).strip("/").split("/")
        if parts[-1] in READ | WRITE | SAMPLE:
            args.insert(0, parts.pop())
        if any(not re.fullmatch(r"[a-zA-Z0-9_-]+", p) for p in parts):
            raise ValueError("invalid menu")
        path.extend(parts)
    base = "/".join(path)
    if base == "ip/dhcp-server/option/matcher":
        base = "ip/dhcp-server/matcher"
    if base not in COMMON and base not in LINKS and base not in EXTRA:
        raise ValueError("unsupported script menu")
    if not args:
        raise ValueError("missing menu operation")
    verb = args.pop(0)
    if verb == "monitor-slaves" and base == "interface/bonding":
        from openros_switching import monitor
        return monitor(args)
    if verb in SAMPLE:
        return _interface_sample(base, verb, args)
    if verb in READ:
        return _read(base, verb, args)
    if base in MONITOR or base in management.sections.PACKAGE_VIEWS or base == "system/sections":
        raise ValueError("Read-only system view")
    if verb in ("renew", "release") and base not in ("ip/dhcp-client", "ipv6/dhcp-client"):
        raise ValueError("Renew and release require a DHCP client")
    if verb == "move" and verb not in management.sections.registry().get(base, {}).get("actions", ()):
        raise ValueError("Move requires an ordered rule list")
    if verb in ("make-static", "reset-alert") and base not in management.DHCP_TABLES | {"ipv6/dhcp-server/binding"}:
        raise ValueError("Expected a DHCP operation")
    if not write:
        raise ValueError("script policy denies configuration changes")
    if event and (base.startswith(("ip/dhcp-", "ipv6/dhcp-", "ip/dns/")) or base in ("ip/pool", "ip/dns")):
        raise ValueError("event handlers cannot change DHCP or DNS configuration")
    if verb == "comment":
        if len(args) != 2 or base in SINGLE:
            raise ValueError("expected comment <item> <text>")
        verb = "set"
        args = [args[0], "comment=" + args[1].removeprefix("comment=")]
    if verb == "move":
        if len(args) not in (1, 2):
            raise ValueError("expected move <item> [destination]")
        rows = _rows(base)
        selected = _select(rows, args[0].removeprefix("numbers=").removeprefix(".id="))
        if len(selected) > 32:
            raise ValueError("too many selected objects")
        destination = args[1].removeprefix("destination=") if len(args) == 2 else "end"
        if destination != "end":
            dest = _select(rows, destination)
            if len(dest) != 1 or dest[0] in selected:
                raise ValueError("select a distinct move destination")
            destination = str(dest[0][".id"])
        for row in selected:
            _change(base, "move", {"destination": destination}, row)
        return None
    attrs = {}
    selector = None
    for word in args:
        # Only annotations can be cleared with !property. Other properties
        # may be security-sensitive, e.g. the match conditions of a rule.
        if verb == "set" and word == "!comment":
            word = "comment="
        k, sep, v = word.partition("=")
        if not sep or k in (".id", "numbers"):
            if selector is not None or verb == "add" or base in SINGLE:
                raise ValueError("unexpected selector")
            selector = v if sep else k
        elif not re.fullmatch("[a-zA-Z][a-zA-Z0-9_-]*", k) or k in attrs or k in SECRET or k in HOOKS:
            raise ValueError("invalid, duplicate or restricted property")
        else:
            attrs[k] = v
    targets = _select(_rows(base), selector) if selector is not None else [None]
    if len(targets) > 32:
        raise ValueError("too many selected objects")
    result = None
    for row in targets:
        result = _change(base, verb, attrs.copy(), row)
    if verb == "add" and isinstance(result, dict):
        return ItemId(result[".id"]) if result.get(".id") else None
    return None
