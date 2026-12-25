# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""PIM-SM startup compiler, explicit IGMP/MLD joins and live FRR views."""
import ipaddress as ip
import json
from pathlib import Path
import re

from openros_routing_filters import Inconsistent

LINKS = Path("/sys/class/net")
BASE = "routing/pimsm"
INSTANCE = BASE + "/instance"
TEMPLATE = BASE + "/interface-template"
STATIC = BASE + "/static-rp"
BSR = BASE + "/candidate"
RP = BASE + "/rp-candidate"
GMP = "routing/gmp"
SPECS = {
    INSTANCE: "*name afi switch-to-spt ssm-range vrf",
    TEMPLATE: "*instance interfaces source-addresses hello-period #hello-holdtime #priority join-prune-period ?igmp ?mld",
    STATIC: "*instance *group *address comment",
    BSR: "*instance *address #priority !active-address !active-priority !elected",
    RP: "*instance *group *address #priority #interval holdtime !active-address !active-priority !next-advertisement-ms",
    GMP: "*interfaces *group ?exclude sources vrf comment",
}
DEFAULTS = {
    INSTANCE: {"afi": "ipv4", "switch-to-spt": "immediately"},
    TEMPLATE: {"hello-period": 30, "priority": 1, "join-prune-period": 60, "igmp": False},
    BSR: {"priority": 64},
    RP: {"priority": 192, "interval": 60},
    GMP: {"exclude": True},
}
NUMBERS = {"hello-period": (1, 65535), "hello-holdtime": (1, 65535), "join-prune-period": (1, 65535), "interval": (1, 65535)}
VIEWS = {
    BASE + "/interface": ("interface", "!interface !address !?dr !dr-address !state !neighbors !channels "
                          "!priority !propogation-delay !propagation-delay !override-interval !effective-propagation-delay "
                          "!effective-override-interval !hello-period !join-prune-period !dr-changes !dr-elections "
                          "!hello-received !hello-sent !hello-send-failures !hello-receive-failures"),
    BASE + "/neighbor": ("neighbor", "!interface !address !priority !timeout !max-holdtime !uptime !?designated-router "
                         "!propagation-delay !override-interval !generation-id"),
    BASE + "/uib-g": ("upstream", "!group !rp !rpf !rib-next-hop !interface !state !join-state !uptime !join-timer !?spt"),
    BASE + "/uib-sg": ("upstream", "!group !source !rpf !rib-next-hop !register !interface !state !join-state !uptime "
                       "!join-timer !keepalive-timer !?spt"),
    BASE + "/bsr": ("bsr", "!scope4 !scope6 !address !priority !hash-mask-length !state !uptime !last-bsm !fragment-tag !fragments"),
    BASE + "/rp-set": ("rp-info", "!group !rp-address !interface !source !group-type !?local !rp-priority !rp-holdtime "
                       "!rp-hash !rp-timeout !timeout-source !pending"),
}
SCHEMAS = {path: ("", "!instance !afi !vrf " + fields) for path, (_, fields) in VIEWS.items()}
HINTS = {
    INSTANCE: "One IPv4 and one IPv6 instance per managed Linux VRF. Omit vrf for main. Switch to SPT immediately or never. Optional comma-separated SSM prefixes. A change reaches the running daemons at once. PIM and the IGMP proxy exclude each other.",
    TEMPLATE: "Comma-separated interfaces. Optional source-addresses are paired in order. Use igmp=yes on IPv4 or mld=yes on IPv6 receiver-facing links. Different join/prune periods require 5..600 seconds.",
    STATIC: "One IPv4 or IPv6 multicast prefix per row. All routers in the domain must agree on the RP.",
    BSR: "One BSR candidate per instance. Use a local address. Election status comes from pimd or pim6d.",
    RP: "One local candidate per instance. The interval is shared by its prefixes. FRR advertises the greater of "
        "151 seconds and the interval multiplied by 2.5 rounded up. Set a representable holdtime or set the interval.",
    BASE + "/rp-set": "Remaining timeout is derived only for mappings in the current complete received BSM. "
                      "Static entries have no BSM expiration.",
    GMP: "Comma-separated multicast groups and interfaces in a single VRF and address family. Use exclude=yes without sources for any-source joins. For source-specific joins use exclude=no with up to 16 sources.",
}


def _list(value, normalize, limit=16):
    values = [normalize(v.strip()) for v in str(value).split(",")]
    if not 1 <= len(values) <= limit or len(values) != len(set(values)):
        raise ValueError(f"Provide 1 to {limit} distinct multicast entries")
    return ",".join(values)


def _prefix(value):
    if "%" in value:
        raise ValueError("Use a multicast prefix without a zone index")
    subnet = ip.ip_network(value)
    if not subnet.is_multicast:
        raise ValueError("Expected an IPv4 or IPv6 multicast network")
    return str(subnet)


def _group(value):
    if "%" in value:
        raise ValueError("Keep multicast group and interface separate")
    group = ip.ip_address(value)
    if (not group.is_multicast or group.version == 4 and group in ip.IPv4Network("224.0.0.0/24")
            or group.version == 6 and group.packed[1] & 15 in (0, 1, 2, 15)):
        raise ValueError("Expected a non-control multicast group with routable scope")
    return str(group)


def rp_holdtime(interval):
    # FRR encodes this timer in an unsigned 16-bit C-RP advertisement field.
    return max(151, (interval * 5 + 1) // 2)


def rp_timers(attrs, parse_duration):
    """Normalize RouterOS advertisement lifetime to FRR's single source of truth."""
    hold = attrs.pop("holdtime", None)
    if hold is None and "interval" not in attrs:
        return
    if hold is not None:
        ms = parse_duration(str(hold))
        if ms % 1000 or not 151000 <= ms <= 65535000:
            raise ValueError("RP holdtime requires whole seconds in 151..65535")
        hold = ms // 1000
    if "interval" in attrs:
        interval = parse_duration(str(attrs["interval"]))
        if interval % 1000 or not 1000 <= interval <= 26214000:
            raise ValueError("Use 1..26214 whole seconds so the advertised RP holdtime fits 16 bits")
        interval //= 1000
    else:
        interval = 60 if hold == 151 else (hold * 2) // 5
    if hold is not None and rp_holdtime(interval) != hold:
        raise ValueError("The holdtime must match the FRR interval. Choose 151s or a value such as 153s or 155s")
    attrs["interval"] = interval


def canonical(path, row, address):
    if path == RP and "holdtime" in row:
        raise ValueError("Store the normalized RP advertisement interval only")
    if path == INSTANCE:
        if row["afi"] not in ("ipv4", "ipv6") or row["switch-to-spt"] not in ("never", "immediately"):
            raise ValueError("Use switch-to-spt=immediately or never")
        if "ssm-range" in row:
            row["ssm-range"] = _list(row["ssm-range"], _prefix)
            if any((":" in net) != (row["afi"] == "ipv6") for net in row["ssm-range"].split(",")):
                raise Inconsistent("SSM ranges must match the PIM address family")
    if path in (STATIC, RP):
        row["group"] = _prefix(row["group"])
    if path == TEMPLATE:
        if "source-addresses" in row:
            row["source-addresses"] = _list(row["source-addresses"], lambda v: address(v, True))
            if "interfaces" not in row or row["source-addresses"].count(",") != row["interfaces"].count(","):
                raise Inconsistent("Specify one PIM source address per interface, in the same order")
        if "hello-holdtime" in row and row["hello-holdtime"] < row["hello-period"]:
            raise Inconsistent("PIM hello holdtime cannot be shorter than the hello period")
    if path == GMP:
        row["group"] = _list(row["group"], _group)
        if row["exclude"] == bool(row.get("sources")):
            raise Inconsistent("Use any-source exclude=yes or include up to 16 specific sources with exclude=no")
        if row.get("sources"):
            row["sources"] = _list(row["sources"], lambda v: address(v, True))
        addresses = row["group"].split(",") + (row["sources"].split(",") if row.get("sources") else [])
        if len({ip.ip_address(v).version for v in addresses}) != 1:
            raise ValueError("Multicast groups and sources must use the same address family")


def devices(row):
    """The Linux interfaces of a row. The matcher fills them in for a row that names an interface list."""
    found = row["matched"] if "matched" in row else row.get("interfaces", "")
    return found.split(",") if found else []


def home(names):
    """The VRF of the first interface that is there. FRR needs its name, and nobody has to give it for a join."""
    for name in names.split(","):
        port = LINKS / name
        for link in (port, port / "master"):
            if "/" not in name and name and (link / "uevent").exists() and "DEVTYPE=vrf" in (link / "uevent").read_text().split():
                return link.resolve().name
        if name and port.exists():
            break
    return ""


def domains(data):
    result = {("ipv4", "default"): "default", ("ipv6", "default"): "default"}
    for row in data[INSTANCE]:
        if not row["disabled"]:
            result[row["afi"], row.get("vrf", "default")] = row["name"]
    return result


def check_bindings(data, changed=None):
    """FRR on Linux VRF-lite resolves an interface by name across all VRFs."""
    instances = {r["name"]: r.get("vrf", "default") for r in data[INSTANCE] if not r["disabled"]}
    bindings = {}
    selected = set()
    for path in (INSTANCE, TEMPLATE, GMP):
        for row in data[path]:
            if row["disabled"] or changed and not (
                    (path, row[".id"]) == changed[:2] or
                    changed[0] == INSTANCE and path == TEMPLATE and row["instance"] == changed[2]):
                continue
            vrf = instances[row["instance"]] if path == TEMPLATE else row.get("vrf", "default")
            if vrf != "default":
                selected.add(vrf)
            if path != INSTANCE:
                for dev in devices(row):
                    if bindings.setdefault(dev, vrf) != vrf:
                        raise ValueError("A device must use the same multicast VRF for both address families")
    if not selected and not bindings:
        return
    import openros_network as net
    config = net.load()
    links = {d["ifname"]: d for d in json.loads(net.command("ip", "-j", "-d", "link", "show"))}
    masters = {name: d["linkinfo"].get("info_data", {}).get("table")
               for name, d in links.items() if d.get("linkinfo", {}).get("info_kind") == "vrf"}
    for vrf in selected:
        if config["links"].get(vrf, {}).get("kind") != "vrf" or str(masters.get(vrf)) != str(net._table_id(config, vrf)):
            raise ValueError("Create and activate the managed VRF before enabling multicast")
    for dev, vrf in bindings.items():
        if dev not in links:
            raise ValueError("Missing multicast interface " + dev)
        master = links[dev].get("master")
        actual = dev if dev in masters else master if master in masters else "default"
        if vrf != actual:
            raise ValueError(f"Multicast interface {dev} belongs to {actual}, expected {vrf}")


def compile_service(plan):
    families = {}
    interface_vrfs = {}
    joins = 0
    for path in SPECS:
        for row in plan.rows.get(path, []):
            named = path in (BSR, RP) and row["address"][0].isalpha() and ":" not in row["address"]
            if path == INSTANCE:
                afi = row["afi"]
                vrf = row.get("vrf", "default")
                plan.unique(INSTANCE, "address family and VRF", (afi, vrf))
            elif path == GMP:
                afi = "ipv6" if ":" in row["group"] else "ipv4"
                vrf = row.get("vrf", "default")
            else:
                instance = plan.ref(INSTANCE, row["instance"], row)
                afi, vrf = instance["afi"], instance.get("vrf", "default")
            v6 = afi == "ipv6"
            plan.daemon[path, row[".id"]] = "pim6d" if v6 else "pimd"
            for field in ("address", "group", "source-addresses"):
                if field in row and not (named and field == "address") and any(
                        (":" in v.partition("%")[0]) != v6 for v in row[field].split(",")):
                    raise ValueError("PIM addresses and groups must match the selected instance")
            if row.get("igmp" if v6 else "mld"):
                raise ValueError("Use IGMP for IPv4 and MLD for IPv6")
            if not row["disabled"]:
                for dev in devices(row):
                    if interface_vrfs.setdefault(dev, vrf) != vrf:
                        raise ValueError("An interface cannot be shared by multiple multicast VRFs")
                if path == GMP:
                    joins += len(devices(row)) * (1 + row["group"].count(",")) * (1 + row.get("sources", "").count(","))
                    if joins > 1024:
                        raise ValueError("At most 1024 active multicast memberships")
                families.setdefault((afi, vrf), {p: [] for p in SPECS})[path].append(row)
    for (afi, vrf), active in sorted(families.items()):
        _family(plan, active, afi == "ipv6", vrf)


def _origin(row):
    """The address of a candidate, or the interface that has it."""
    return ("interface " if row["address"][0].isalpha() and ":" not in row["address"] else "address ") + row["address"].partition("%")[0]


def _family(plan, active, v6, vrf):
    daemon = "pim6d" if v6 else "pimd"
    router = (("router pim6" if v6 else "router pim") + (f" vrf {vrf}" if vrf != "default" else ""),)
    proto = "ipv6 pim" if v6 else "ip pim"
    group_cmd = "ipv6 mld" if v6 else "ip igmp"
    list_name = "ORPIM6_SSM" if v6 else "ORPIM_SSM"
    if vrf != "default":
        list_name += "_" + vrf.encode("ascii").hex()
    if len(active[BSR]) > 1:
        raise ValueError("Use at most one active BSR candidate per PIM instance")
    periods = {row["join-prune-period"] for row in active[TEMPLATE]}
    if len(periods) > 1 and any(not 5 <= period <= 600 for period in periods):
        raise ValueError("Different per-interface PIM periods must be within 5..600 seconds")
    if active[INSTANCE]:
        root = active[INSTANCE][0]
        candidate = (active[BSR] or active[RP]) and not plan.legacy_protocols
        ctx, prefix = (router, "") if candidate or v6 or vrf != "default" else ((), "ip pim ")
        period = next(iter(periods)) if len(periods) == 1 else 60
        plan.add(daemon, ctx, f"{prefix}join-prune-interval {period}")
        if root["switch-to-spt"] == "never":
            plan.add(daemon, ctx, prefix + "spt-switchover infinity-and-beyond")
        if "ssm-range" in root:
            for index, network in enumerate(root["ssm-range"].split(","), 1):
                plan.add(daemon, (), ("ipv6" if v6 else "ip") + f" prefix-list {list_name} seq {index} permit {network}")
            plan.add(daemon, ctx, prefix + "ssm prefix-list " + list_name)
    for row in active[STATIC]:
        plan.unique(STATIC, "group in VRF", (vrf, row["group"]))
        plan.add(daemon, ctx, f"{prefix}rp {row['address']} {row['group']}")
    for row in active[BSR]:
        plan.add(daemon, router, f"bsr candidate-bsr priority {row['priority']} source {_origin(row)}")
    advertised = None
    for row in active[RP]:
        plan.unique(RP, "group in VRF", (vrf, row["group"]))
        current = row["address"], row["priority"], row["interval"]
        if not advertised:
            advertised = current
            plan.add(daemon, router, f"bsr candidate-rp priority {row['priority']} "
                     f"interval {row['interval']} source {_origin(row)}")
        if advertised != current:
            raise ValueError("RP candidate address, interval and priority must agree")
        plan.add(daemon, router, "bsr candidate-rp group " + row["group"])
    receivers = set()
    for row in active[TEMPLATE]:
        for index, dev in enumerate(devices(row)):
            plan.unique(TEMPLATE, "active interface", (v6, dev))
            ctx = ("interface " + dev,)
            plan.add(daemon, ctx, proto)
            if "source-addresses" in row:
                plan.add(daemon, ctx, proto + " use-source " + row["source-addresses"].split(",")[index])
            hold = f" {row['hello-holdtime']}" if "hello-holdtime" in row else ""
            plan.add(daemon, ctx, f"{proto} hello {row['hello-period']}{hold}")
            plan.add(daemon, ctx, f"{proto} drpriority {row['priority']}")
            if len(periods) > 1:
                plan.add(daemon, ctx, f"{proto} join-prune-interval {row['join-prune-period']}")
            if row.get("mld" if v6 else "igmp"):
                plan.add(daemon, ctx, group_cmd)
                receivers.add(dev)
    for row in active[GMP]:
        for dev in devices(row):
            ctx = ("interface " + dev,)
            if dev not in receivers:
                plan.add(daemon, ctx, group_cmd)
                receivers.add(dev)
            for group in row["group"].split(","):
                plan.unique(GMP, "interface and group", (dev, group))
                for source in row.get("sources", "").split(","):
                    verb = " join-group " if v6 else " join "
                    plan.add(daemon, ctx, group_cmd + verb + group + (" " + source if source else ""))


def _query(family, vrf, command):
    # The FRR commands about the BSR take its VRF after the full subcommand.
    if vrf != "default":
        command = f"{command} vrf {vrf}" if command.startswith(("bsr", "bsm")) else f"vrf {vrf} {command}"
    return f"show {family} pim {command}"


def candidate_status(path, show, daemon="pimd", vrf="default"):
    suffix = "candidate-bsr" if path == BSR else "candidate-rp"
    family = "ipv6" if daemon == "pim6d" else "ip"
    data = show(daemon, _query(family, vrf, "bsr " + suffix) + " json")
    if not data or not isinstance(data, dict):
        return {}
    fields = {"address": "active-address", "priority": "active-priority",
              "elected": "elected", "nextAdvertisementMsec": "next-advertisement-ms"}
    return {dest: data[src] for src, dest in fields.items() if src in data}


def _neighbor_delays(text):
    # FRR's neighbor JSON includes LAN option flags but only text reports
    # the received values. Match on both interface and neighbor address.
    keys = {"Propagation Delay (msec)": "propagation-delay", "Override Interval (msec)": "override-interval"}
    dev = peer = None
    result = {}
    for line in text.splitlines():
        label, _, value = line.partition(":")
        label, value = label.strip(), value.strip()
        if label == "Interface":
            dev, peer = value, None
        elif label == "Neighbor":
            peer = value
        elif dev and peer and label in keys and value.isdecimal():
            result.setdefault((dev, peer), {})[keys[label]] = value + "ms"
        elif dev and peer and label == "Generation ID" and re.fullmatch(r"[0-9a-fA-F]{8}", value):
            result.setdefault((dev, peer), {})["generation-id"] = int(value, 16)
    return result


def _fragment(bsr, cache):
    if (bsr.get("bsr") in (None, "", "*", "0.0.0.0", "::")
            or bsr.get("bsr") != cache.get("BSR address") or bsr.get("priority") != cache.get("BSR priority")
            or bsr.get("fragmentTag") is None or bsr["fragmentTag"] != cache.get("Fragment Tag")):
        return {}
    return cache


def _candidates(text):
    """The seconds left for each group and RP that the elected BSR has heard of."""
    left, found = None, {}
    for line in text.splitlines():
        words = line.split()
        if len(words) == 2 and words[0] == ">" and left:
            found[words[1], left[0]] = left[1]
        elif len(words) == 5:
            left = (words[0], int(words[4])) if words[4].isdecimal() else None
    return found


def _remaining(bsr, cache, group, addr, info):
    # Only use a complete received advertisement matching the selected entry.
    # A local elected BSR instead ages RPs on their own advertisement timers.
    if bsr.get("state") == "BSR_ELECTED" or cache.get("Number of the fragments") != 1:
        return {}
    latest = cache.get(group)
    if not isinstance(latest, dict) or not isinstance(latest.get(addr), dict):
        return {}
    advertised = latest[addr]
    hold = info.get("Rp HoldTime")
    if type(hold) is not int or hold <= 0 or hold > 65535:
        return {}
    if any(advertised.get(k) != info.get(k) for k in ("Rp Address", "Rp HoldTime", "Rp Priority")):
        return {}
    match = re.fullmatch(r"(\d+):([0-5]\d):([0-5]\d)", str(bsr.get("lastBsmSeen", "")))
    if match is None:
        return {}
    elapsed = int(match[1]) * 3600 + int(match[2]) * 60 + int(match[3])
    return {"rp-timeout": f"{max(0, hold - elapsed)}s", "timeout-source": "received BSM age"}


def read(path, show, item, instance, afi="ipv4", vty=None, vrf="default"):
    command = VIEWS[path][0]
    daemon, family = ("pim6d", "ipv6") if afi == "ipv6" else ("pimd", "ip")
    data = show(daemon, _query(family, vrf, command) + " json")
    rows = []

    def extra(command):
        try:
            value = show(daemon, _query(family, vrf, command) + " json")
            return value if isinstance(value, dict) else {}
        except ValueError:
            return {}

    def append(key, values):
        ident = (path, key) if afi == "ipv4" else (path, afi, key)
        if vrf != "default":
            ident = (path, afi, vrf, key)
        rows.append(item(ident, {"instance": instance, "afi": afi, "vrf": vrf, **values}))

    if command == "bsr":
        if data.get("bsr") not in (None, "", "*", "0.0.0.0", "::"):
            bsm = _fragment(data, extra("bsm-database"))
            scope = {"scope6": "ff00::/8"} if afi == "ipv6" else {"scope4": "224.0.0.0/4"}
            append("global", {"address": data["bsr"], "priority": data.get("priority"),
                              **scope, "hash-mask-length": bsm.get("Hashmask Length"),
                              "fragments": bsm.get("Number of the fragments"),
                              "state": data.get("state"), "uptime": data.get("upTime"),
                              "last-bsm": data.get("lastBsmSeen"), "fragment-tag": data.get("fragmentTag")})
    elif command == "rp-info":
        discovered = extra("bsrp-info")
        bsr = extra("bsr") if discovered else {}
        bsm = _fragment(bsr, extra("bsm-database")) if bsr else {}
        ages = {}
        if vty and bsr.get("state") == "BSR_ELECTED":
            try:
                ages = _candidates(vty(daemon, _query(family, vrf, "bsr candidate-rp-database")))
            except ValueError:
                pass
        seen = set()

        def properties(group, addr):
            group_data = discovered.get(group)
            if not isinstance(group_data, dict) or not isinstance(group_data.get(addr), dict):
                return {}
            advertised = group_data[addr]
            pending = group_data.get("Pending RP count")
            timeout = {} if pending else _remaining(bsr, bsm, group, addr, advertised)
            if (group, addr) in ages:
                timeout = {"rp-timeout": f"{ages[group, addr]}s", "timeout-source": "candidate advertisement"}
            return {"rp-priority": advertised.get("Rp Priority"), "rp-holdtime": advertised.get("Rp HoldTime"),
                    "rp-hash": advertised.get("Hash Val"), "pending": pending, **timeout}

        for address, entries in data.items():
            for row in entries if isinstance(entries, list) else []:
                group = row.get("group", row.get("prefixList"))
                addr = row.get("rpAddress", address)
                seen.add((group, addr))
                append((addr, group), {"group": group, "rp-address": addr,
                                          "interface": row.get("outboundInterface"), "source": row.get("source"),
                                          "group-type": row.get("groupType"), "local": row.get("iAmRP"),
                                          **({} if str(row.get("source")).lower() == "static" else properties(group, addr))})
        for group, rps in discovered.items():
            for addr, row in rps.items() if isinstance(rps, dict) else []:
                if isinstance(row, dict) and "Rp Address" in row and (group, addr) not in seen:
                    append((addr, group), {"group": group, "rp-address": addr, "source": "BSR",
                                           **properties(group, addr)})
    elif command == "interface":
        details = extra("interface detail") if data else {}
        for dev, row in data.items():
            if isinstance(row, dict) and "address" in row and not re.fullmatch(r"pim6?reg\d*", dev):
                detail = details.get(dev, {})
                append(dev, {"interface": dev, "address": row["address"], "dr-address": row.get("pimDesignatedRouter"),
                             "dr": row.get("pimDesignatedRouterLocal", False), "state": row.get("state"),
                             "neighbors": row.get("pimNeighbors"), "channels": row.get("pimIfChannels"),
                             "priority": detail.get("drPriority"), "dr-changes": detail.get("drChanges"),
                             "dr-elections": detail.get("drElections"), "hello-received": detail.get("helloReceived"),
                             "hello-sent": detail.get("helloSend"), "hello-send-failures": detail.get("hellosendFailed"),
                             "hello-receive-failures": detail.get("helloReceivedFailed"),
                             "propogation-delay": detail.get("propagationDelay"),
                             "propagation-delay": detail.get("propagationDelay"),
                             "effective-propagation-delay": detail.get("effectivePropagationDelay"),
                             "effective-override-interval": detail.get("effectiveOverrideInterval"),
                             "override-interval": detail.get("overrideInterval"),
                             "hello-period": detail.get("helloPeriod"), "join-prune-period": detail.get("joinPruneInterval")})
    elif command == "neighbor":
        links = extra("interface") if data else {}
        delays = {}
        if data and vty:
            try:
                delays = _neighbor_delays(vty(daemon, _query(family, vrf, "neighbor detail")))
            except ValueError:
                pass
        for dev, peers in data.items():
            for address, row in peers.items() if isinstance(peers, dict) else []:
                if isinstance(row, dict) and row.get("neighbor", address) == address:
                    dr = links.get(dev, {}).get("pimDesignatedRouter")
                    append((dev, address), {"interface": dev, "address": address, "priority": row.get("drPriority"),
                                            "timeout": row.get("holdTime"), "uptime": row.get("upTime"),
                                            "max-holdtime": row.get("holdTimeMax"),
                                            "designated-router": dr == address if dr else None,
                                            **delays.get((dev, address), {})})
    else:
        wildcard = path.endswith("/uib-g")
        routes = extra("upstream-rpf") if data else {}
        for group, entries in data.items():
            for source, row in entries.items() if isinstance(entries, dict) else []:
                if not isinstance(row, dict) or (source in ("0.0.0.0", "::", "*")) != wildcard:
                    continue
                route = routes.get(group, {}).get(source, {})
                values = {"group": group, "rpf": route.get("rpfAddress"), "rib-next-hop": route.get("ribNexthop"),
                          "interface": route.get("rpfInterface", row.get("inboundInterface")),
                          "join-timer": row.get("joinTimer"), "spt": bool(row["sptBit"]) if "sptBit" in row else None,
                          "state": row.get("state"), "join-state": row.get("joinState"), "uptime": row.get("upTime")}
                if wildcard:
                    values["rp"] = row.get("rpfAddress")
                else:
                    values.update(source=source, register=row.get("regState"))
                    values["keepalive-timer"] = row.get("keepaliveTimer")
                append((group, source), values)
    return rows
