# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""IS-IS: the rows of its menus, the FRR configuration they stand for, and live views of isisd."""
import json
import re

from openros_routing_filters import Inconsistent

BASE = "routing/isis"
INSTANCE = BASE + "/instance"
TEMPLATE = BASE + "/interface-template"
LEVELS = ("l1", "l2")
WORDS = {"l1": "level-1", "l2": "level-2"}
TIMES = ("lsp-max-age", "lsp-refresh-interval", "lsp-update-interval")
# What a level of an interface can be told, with the usual value and the range FRR takes.
BROADCAST = {"metric": (20, 0, 16777215), "hello-interval": (3, 1, 600), "hello-multiplier": (10, 2, 100),
             "csnp-interval": (10, 1, 600), "psnp-interval": (2, 1, 120), "priority": (64, 0, 127)}
POINT = {"metric": BROADCAST["metric"], "psnp-interval": BROADCAST["psnp-interval"]}


def _each(template, names):
    return " ".join(template.format(level, name) for level in LEVELS for name in names)


SPECS = {
    INSTANCE: ("*name *afi *areas *system-id vrf metric-type in-filter comment " + _each("#{}-{}", ("lsp-max-size", *TIMES)) + " "
               + _each("{}-{}", ("originate-default", "out-filter", "out-select", "redistribute"))),
    TEMPLATE: ("*instance *interfaces *levels ?passive ?ptp ?ptp-hello-3way #ptp-hello-interval #ptp-hello-multiplier comment !matched "
               + _each("#bcast-{}-{}", BROADCAST) + " " + _each("#ptp-{}-{}", POINT)),
}
VIEWS = {
    BASE + "/interface": ("!instance !interface !state !?ptp !hello-interval "
                          + _each("!{}-{}", ("passive", "hello-dr-interval", *BROADCAST))),
    BASE + "/neighbor": "!instance !interface !level-type !snpa !srcid !state",
    BASE + "/lsp": "!instance !level !lsp-id !sequence !checksum !age !?inactive !body",
}
SCHEMAS = {path: ("", fields) for path, fields in VIEWS.items()}
HINTS = {
    INSTANCE: "Areas look like 49.0001 and are separated by commas, a system ID like 0000.0000.0001. FRR has one LSP size for both levels.",
    TEMPLATE: "Choose the levels l1, l2 or both. Interfaces are names and interface lists. The bcast settings are for broadcast links, "
              "the ptp settings for links with ptp=yes. Times are in seconds.",
}
METRICS = {"old": "narrow", "both": "transition", "wide": "wide"}
NARROW = 63  # the largest metric of the older form
SOURCES = ("connected", "static", "rip", "ospf", "bgp", "dhcp", "vpn")
NAME = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}"


def _several(value, allowed, what):
    found = value.split(",") if value else []
    if len(set(found)) != len(found) or set(found) - set(allowed):
        raise ValueError(f"{what} takes {', '.join(allowed)}")
    return ",".join(name for name in allowed if name in found)


def _limits(key):
    """The range of a number, by the end of its name."""
    name = re.sub(r"^(?:bcast-|ptp-)?(?:l[12]-)?", "", key)
    if name in BROADCAST:
        return BROADCAST[name][1:]
    return {"lsp-max-size": (128, 4352), "lsp-max-age": (350, 65535), "lsp-refresh-interval": (1, 65235),
            "lsp-update-interval": (1, 120)}[name]


def canonical(path, raw, names, incomplete=False):
    """Check one row. names() checks a list of interfaces."""
    spec = SPECS[path].split()
    allowed = {field.lstrip("*#?") for field in spec if not field.startswith("!")} | {".id", "disabled"}
    numbers = {field[1:] for field in spec if field.startswith("#")}
    switches = {field[1:] for field in spec if field.startswith("?")} | {"disabled"}
    if path == TEMPLATE:
        allowed.add("matched")
    required = {field[1:] for field in spec if field.startswith("*")} | {".id", "disabled"}
    if raw.keys() - allowed or required - raw.keys() and not incomplete:
        raise ValueError("Unknown or missing routing field")
    row = dict(raw)
    for key, val in raw.items():
        value = str(val)
        if key in numbers:
            low, high = _limits(key)
            if not re.fullmatch("[0-9]{1,10}", value) or not low <= int(value) <= high:
                raise ValueError(f"{key} must be within {low}..{high}")
            row[key] = int(value)
        elif key in switches:
            if value.lower() not in ("yes", "no", "true", "false", "1", "0"):
                raise ValueError("Expected yes or no for " + key)
            row[key] = value.lower() in ("yes", "true", "1")
        elif key in ("name", "instance", "in-filter") or key.endswith(("-out-filter", "-out-select")):
            if not re.fullmatch(NAME, value):
                raise ValueError("Invalid routing object name")
        elif key == "afi":
            row[key] = _several(value, ("ip", "ipv6"), "The address family of IS-IS")
            if not row[key]:
                raise ValueError("Choose ip, ipv6 or both")
        elif key == "levels":
            row[key] = _several(value, LEVELS, "The level of IS-IS")
            if not row[key]:
                raise ValueError("Choose l1, l2 or both")
        elif key == "areas":
            areas = value.split(",")
            if len(areas) > 3 or len(set(areas)) != len(areas) or any(
                    not re.fullmatch(r"[0-9A-Fa-f]{2}(?:\.[0-9A-Fa-f]{4}){0,6}", area) for area in areas):
                raise ValueError("Use up to three areas like 49.0001")
        elif key == "system-id":
            if not re.fullmatch(r"[0-9A-Fa-f]{4}(?:\.[0-9A-Fa-f]{4}){2}", value):
                raise ValueError("Use a system ID like 0000.0000.0001")
        elif key == "metric-type":
            if value not in METRICS:
                raise ValueError("Use the metric types old, wide or both")
        elif key.endswith("-originate-default"):
            if value not in ("never", "if-installed", "always"):
                raise ValueError("Use never, if-installed or always")
        elif key.endswith("-redistribute"):
            row[key] = _several(value, SOURCES, "Redistribution into IS-IS")
        elif key == "vrf":
            if value in ("default", "main"):
                row[key] = "default"
            elif not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", value):
                raise ValueError("Select a routing VRF")
        elif key in ("interfaces", "matched"):
            row[key] = names(value, "interfaces", 512, key == "interfaces") if value else value
            if not value and key == "interfaces":
                raise ValueError("Name an interface or an interface list")
        elif key == "comment" and (len(value) > 256 or not value.isprintable()):
            raise ValueError("Invalid routing text")
    return row


def _ages(row, level):
    """The lifetime, the refresh interval and the smallest interval between two versions of an LSP."""
    age = row.get(level + "-lsp-max-age", 1200)
    return age, row.get(level + "-lsp-refresh-interval", min(900, age - 300)), row.get(level + "-lsp-update-interval", 30)


def agree(path, row):
    """Check what concerns more than one value."""
    if path == INSTANCE:
        if row.get("l1-lsp-max-size") != row.get("l2-lsp-max-size"):
            raise ValueError("FRR has one LSP size for both levels. Set l1.lsp-max-size and l2.lsp-max-size together")
        for level in LEVELS:
            age, refresh, _ = _ages(row, level)
            if refresh > age - 300 or refresh < 1:
                raise ValueError("An LSP must be refreshed at least 300 seconds before it is too old")
        return
    kind = "passive" if row.get("passive") else "ptp" if row.get("ptp") else "bcast"
    for prefix, name in (("bcast-", "broadcast"), ("ptp-", "point-to-point")):
        if not kind == prefix[:-1] and any(key.startswith(prefix) and value is not False for key, value in row.items()):
            raise ValueError(f"The {name} settings do not apply to this link")


def _names_of(row):
    found = row["matched"] if "matched" in row else row.get("interfaces", "")
    return found.split(",") if found else []


def _metrics(row):
    return [row.get(("ptp-" if row.get("ptp") else "bcast-") + level + "-metric", BROADCAST["metric"][0]) for level in row["levels"].split(",")]


def compile_service(plan):
    scopes, narrow = {}, set()
    # Instances with a metric that the older form of it has no room for.
    large = {row["instance"] for row in plan.rows.get(TEMPLATE, [])
             if not row["disabled"] and not row.get("passive") and max(_metrics(row)) > NARROW}
    for row in plan.rows.get(INSTANCE, []):
        plan.daemon[INSTANCE, row[".id"]] = "isisd"
        vrf = row.get("vrf", "default")
        families = row["afi"].split(",")
        # A chain has a form of its own for each address family.
        chosen = {(key, family): plan.chains.route_map(row[key], True, 6 if family == "ipv6" else 4)
                  for key in ("in-filter", "l1-out-filter", "l2-out-filter") if key in row for family in families}
        for level in LEVELS:
            if level + "-out-select" in row:
                plan.chains.selected(row[level + "-out-select"], True)
        if row["disabled"]:
            continue
        plan.unique(INSTANCE, "system ID", (vrf, row["system-id"].lower(), row["areas"].lower()))
        ctx = scopes[row["name"]] = ("router isis " + row["name"] + ("" if vrf == "default" else " vrf " + vrf),)
        if row.get("metric-type") in ("old", "both"):
            narrow.add(row["name"])

        def add(text):
            plan.add("isisd", ctx, text)
        add("is-type level-1-2")
        # LSPs and neighbors go by their system ID, as on the original, which tells nobody the name of the router.
        add("no hostname dynamic")
        for area in row["areas"].split(","):
            add(f"net {area}.{row['system-id']}.00")
        if "metric-type" in row:
            add("metric-style " + METRICS[row["metric-type"]])
        elif row["name"] not in large and not plan.legacy_links:
            add("metric-style transition")  # The original sends both forms.
        if "l1-lsp-max-size" in row:
            add(f"lsp-mtu {row['l1-lsp-max-size']}")
        for level in LEVELS:
            if any(f"{level}-{key}" in row for key in TIMES):
                age, refresh, update = _ages(row, level)
                add(f"lsp-timers {WORDS[level]} gen-interval {update} refresh-interval {refresh} max-lifetime {age}")
            for family in families:
                version = "ipv6" if family == "ipv6" else "ipv4"
                origin = row.get(level + "-originate-default", "never")
                if origin != "never":
                    add(f"default-information originate {version} {WORDS[level]}" + (" always" if origin == "always" else ""))
                chosen, carried = row.get(level + "-redistribute", "").split(","), json.loads(row.get("carried", "{}"))
                number, known = 6 if family == "ipv6" else 4, {}
                for source in filter(None, chosen):
                    if family == "ipv6":
                        source = {"rip": "ripng", "ospf": "ospf6"}.get(source, source)
                    chain = known[source] = plan.chains.outgoing(
                        f"{row['.id'][1:]}_{level}_{version}", row.get(level + "-out-select"), row.get(level + "-out-filter"),
                        number, "isisd", source)
                    if source not in ("dhcp", "vpn"):
                        add(f"redistribute {version} {source} {WORDS[level]}" + (f" route-map {chain}" if chain else ""))
                chain = plan.chains.carried({key: nets for key, nets in carried.items() if key in known}, number, known.get)
                if chain:
                    add(f"redistribute {version} kernel {WORDS[level]} route-map {chain}")
        for family in families:
            if "in-filter" in row:
                chain = plan.chains.route_map(row["in-filter"], False, 6 if family == "ipv6" else 4, "zebra", "isis")
                plan.unique(INSTANCE, "filter of received routes in a VRF", (vrf, family))
                # Zebra applies it on the way into the routing table, where the original applies it too.
                plan.add("zebra", () if vrf == "default" else ("vrf " + vrf,), f"{family} protocol isis route-map {chain}")
    for row in plan.rows.get(TEMPLATE, []):
        plan.daemon[TEMPLATE, row[".id"]] = "isisd"
        instance = plan.ref(INSTANCE, row["instance"], row)
        if row["disabled"]:
            continue
        for dev in _names_of(row):
            plan.unique(TEMPLATE, "interface", dev)
            _interface(plan, row, instance, dev, instance["name"] in narrow)


def _interface(plan, row, instance, dev, narrow):
    def add(text):
        plan.add("isisd", ("interface " + dev,), text)
    for family in instance["afi"].split(","):
        add(f"{family} router isis {instance['name']}")
    levels = row["levels"].split(",")
    add("isis circuit-type " + ("level-1-2" if len(levels) == 2 else {"l1": "level-1", "l2": "level-2-only"}[levels[0]]))
    if row.get("passive"):
        add("isis passive")
        return
    point = row.get("ptp")
    if point:
        add("isis network point-to-point")
        if not row.get("ptp-hello-3way"):
            add("no isis three-way-handshake")
    for level in levels:
        word, given = WORDS[level], ("ptp-" if point else "bcast-") + level + "-"
        metric = row.get(given + "metric", BROADCAST["metric"][0])
        if narrow and metric > NARROW:
            raise ValueError(f"The old metric type has metrics up to {NARROW}")
        add(f"isis metric {word} {metric}")
        for key in ("hello-interval", "hello-multiplier"):
            value = row.get("ptp-" + key if point else given + key)
            if value is not None:
                add(f"isis {key} {word} {value}")
        for key in ("csnp-interval", "psnp-interval", "priority"):
            if given + key in row:
                add(f"isis {key} {row[given + key]} {word}")


# ---- live views ----
def _shown(show, what):
    found = show("isisd", f"show isis vrf all {what} json")
    return found if isinstance(found, dict) else {}


def _circuits(show, what, instances):
    """Every interface of every instance that isisd knows, as (instance, circuit)."""
    for area in _shown(show, what).get("areas") or []:
        if area.get("area") in instances:
            for circuit in area.get("circuits") or []:
                if isinstance(circuit.get("interface"), dict):
                    yield area["area"], circuit


def interfaces(show, item, instances):
    rows = []
    for instance, circuit in _circuits(show, "interface detail", instances):
        link = circuit["interface"]
        point, passive = link.get("type") == "p2p", link.get("is-passive") == "passive"
        row = {"instance": instance, "interface": link["name"], "state": str(link.get("state", "")).lower(), "ptp": point}
        for level in link.get("levels") or []:
            name = str(level.get("level", "")).lower()
            if name not in LEVELS:
                continue
            row[name + "-passive"] = passive
            if passive:
                continue
            timers = {"metric": level.get("metric"), "psnp-interval": level.get("psnp-interval")}
            if point:
                row["hello-interval"] = level.get("hello-interval")
            else:
                # The router that speaks for a network sends its hellos as often as the others do.
                timers.update({"hello-interval": level.get("hello-interval"), "hello-dr-interval": level.get("hello-interval"),
                               "hello-multiplier": (level.get("holddown") or {}).get("count"),
                               "csnp-interval": level.get("cnsp-interval"), "priority": (level.get("lan") or {}).get("priority")})
            row.update({f"{name}-{key}": value for key, value in timers.items()})
        rows.append(item((instance, link["name"]), row))
    return rows


# A neighbor in the list of isisd. A long name of an interface leaves no blank before the level.
NEIGHBOR = re.compile(r"^ (\S+)\s+(\S+?)\s*([123])\s+(Up|Down|Initializing|Unknown)\s+\d+\s*(\S*)\s*$")
HEAD = re.compile(r"^(\S+)\s+\*?\s*\d+\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\(?)(\d+)\)?\s+\S+\s*$")
REACHED = re.compile(r"^  (?:(Extended|MT) )?(IS |IP |IPv6 )?Reachability: (\S+) \(Metric: (\d+)\)(.*)$")


def _areas(vty, what, instances):
    """The lines that isisd prints about each instance: (instance, line). Its JSON leaves out what has the same name twice."""
    name = None
    for line in vty("isisd", f"show isis vrf all {what}").splitlines():
        found = re.match(r"^Area (\S+):\s*$", line)
        if found:
            name = found[1]
        elif name in instances:
            yield name, line


def neighbors(vty, item, instances):
    """One row for each level, as each has a neighborhood of its own on a network."""
    rows = []
    for instance, line in _areas(vty, "neighbor", instances):
        found = NEIGHBOR.match(line)
        if found:
            system, name, level, state, address = found.groups()
            level = {"1": "l1", "2": "l2", "3": "l1,l2"}[level]
            # Hellos on a point-to-point link do not carry a hardware address.
            address = re.sub("[^0-9a-f]", "", address.lower()) if len(level) == 2 else ""
            rows.append(item((instance, name, system, level), {
                "instance": instance, "interface": name, "srcid": system, "level-type": level,
                "snpa": ":".join(re.findall("..", address)).upper(), "state": "init" if state.startswith("Init") else state.lower()}))
    return rows


def _body(lines):
    """What an LSP says, one thing in a line. Networks and routers stand under the form in which they were told."""
    areas, spoken, reach = [], [], {"is-reach": []}
    for line in lines:
        key, _, value = line.strip().partition(": ")
        found = REACHED.match(line)
        if found:
            form, kind, target, metric, more = found.groups()
            title = {"IP ": "ip-reach", "IPv6 ": "ip6-reach"}.get(kind, "is-reach") + ("-ext" if form and kind != "IPv6 " else "")
            reach.setdefault(title, []).append(f"    {target} {metric}" + (" down" if "Down" in more else ""))
        elif key == "Area Address":
            areas.append(value)
        elif key == "Protocols Supported":
            spoken += value.replace("IPv4", "IP").replace("IPv6", "IP6").replace(",", " ").split()
    head = [f"{name}: " + " ".join(values) for name, values in (("areas", areas), ("nlpid", spoken)) if values]
    order = ("is-reach", "ip-reach", "is-reach-ext", "ip-reach-ext", "ip6-reach")
    return "\n".join([*head, *(line for title in order if title in reach for line in (title + ":", *reach[title]))]) + "\n"


def database(vty, item, instances):
    rows, level, said = [], None, {}
    for instance, line in _areas(vty, "database detail", instances):
        title, head = re.match(r"^IS-IS Level-([12]) ", line), HEAD.match(line)
        if title:
            level = title[1]
        elif head:
            ident, sequence, checksum, gone, age = head.groups()
            lines = said[len(rows)] = []
            rows.append(item((instance, int(level), ident), {
                "instance": instance, "level": "l" + level, "lsp-id": ident, "sequence": f"0x{int(sequence, 16):X}",
                "checksum": f"0x{int(checksum, 16):X}", "age": 0 if gone else int(age), "inactive": bool(gone) or age == "0"}))
        elif line.startswith("  ") and rows:
            lines.append(line)
    return [{**row, "body": _body(said[place])} for place, row in enumerate(rows)]


def read(path, show, item, data, vty):
    instances = {row["name"] for row in data[INSTANCE] if not row["disabled"]}
    if not instances:
        return []
    if path == BASE + "/interface":
        return interfaces(show, item, instances)
    return {BASE + "/neighbor": neighbors, BASE + "/lsp": database}[path](vty, item, instances)
