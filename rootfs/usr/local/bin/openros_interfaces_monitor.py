# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The commands of the interface menus on the console and for REST and the API: monitor, monitor-traffic, reset-counters,
blink, and the files of WireGuard.

What a monitor knows comes from the listings of the same menus. What stands here chooses the values and lays them out
the way the reference does: a line for each value, a column for each interface."""
import re
import sys
import time

import openros_hardware as hardware
import openros_interfaces as links
from openros_engine import EngineError, WRITE_LOCK, bitrate, live, seen, unsupported
from openros_script import Rendered, Running, nanoseconds
from openros_tools_commands import Tool, failed, missing

ONCE = ("once", "as-value", "without-paging")


def windows():
    import openros_winbox_interfaces_windows
    return openros_winbox_interfaces_windows


def act(work, *arguments):
    """Run a command that changes something, in turn with every other change."""
    from openros_safemode import consistent
    with consistent(), WRITE_LOCK:
        if live().permit:
            live().permit()
        return work(*arguments)


def chosen(rows):
    if not rows:
        raise missing("numbers")
    return rows


# ---- monitor ----
def written(value):
    """A value as REST and the API give it."""
    return ",".join(map(str, value)) if isinstance(value, (list, tuple)) else ("false", "true")[value] if isinstance(value, bool) else str(value)


def scripted(column):
    """One reading as a script takes it: the names in order, numbers as numbers."""
    return {name: seen(name, value) for name, value in sorted(column.items())}


def lines(value):
    """A value as a console shows it. Each part of a list has a line of its own."""
    if isinstance(value, (list, tuple)):
        return [str(part) for part in value] or [""]
    return [("no", "yes")[value] if isinstance(value, bool) else str(value)]


def wrapped(note, width):
    """A comment in lines that fit above a column. The space a line breaks at stays with it, as on the reference."""
    found = [""]
    for word in re.findall(r"\S+\s*", note):
        if found[-1] and len(found[-1] + word) >= width:
            found.append("")
        found[-1] += word
    # A word that is wider than the column goes on below.
    return [line[at:at + width] for line in found for at in range(0, max(1, len(line.rstrip())), width)]


def listing(columns, right=False, show=None):
    """One reading of some interfaces: a line for each value and a column for each interface, below its comment."""
    names = [name for name in dict.fromkeys(name for column in columns for name in column) if name not in (".id", "comment")]
    edge = max(map(len, names), default=0) + 2
    cells = [{name: lines((show or {}).get(name, lambda value: value)(column[name])) if name in column else [""]
              for name in names} for column in columns]
    widths = [max((len(line) for found in column.values() for line in found), default=0) for column in cells]
    text, notes = [], [wrapped(column.get("comment") or "", max(width, 1)) for column, width in zip(columns, widths)]
    if any(column.get("comment") for column in columns):
        for at in range(max(map(len, notes))):
            parts = [note[at] if at < len(note) else "" for note in notes]
            text.append(";;;".rjust(edge + 1) + " " + " ".join(
                part.rjust(width) if right else part.ljust(width) for part, width in zip(parts, widths)))
    for name in names:
        for at in range(max(len(column[name]) for column in cells)):
            parts = [column[name][at] if at < len(column[name]) else "" for column in cells]
            text.append((name + ":" if not at else "").rjust(edge + 1) + " " + " ".join(
                part.rjust(width) if right else part.ljust(width) for part, width in zip(parts, widths)))
    return shaped("\n".join(text), columns)


def shaped(text, columns):
    """A text with the values it was made from, for the block of a script."""
    result = Rendered(text)
    result.rows = [scripted(column) for column in columns]
    return result


def answered(row, wanted):
    """One interface of a reading for REST and the API. They tell its comment only to those who ask for it."""
    return {name: written(value) for name, value in row.items() if name != ".id" and (name != "comment" or name in wanted)}


class Watch(Running):
    """A monitor that goes on. An API client gets a reading every second until it stops the command."""

    def __init__(self, read, values, right=False, show=None):
        self.read, self.right, self.forms, self.until = read, right, show, None
        self.wanted = values.get("proplist", "").split(",")
        self.pause = nanoseconds(values.get("interval", "1s")) / 10**9
        if "duration" in values:
            self.until = time.monotonic() + nanoseconds(values["duration"]) / 10**9

    def readings(self, alive):
        while alive() and (self.until is None or time.monotonic() < self.until):
            yield self.read()
            after = time.monotonic() + max(.1, self.pause)
            while alive() and time.monotonic() < after:
                time.sleep(.05)

    def rows(self, alive):
        for at, found in enumerate(self.readings(alive)):
            yield from ({".section": str(at), **answered(row, self.wanted)} for row in found)

    def show(self, put, alive):
        # A terminal gets each reading in the place of the one before.
        height, again = 0, put is print and sys.stdout.isatty()
        try:
            for found in self.readings(alive):
                text = listing(found, self.right, self.forms)
                put(shaped((f"\x1b[{height}A\x1b[J" if again and height else "\n" if height else "") + text, found))
                height = text.count("\n") + 1
        except KeyboardInterrupt:
            pass


def monitor(facts, right=False, show=None, unnamed="numbers"):
    """An entry of the table of commands. facts(values, rows) -> a list of {name: value}, one for each interface."""
    def run(values, rows):
        wanted = [name for name in values.get("proplist", "").split(",") if name]
        notes = {row[".id"]: row["comment"] for row in rows or () if row.get("comment")}

        def read():
            return [{name: value for name, value in {**found, "comment": found.get("comment") or notes.get(found.get(".id"))}.items()
                     if value is not None and (not wanted or name in (*wanted, ".id", "comment"))} for found in facts(values, rows)]
        if "do" in values:
            # The console runs the block itself. What comes here is a text, which is no block on the reference either.
            raise EngineError("invalid value for argument do")
        for key in ("file", "append"):
            if key in values:
                raise unsupported(key, values[key])
        if unnamed == "numbers":
            chosen(rows)
        if "as-value" in values:
            found = [scripted(column) for column in read()]
            return found[0] if len(found) == 1 else found
        if values.get("once"):
            return listing(read(), right, show)
        if "once" in values:
            return [answered(found, wanted) for found in read()]
        return Watch(read, values, right, show)
    return run, (unnamed, *ONCE)


def traffic(values, rows):
    """What passes interfaces in a second, from two readings of their counters."""
    names = [name for name in values.get("interface", "").split(",") if name]
    if not names:
        raise missing("interface")

    def read():
        links.forget()
        return {row["name"]: row for row in windows().everything()}, time.monotonic()

    listed = live().table("interface", True)
    known, notes = {row["name"]: row[".id"] for row in listed}, {row["name"]: row.get("comment") for row in listed}
    ids = {ident: name for name, ident in known.items()}
    names = [ids.get(name, name) for name in names]
    from openros_ppp_names import Unusable, device
    try:
        for name in names:
            device(name)
    except Unusable as exc:
        raise EngineError(f"failure: {exc}") from None
    first, began = read()
    for name in names:
        if name not in known and name != "aggregate":
            raise EngineError("input does not match any value of interface")
    time.sleep(.5)
    second, ended = read()

    def speeds(name):
        before, after = first.get(name, {}), second.get(name, {})
        found = {}
        for side in ("rx", "tx"):
            for key, own, scale in (("packets", "packets", 1), ("bits", "bytes", 8), ("drops", "drops", 1), ("errors", "errors", 1),
                                    ("queue-drops", "queue-drops", 1)):
                moved = int(after.get(f"{side}-{own}") or 0) - int(before.get(f"{side}-{own}") or 0)
                found[f"{side}-{key}-per-second"] = round(max(0, moved) * scale / (ended - began))
        return found

    result = []
    for name in names:
        if name == "aggregate":
            # What the ports of the hardware carry, so that no frame counts twice.
            parts = [speeds(row["name"]) for row in second.values() if row["kind"] == "ethernet"]
            found, head = {key: sum(part[key] for part in parts) for key in speeds("")}, {}
        else:
            found, head = speeds(name), {".id": known[name], "comment": notes[name], "name": name}
        for side in ("rx", "tx"):
            head.update({f"{side}-{key}-per-second": found[f"{side}-{key}-per-second"] for key in ("packets", "bits")})
            # Linux has no path beside the ordinary one that counts on its own.
            head.update({f"fp-{side}-{key}-per-second": 0 for key in ("packets", "bits")})
            head[f"{side}-drops-per-second"] = found[f"{side}-drops-per-second"]
            if side == "tx":
                head["tx-queue-drops-per-second"] = found["tx-queue-drops-per-second"]
            head[f"{side}-errors-per-second"] = found[f"{side}-errors-per-second"]
        result.append(head)
    return result


def port(values, rows):
    """The link of ports of the hardware."""
    windows()._kept.pop("ethernet", None)
    links.forget()
    known = {row["name"]: row for row in windows().ethernet()}

    def on(row, key):
        return row[key] in ("on", True, "true") if row.get(key) is not None else None

    result = []
    for item in chosen(rows):
        row = known.get(item["name"], {})
        running = item.get("running") == "true"
        speed, own = windows().link_rate(row) if running else None, {"tx-flow-control": on(row, "tx-flow-control"),
                                                                    "rx-flow-control": on(row, "rx-flow-control")}
        result.append({".id": item[".id"], "name": item["name"], "status": "link-ok" if running else "no-link",
                       "auto-negotiation": "disabled" if not row.get("auto-negotiation") else "done" if running else "incomplete",
                       "rate": speed, "full-duplex": row["duplex"] == "full" if running and row.get("duplex") in ("full", "half") else None,
                       **(own if running else {}), **{name: labels(row, name) for name in ("supported", "advertising", "link-partner-advertising")},
                       # The drivers of Linux know no other length of cable.
                       "default-cable-setting": "standard"})
    return result


def labels(row, key):
    """Link modes in the words of the reference."""
    return [name for name in hardware.mode_names(row.get(key)).split(",") if name]


def cable(values, rows):
    """Whether there is a link. The drivers of Linux tell nothing about the wires of a cable without one."""
    return [{name: row[name] for name in (".id", "name", "status")} for row in port(values, rows)]


def bridge(values, rows):
    links.forget()
    known = {row["name"]: row for row in links.view()[0]}
    result = []
    for item in chosen(rows):
        row, ident = known.get(item["name"], {}), {".id": item[".id"]}
        if item.get("disabled") == "true" or not row.get("bridge-mac"):
            result.append({**ident, "state": "disabled", "bridge-id": item.get("priority")})
            continue
        result.append({**ident, "state": "enabled", "current-mac-address": item.get("mac-address"),
                       "bridge-id": f"0x{row['bridge-priority']}.{row['bridge-mac']}", "root-bridge": row["root-bridge"],
                       "root-bridge-id": f"0x{row['root-priority']}.{row['root-mac']}", "regional-root-bridge-id": row.get("regional-root"), "root-path-cost": row["root-path-cost"],
                       "root-port": row["root-port"] or "none", "port-count": row["port-count"],
                       "designated-port-count": row["designated-port-count"], "mst-config-digest": row.get("mst-config-digest") or None,
                       "fast-forward": False, **(queriers(row) if item.get("igmp-snooping") == "true" else {}),
                       **(links.mvrp_facts(item["name"], item["name"], links.openros_mvrpd.lists(item["name"])) if links._mvrp(row) else {})})
    return result


def queriers(row):
    """The other routers that ask for members, as a bridge hears them."""
    return {"multicast-router": row.get("multicast-router-now", False),
            **{name: f"{row[name + '-port']} {row[name]}" if row.get(name + "-port") else "none" for name in ("igmp-querier", "mld-querier")}}


def bridge_port(values, rows):
    reports = {row["interface"]: row for row in links.ports()}
    snooping = {row["name"] for row in links.view()[0] if row.get("igmp-snooping") in (True, "true")}
    result = []
    for item in chosen(rows):
        own = {".id": item[".id"], "interface": item["interface"], "status": item.get("status", "inactive")}
        if item.get("status") == "in-bridge":
            tree = "designated-bridge-id" in item
            own.update({name: item[name] == "true" if item[name] in ("true", "false") else item[name] for name in (
                *(["port-id"] if tree else []), "role", "edge-port", "edge-port-discovery") if name in item})
            rapid = "point-to-point-port" in item
            if rapid:
                own["point-to-point-port"] = item["point-to-point-port"] == "true"
            own.update({"external-fdb": False, "sending-rstp": item.get("sending-rstp") == "true"})
            report = reports.get(item["interface"], {})
            port = report.get("rapid") or {}
            if port.get("internal"):
                item = {**item, "internal-root-path-cost": report["internal-root-path-cost"] if report["role"] == "root port" else None,
                        "designated-internal-cost": report["designated-internal-cost"], "designated-remaining-hops": str(port["times"][4])}
            own.update({name: item[name] == "true" if item[name] in ("true", "false") else item[name] for name in (
                "learning", "forwarding", "actual-path-cost", *([] if item.get("role") == "designated-port" else ["root-path-cost", "internal-root-path-cost"]),
                "designated-bridge-id", "designated-cost", "designated-internal-cost", "designated-port-id", "designated-remaining-hops") if name in item})
            if port and not port["internal"]:
                facts = links.tree_facts(port)
                own.update({name: facts[name] for name in ("designated-message-age", "designated-max-age")})
            if "tx-bpdu" in item:
                own.update({"tx-rx-bpdu": f"{item['tx-bpdu']}/{item['rx-bpdu']}", "discard-transitions": item["discard-transitions"],
                            "forward-transitions": item["forward-transitions"], "tx-rx-tc": f"{item['tx-tc']}/{item['rx-tc']}"})
            if rapid:
                own.update({name: item[name] for name in ("topology-changes", "last-topology-change") if name in item})
            if item.get("bridge") in snooping:
                own["multicast-router"] = report.get("multicast-router-now", False)
            own.update({name: report[name] for name in ("declared-vlan-ids", "registered-vlan-ids") if name in report})
        result.append(own)
    return result


def bonding(values, rows):
    links.forget()
    known = {row["name"]: row for row in links.view()[0]}
    return [{".id": item[".id"], **windows().bond_facts(known[item["name"]])} for item in chosen(rows) if item["name"] in known]


def slaves(values, rows):
    name = values.get("bond")
    if not name:
        raise missing("bond")
    if not any(row["name"] == name for row in live().table("interface/bonding", True)):
        raise EngineError("input does not match any value of bond")
    return [{"active": bool(row.get("active")), "port": row["interface"], "key": row.get("port-key"), "flags": row.get("flags"),
             "partner-sys-id": row.get("partner-system-id"), "partner-sys-priority": row.get("partner-system-priority"),
             "partner-key": row.get("partner-key"), "partner-flags": row.get("partner-flags")} for row in windows().bond_ports(name)]


def macsec(values, rows):
    from openros_engine_sections import management
    known = {row[".id"]: row for row in management().rows_for("interface/macsec")}
    state = {row["interface"]: row for row in known.values()}
    return [{".id": item[".id"], "status": item.get("status"),
             "cipher-suite": state.get(item["interface"], {}).get("cipher-suite") or "(unknown)"} for item in chosen(rows)]


def tree(item, row):
    """One instance of MSTP on a bridge, from its row in openros_interfaces."""
    found = links.instance_facts(row)
    return {".id": item[".id"], "state": "enabled" if found else "disabled", "identifier": row["identifier"],
            **(found or {"bridge-id": f"0x{int(row['priority'], 16):04X}"})}


def tree_port(item, row):
    """One port in one instance."""
    own = {".id": item[".id"], "port": item["interface"], "status": "in-bridge" if row["tree"] else "disabled" if row["disabled"] else "inactive",
           "identifier": row["identifier"]}
    if row["tree"]:
        facts = links.override_facts(row)
        for name in ("bpdu", "tc"):
            facts["tx-rx-" + name] = f"{facts.pop('tx-' + name)}/{facts.pop('rx-' + name)}"
        facts["role"] += "-port"
        own.update({name: facts[name] for name in (
            "port-id", "role", "learning", "forwarding", "internal-root-path-cost", "designated-bridge-id", "designated-internal-cost", "designated-port-id",
            "designated-remaining-hops", "tx-rx-bpdu", "discard-transitions", "forward-transitions", "tx-rx-tc", "topology-changes", "last-topology-change")})
    return own


def instance(values, rows):
    """An MST instance, or a port of one."""
    links.forget()
    trees = {(row["bridge"], row["identifier"]): row for row in links.msti_rows()}
    ends = {(row["interface"], row["identifier"]): row for row in links.override_rows()}
    result = []
    for item in chosen(rows):
        if "interface" in item and (item["interface"], item["identifier"]) in ends:
            result.append(tree_port(item, ends[item["interface"], item["identifier"]]))
            continue
        if "interface" not in item and (item.get("bridge"), item["identifier"]) in trees:
            result.append(tree(item, trees[item["bridge"], item["identifier"]]))
            continue
        ports = [name for name in item.get("ports", "").split(",") if name]
        own = {".id": item[".id"], "port": item.get("interface"), "state": "disabled" if item.get("disabled") == "true" else item.get("status", "inactive"),
               "identifier": item["identifier"], "current-mac-address": item.get("mac-address") or None}
        result.append(own if "interface" in item else {**own, "port-count": len(ports)})
    return result


# ---- commands that change something ----
def ports_only(verb):
    """A command that the driver of a port carries out."""
    def run(values, rows):
        for row in chosen(rows):
            if row.get("type", "ether") != "ether":
                raise EngineError(f"{row['name']} is no Ethernet port")
        for row in rows:
            windows().port_command(verb)(None, None, {"kind": "ethernet", "name": row["name"]})
    return run, ("numbers",)


def reset_counters(values, rows):
    for row in chosen(rows):
        act(links.reset_counters, row["name"])


def rules(verb):
    def run(values, rows, path):
        from openros_engine_sections import management
        for ident in [{}] if verb.endswith("all") else [{".id": row["_key"]} for row in chosen(rows)]:
            management().change(path, verb, ident)
    return run


def counted(path):
    return {verb: (lambda values, rows, run=rules(verb): run(values, rows, path), ("numbers",) if verb == "reset-counters" else ())
            for verb in ("reset-counters", "reset-counters-all")}


# ---- WireGuard ----
def secret():
    if not windows().trusted():
        raise EngineError("the text has private keys in it, and your group may not read them")


def shown(text, values, private=True):
    """Text for a console, or in a file when the command names one."""
    if values.get("file"):
        import openros_winbox_shell_files as files
        name = values["file"] + ("" if "." in values["file"] else ".conf")
        # Users who may only read the settings must not be able to load the keys.
        name += "" if files.private(name) else ".key"
        act(files.save, name, text.encode())
        return None
    return {"config": text} if "as-value" in values else Rendered("\n".join("  " + line for line in text.splitlines() if line))


def wireguard_export(values, rows):
    secret()
    if not rows or len(rows) != 1:
        raise missing("number")
    return shown(links.export_config(rows[0]["name"]), values)


def wireguard_import(values, rows):
    text, name = values.get("config-string", ""), "wireguard"
    if values.get("config-file"):
        import openros_winbox_shell_files as files
        name = values["config-file"].rpartition("/")[2]
        try:
            text = files.load(values["config-file"]).decode("utf-8")
        except UnicodeDecodeError:
            raise EngineError("the file is no WireGuard configuration") from None
    if not text:
        raise missing("config-file")
    taken, base = {row["name"] for row in links.view()[0]}, re.sub(r"[^A-Za-z0-9_-]", "-", name.partition(".")[0])[:13]
    if base == "wireguard" or base in taken:
        base = next(f"{base}{number}" for number in range(1, 1000) if f"{base}{number}" not in taken)
    act(links.import_config, text.replace("\\n", "\n"), base)
    links.forget()


def client_config(values, rows):
    secret()
    if not rows or len(rows) != 1:
        raise missing("number")
    config = links.net.load()
    row = next(row for row in links.peers(config) if row[".id"] == rows[0]["_key"])
    text = links.client_config(config, row)
    if not text:
        raise failed("the private key of this peer is not known here")
    return shown(text, values)


# ---- mesh ----
class MeshTrace(Tool):
    """The way through a mesh to an address."""
    columns = ("address", "time", "status")

    def start(self, values):
        if not values.get("address"):
            raise missing("address")
        meshes = [row["name"] for row in live().table("interface/mesh", True)]
        mesh = values.get("mesh") or (meshes[0] if len(meshes) == 1 else "")
        if mesh not in meshes:
            raise EngineError("input does not match any value of mesh")
        return {"mesh": mesh, "address": values["address"], "hoplimit": values.get("hoplimit")}

    def work(self, task):
        windows().mesh_trace(task)

    def found(self, alive):
        rows = []
        for task in self.updates(alive):
            rows = [{"address": row.get("hop") or "", "time": "" if row.get("ms") is None else f"{row['ms']}ms", "status": row["status"]}
                    for _, row in sorted(task.rows.items())]
        yield rows


COMMANDS = {
    "interface": {"monitor-traffic": monitor(traffic, True, {f"{fast}{side}-bits-per-second": bitrate for fast in ("", "fp-") for side in ("rx", "tx")}, "interface"),
                  "reset-counters": (reset_counters, ("numbers",)), "blink": ports_only("blink")},
    "interface/ethernet": {"monitor": monitor(port), "cable-test": monitor(cable), "reset-counters": (reset_counters, ("numbers",)),
                           "blink": ports_only("blink"), "reset-mac-address": ports_only("reset-mac-address")},
    "interface/bonding": {"monitor": monitor(bonding), "monitor-slaves": monitor(slaves, unnamed="bond")},
    "interface/bridge": {"monitor": monitor(bridge)}, "interface/bridge/port": {"monitor": monitor(bridge_port)},
    "interface/bridge/msti": {"monitor": monitor(instance)}, "interface/bridge/port/mst-override": {"monitor": monitor(instance)},
    "interface/bridge/filter": counted("interface/bridge/filter"), "interface/bridge/nat": counted("interface/bridge/nat"),
    "interface/macsec": {"monitor": monitor(macsec)},
    "interface/mesh": {"traceroute": (lambda values, rows: MeshTrace(values), ("mesh", "address"))},
    "interface/wireguard": {"wg-export": (wireguard_export, ("number",)), "wg-import": (wireguard_import, ("config-file",))},
    "interface/wireguard/peers": {"show-client-config": (client_config, ("number",))},
}
