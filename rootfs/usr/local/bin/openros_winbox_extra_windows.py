# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox windows of the containers and apps, and of parts that only some boards have."""
import shlex
import time

import openros_sections as sections
from openros_winbox_extra_fields import (
    FILE_LISTS, G, NONE, NO_ITEMS, any_of, bare, button, chosen, field_is, files, graph, label, mebibytes, none_of, only, period, said, shown_only,
    slot, split, typed, when)
from openros_winbox_forms import (ABOUT, ENABLE, F, INTERFACES, LINE, REMARK, T, W, default, dynamic, optional, pair,
                                  seconds, static, tab, text)
from openros_winbox_extra_board import WINDOWS as BOARD
from openros_winbox_extra_dude import WINDOWS as DUDE
from openros_winbox_extra_dude_info import WINDOW as DUDE_INFO
from openros_winbox_extra_iot import WINDOWS as IOT
from openros_winbox_extra_switch import WINDOWS as SWITCH
from openros_winbox_services_windows import STEP, wizard

SIGNALS = ("HUP INT QUIT ILL TRAP ABTR BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT CHLD CONT STOP TSTP TTIN TTOU "
           "URG XCPU XFSZ VTALRM PROF WINCH IO PWR SYS").split()
SIGNAL = static(**{f"n{n}": f"{n}-SIG{name}" for n, name in enumerate(SIGNALS, 1)})
ACCESS = static(n0="rw", n1="ro", n2="rw,noexec", n3="ro,noexec")
CONTAINERS, APPS, MIB = dynamic(146, 1), (159, 1), 1 << 20


# ---- Container ----
def _state(row):
    if row.get("state") == "running" and row.get("healthcheck-status"):
        return {"starting": "7", "healthy": "8", "unhealthy": "9"}[row["healthcheck-status"]]
    return {"stopped": "0", "created": "0", "configured": "0", "exited": "0", "initialized": "1", "running": "2",
            "stopping": "3"}.get(row.get("state"))


def _signal(key):
    def read(row):
        number = text(row.get(key)).upper().removeprefix("SIG")
        number = SIGNALS.index(number) + 1 if number in SIGNALS else int(number) if number.isdecimal() else 0
        return f"{number}-SIG{SIGNALS[number - 1]}" if 0 < number <= len(SIGNALS) else None
    return read


def _environment(value, attrs):
    entries = [line for line in value.split("\n") if line]
    if any(line.startswith("!") for line in entries):
        raise ValueError("Use an environment list for a variable that is switched off")
    attrs["env"] = "\n".join(line if "=" in line else line + "=" for line in entries)


def _words(key):
    """A command line as the client lists it: one word in each entry."""
    return lambda row: "\n".join(shlex.split(row[key])) if row.get(key) else None


def _line(key):
    def write(value, attrs):
        attrs[key] = shlex.join(value.split("\n")) if value else ""
    return write


def _storage(row):
    """Temporary storage with its size in bytes, as the client sends it."""
    parts = [part.split(":") for part in text(row.get("tmpfs")).split(",") if part]
    return ",".join(f"{dst}:{int(size) * MIB}:{mode}" for dst, size, mode in parts)


def _store(value, attrs):
    entries = []
    for part in value.split(",") if value else ():
        dst, size, mode = (part.split(":") + ["", ""])[:3]
        size, mode = (size, mode) if size.isdecimal() else ("", size)
        entries.append(f"{dst}:{max(1, -(-int(size or 8 * MIB) // MIB))}:{mode or '1777'}")
    attrs["tmpfs"] = ",".join(entries)


def _cores(value, attrs):
    attrs["cpu-list"] = value.replace("cpu", "")


def _lists(path):
    def rows():
        return [{"name": name} for name in sorted({row["list"] for row in sections.read(path)})]
    return rows


def _layers():
    users = sections.read("container")
    return [{**row, "containers": ",".join(user["name"] for user in users if user["image"] == row["name"])}
            for row in sections.read("container/layers")]


def _operate(verb):
    def run(request, reply, row):
        sections.change("container", verb, {".id": chosen((146, 1), request)[".id"]})
    return run


IMAGE = (F("", "string", "s1", "file"), F("", "string", "s13", "remote-image"))


def _repull(request, reply, row):
    sections.change("container", "repull", {".id": chosen((146, 1), request)[".id"], **said(request, *IMAGE)})


def _file(name, id, key=None, kind=0, title=None, **attrs):
    """A path to a file or folder, once for each file list a client can have."""
    old = F("Old " + name, "string", id, key, title=title or name, on="oldfileman", values=files(True, kind), **attrs)
    return old, F(name, "string", id, key, on="newfileman", values=files(False, kind), **attrs)


def _health(kind, name, id, flag, now, **limits):
    """A health check option: what the image asks for, and what replaces it."""
    fixed = {key: value for key, value in limits.items() if key != "min"}
    key = "healthcheck-" + name.lower().replace(" ", "-")

    def write(value, attrs):
        attrs[key] = "" if value == "" else str(round(seconds(value)))
    return (F("Default Healthcheck " + name, kind, now, ro=1, **fixed),
            optional("Healthcheck " + name, flag, F("Healthcheck " + name, kind, id, **limits), key,
                     **({"write": write} if kind == "interval" else {})))


def _shared(name, *source):
    """Host folders inside the container, one field for each file list."""
    def field(title, old):
        return F(title, "multi", "M35", None, [split("", ":",
            F("Src", "string", "sca", inote="Host Path", min=1, values=files(old)),
            split("", ":", F("Dst", "string", "scb", inote="Container Path", min=1),
                  F("Mode", "enm", "ucd", inote="Access Mode", values=ACCESS)))],
            on="oldfileman" if old else "newfileman", width=100, **({"title": name} if old else {}))
    return field(name, False), field(name + " Old", True)


STATES = {"type": "numflag", "id": "u5", "_read": _state, "c": {
    str(n): [words, mark] for n, (words, mark) in enumerate((
        ("stopped", "S"), ("starting", "N"), ("running", "R"), ("stopping", "T"), ("downloading/extracting", "E"),
        ("deleting", "D"), ("download/extract failed", "F"), ("starting with healthcheck", "C"), ("healthy", "H"),
        ("unhealthy", "U")))}}

CONTAINER = [
    STATES, ABOUT,
    tab("General"),
    G("id", "number", "ufe0001", init=NONE, nonpublic=1, ro=1),
    F("Name", "string", "sfe0010", "name", width=120),
    {"type": "deck", "panes": [
        {"on": "oldfileman", "c": [F("Old File", "string", "s1", "file", title="File", on="new", opt=1, values=files(True, 0))]},
        {"on": "newfileman", "c": [F("File", "string", "s1", "file", on="new", opt=1, values=files(False, 0))]}]},
    F("Remote Image", "string", "s13", "remote-image", on="new", opt=1),
    F("Check Certificate", "bool", "b27", on="new"),
    *_file("Root Dir", "s11", kind=5, opt=1, width=100),
    optional("Layer Dir", "b2d", F("", "string", "s2c", values=files(False, 5)), on="newfileman"),
    optional("Old Layer Dir", "b2d", F("", "string", "s2c", values=files(True, 5)), title="Layer Dir", on="oldfileman"),
    LINE,
    F("Default Entrypoint", "string", "s3f", "default-entrypoint", ro=1),
    optional("Entrypoint", "b40", F("Entrypoint", "multistring", "S59", None, [F("", "multilinestring", lines=3)], _sep="\n"), "entrypoint",
             read=_words("entrypoint"), write=_line("entrypoint")),
    F("Default Cmd", "string", "s41", "default-cmd", ro=1),
    optional("Cmd", "b42", F("Cmd", "multistring", "S58", None, [F("", "multilinestring", lines=3)], _sep="\n"), "cmd",
             read=_words("cmd"), write=_line("cmd")),
    F("Default Shell", "string", "s47", ro=1),
    optional("Shell", "b48", F("Shell", "multistring", "S5a", None, [F("", "multilinestring", lines=3)], _sep="\n"), "shell",
             read=_words("shell"), write=_line("shell")),
    F("Default Workdir", "string", "s45", "default-workdir", ro=1),
    optional("Workdir", "b46", F("", "string", "sf"), "workdir"),
    F("Default User", "string", "s43", "default-user", ro=1),
    optional("User", "b44", F("", "string", "s16"), "user"),
    LINE,
    F("Privileged", "bool", "b5d"),
    F("Interface", "multinumber", "U25", "interface", [F("", "enm", values=dynamic(20, 0, pred=typed("type", 71)))], width=100),
    F("Hostname", "string", "sd", "hostname", opt=1),
    F("Domain Name", "string", "se", "domain-name", opt=1),
    F("Default DNS", "multi", "M56", None, [F("", "addr", allow="46", req=1)], ro=1),
    optional("DNS", "b57", F("DNS", "multi", "Mc", None, [F("", "addr", allow="46", req=1)]), "dns"),
    F("Hosts", "multi", "M3b", "hosts", [split("", ":", F("Host Name", "string", "s12d", inote="Host Name", min=1),
                                               F("Host Addr", "addr", "m12e", allow="46", inote="Host Address", req=1))]),
    LINE,
    *_shared("Mounts"),
    F("Mountlists", "multistring", "S30", "mountlists", [F("", "string", values=dynamic(146, 8))], width=100),
    mebibytes("Shm Size", "q50", "shm-size"),
    F("Tmpfs", "multi", "M46", "tmpfs", [split("", ":", F("Dst", "string", "s47", inote="Container Path", min=1),
        split("", ":", F("Size", "bigbytes", "q48", inote="Size"), F("Mode", "string", "s49", inote="Mode", min=1)))],
      read=_storage, write=_store),
    LINE,
    F("Env", "multi", "M4a", "env", [F("", "not", "bfe000a", None, [split("", "=",
        F("Key", "multilinestring", "s66", lines=10, min=1), F("Value", "string", "s67"))])], write=_environment, _sep="\n"),
    F("Envlists", "multistring", "S24", "envlists", [F("", "string", values=dynamic(146, 7))], width=100),
    F("Devices", "multi", "M4e", None, [split("", ":", F("HW Device", "enm", "ufa", inote="HW Device", values=dynamic(6, 2)),
        F("Container Dev Name", "string", "sfb", inote="Container /dev/name override", opt=1))], width=100),
    F("CPU List", "multinumber", "U39", "cpu-list", [F("", "enm", values=dynamic(24, 2))], write=_cores,
      read=lambda row: ",".join("cpu" + n for n in text(row.get("cpu-list")).split(",") if n)),
    mebibytes("Memory High", "q1a", "memory-high", opt=1, precise=1),
    mebibytes("Memory Max", "q53", "memory-max", opt=1, precise=1),
    mebibytes("Swap Max", "q5e", "swap-max", opt=1, precise=1),
    LINE,
    F("Logging", "bool", "b12", "logging"),
    F("Start On Boot", "bool", "b15", "start-on-boot"),
    F("Stop On Unhealthy", "bool", "b50", "stop-on-unhealthy"),
    F("Default Stop Signal", "enm", "u4d", "default-stop-signal", ro=1, values=SIGNAL, read=_signal("default-stop-signal")),
    optional("Stop Signal", "b4c", G("Stop Signal", "enm", "ub", init=15, values=SIGNAL), "stop-signal", read=_signal("stop-signal")),
    period("Stop Time", "u3e", "stop-time", **{"def": 10}),
    F("Restart Policy", "enm", "u4f", "restart-policy", alias={"on-failure": "on failure (non 0 exit code)"},
      values=static(n0="no", n1="on failure (non 0 exit code)", n2="always")),
    period("Restart Interval", "u1c", "restart-interval"),
    F("Restart Max Count", "number", "u52", "restart-max-count", opt=1),
    F("Restart Count", "number", "u51", "restart-count", ro=1),
    LINE,
    F("Tag", "string", "s3", "tag", ro=1, width=120),
    F("OS", "string", "s6", "os", ro=1),
    F("Arch", "string", "s7", "arch", ro=1),
    REMARK,
    tab("Healthcheck"),
    F("Healthcheck Status", "multilinestring", "s8c", "healthcheck-status", lines=10, mono=1, ro=1),
    F("Default Healthcheck Cmd", "multistring", "S82", None, [F("", "string")], ro=1),
    optional("Healthcheck Cmd", "b78", F("Healthcheck Cmd", "multistring", "S6e", None, [F("", "string")], _sep="\n"), "healthcheck-cmd",
             read=_words("healthcheck-cmd"), write=_line("healthcheck-cmd")),
    *_health("interval", "Interval", "u6f", "b79", "u83", min=1, scale=1000),
    *_health("interval", "Timeout", "u70", "b7a", "u84", min=1, scale=1000),
    *_health("interval", "Start Period", "u71", "b7b", "u85", scale=1000),
    *_health("interval", "Start Interval", "u72", "b7c", "u86", min=1, scale=1000),
    *_health("number", "Retries", "u73", "b7d", "u87", min=1),
    tab("Env Current"),
    F("Env Current", "multi", "M4b", None, [split("", "=", F("Key", "string", "s66", min=1), F("Value", "string", "s67"))], ro=1, width=100),
    tab("JSON"),
    F("Config JSON", "multilinestring", "s1e", lines=20, mono=1, ro=1, width=NONE),
    tab("Stats"),
    F("CPU Usage", "fixedpoint", "u38", "cpu-usage", postfix="%", ro=1, scale=10, width=100),
    F("Memory Current", "bigbytes", "q19", "memory-current", ro=1, width=100),
    F("Swap Current", "bigbytes", "q5f", "swap-current", ro=1, width=100),
    F("App Size", "bigbytes", "q54", "app-size", ro=1, width=100),
    F("Data Size", "bigbytes", "q55", "data-size", ro=1, width=100),
    graph("CPU Usage Graph", "CPU Usage", big=False), graph("Memory Usage Graph", "Memory Current"),
    graph("Swap Usage Graph", "Swap Current"), graph("Disk Usage Graph", "App Size", "Data Size"),
    F("Layers", "multituple", ro=1, c=[
        F("Layer Name", "multinumber", "U2b", "image", [F("", "enm", values=dynamic(146, 9))]),
        F("Layer Size", "multibignumber", "Q36", "app-size", [F("", "bigbytes")])]),
    button("Start", 2, (146,)), button("Stop", 3, (146,)), button("Restart", 8, (146,)),
    {"name": "Repull", "type": "contextmenu", "link": [{"dst": "id"}], "open": "Container", "tab": "Repull"},
    *FILE_LISTS,
    when("option", {"pred": {"type": "syscap", "value": 18}}, hide=1),
    when("new", field_is("id", "number", [NONE]), hidedynamicly=1),
]

LOCAL = "OpenROS does not download images. Put an archive of the image on the router"
OWN_STORE = "OpenROS keeps images and layers on its own storage"
CONFIG = [
    optional("Registry URL", "b133", F("", "string", "s12e"), **only("", LOCAL)),
    F("Registry Username", "string", "s130", **only("", LOCAL)),
    F("Registry Password", "secret", "s131"),
    *_file("Layer Dir", "s132", kind=5, **only("", OWN_STORE)),
    *_file("Tmp dir", "s12f", kind=5, **only("", OWN_STORE)),
    mebibytes("Memory High", "q12d", "total-memory-high", opt=1, precise=1),
    mebibytes("Memory Max", "q136", "total-memory-max", opt=1, precise=1),
    F("Memory Current", "bigbytes", "q135", "memory-current", ro=1),
    mebibytes("Swap Max", "q137", "total-swap-max", opt=1, precise=1),
    F("Swap Current", "bigbytes", "q138", "swap-current", ro=1),
    *FILE_LISTS,
]

# ---- App ----
TRAFFIC = {}


def _apps():
    """The applications with what WinBox shows of them: whether they run and how much they send and receive."""
    links = {row[".id"]: row for row in sections.read("app/network")}
    result = []
    for row in sections.read("app"):
        link, live = links.get(row[".id"], {}), row.get("state") == "running"
        row = {**row, "running": live, "disabled": not live, "custom": row["installed"], "network": "default",
               "default-network": row["name"] if row["installed"] else "", "ip": link.get("ip", ""),
               "command-lines": f"{row['name']}:{row['name']}:{row['image']}:", "cmds": link.get("cmds", "")}
        if "rx-bytes" in link:
            now = time.monotonic()
            before = TRAFFIC.get(row[".id"])
            TRAFFIC[row[".id"]] = now, link["rx-bytes"], link["tx-bytes"]
            if before and now - before[0] > .25:
                rates = [max(0, round((new - old) * 8 / (now - before[0]))) for new, old in zip(TRAFFIC[row[".id"]][1:], before[1:])]
                row.update({"rx-rate": rates[0], "tx-rate": rates[1]})
        result.append(row)
    return result


def _app(verb, attrs, row):
    """The original runs an app while it is enabled. OpenROS keeps start, pause and stop apart."""
    if verb == "enable":
        verb = "enable" if row.get("state") == "paused" else "setup"
    elif verb == "disable":
        if row.get("state") not in ("running", "paused"):
            return None
        verb = "stop"
    elif verb == "add" and "yaml" not in attrs:
        raise ValueError("Describe the app on the YAML tab: its name and one service with an image on this router")
    if verb == "set":
        wanted, attrs = attrs, {key: value for key, value in attrs.items() if text(value) != text(row.get(key, ""))}
        outgoing = attrs.pop("network-outgoing-access", None)
        if outgoing is not None:
            sections.change("app/network", "set", {".id": row[".id"], "allow-outgoing-access": outgoing})
        for key in attrs.keys() - {"yaml"}:
            raise ValueError(f"Change {key} on the YAML tab")
        if not attrs:
            return row if wanted else None
    return sections.change("app", verb, {**({".id": row[".id"]} if row else {}), **attrs})


def _operate_app(verb):
    def run(request, reply, row):
        sections.change("app", verb, {".id": chosen(APPS, request)[".id"]})
    return run


CATEGORIES = ("home-automation", "productivity", "storage", "monitoring", "networking", "communication", "development", "file-management")


def _categories():
    """The usual categories, then any other that an app on this router names."""
    names = sorted({row["category"] for row in sections.read("app") if row.get("category")}.difference(CATEGORIES))
    return [{".id": f"*{number:X}", "name": name} for number, name in enumerate((*CATEGORIES, *names), 1)]


def _apps_setup(page, values):
    if page == 3 and values.get("router-ip", "auto") != "auto":
        raise ValueError(NO_PORTS + ". Leave this at auto")
    if page == 1 and values.get("disk", "none") != "none":
        raise ValueError("OpenROS keeps app images on its own storage. Leave the disk at none")
    return page + 1 if page < 3 else None


def pairs(sep, *c, **attrs):
    return split("", sep, *c, **attrs)


SUITABLE = dynamic(79, 1, pred=none_of(any_of(
    none_of(slot("mounted", {"type": "bool", "value": 1})), none_of(any_of(typed("FS", 1), typed("FS", 15), typed("FS", 2))))))
APP_DISK, BRIDGES = default(NONE, "none", SUITABLE), dynamic(20, 0, pred=typed("type", 12))
HARDWARE = dynamic(6, 2)


def _required(old):
    return F("Required Mounts Old" if old else "Required Mounts", "multi", "M11", "required-files", [pairs(":",
        pairs(":", F("Name", "string", "sfe0010", inote="Name", ro=1),
              F("Src Path", "string", "sca", inote="Host Path", opt=1, values=files(old))),
        F("Dst Path", "string", "scb", inote="Container Path", min=1, ro=1))],
        **({"title": "Required Mounts"} if old else {}), max=0, on="oldfileman" if old else "newfileman")


def _extra(old):
    return F("Extra Mounts Old" if old else "Extra Mounts", "multi", "M12", None, [pairs(":",
        pairs(":", F("Name", "string", "sfe0010", inote="Containers that get this mount, all when empty", opt=1),
              F("Src", "string", "sca", inote="Host Path", min=1, values=files(old))),
        pairs(":", F("Dst", "string", "scb", inote="Container Path", min=1), F("Mode", "enm", "ucd", inote="Access Mode", values=ACCESS)))],
        **({"title": "Extra Mounts"} if old else {}), on="oldfileman" if old else "newfileman")


APPLICATION = [
    tab("General"), ABOUT, ENABLE,
    F("running", "flag", "b4", "running", hint="R"), F("custom", "flag", "b24", "custom", hint="c"),
    F("installed", "flag", "b29", "installed", hint="i"), F("from-app-store", "flag", "b25", hint="s"),
    G("id", "number", "ufe0001", init=NONE, nonpublic=1, ro=1),
    F("App Store Url", "string", "s26", ro=1),
    F("Name", "string", "sfe0010", "name", ro=1, width=120),
    F("Description", "string", "sfe0009", "description", ro=1, width=200),
    F("Project Page", "string", "s1", "project-page", ro=1, url=1),
    F("Category", "enm", "u2a", "category", ro=1, values=dynamic(159, 6), width=100),
    F("Status", "string", "s3", "status", ro=1, width=100),
    F("UI URL", "string", "s2", ro=1, url=1, width=200),
    F("Default Credentials", "multilinestring", "s1c", lines=3, mono=1, ro=1),
    *shown_only(optional("Auto Update", "b20", F("", "bool", "b21"), "auto-update")),
    F("Use HTTPS", "bool", "b22"),
    F("Default Network", "enm", "u16", "default-network", ro=1, values=dynamic(159, 3)),
    F("Network", "enm", "u17", values=pair(static(n4294967295="default"), dynamic(159, 3)), **only("default", "Network cannot be changed on OpenROS")),
    F("Network PVID", "number", "u23", max=4094, min=1),
    F("Network Outgoing Access", "bool", "b2d", "network-outgoing-access"),
    F("Interface", "enm", "u5", opt=1, ro=1, values=INTERFACES),
    F("IP Address", "ipaddr", "u8", "ip", opt=1, ro=1),
    LINE, label("OpenROS does not publish ports of an app"),
    F("Firewall Redirects", "multi", "M1d", None, [pairs(":",
        pairs(":", F("Port From", "number", "u1", inote="Port From", max=65535, min=1),
              F("Port To", "number", "u2", inote="Port To", max=65535, min=1)),
        pairs(":", F("Proto", "enm", "u3", inote="Protocol", values=static(n6="tcp", n17="udp")), F("Name", "string", "s4", inote="Name")))]),
    LINE,
    *shown_only(F("Container Command Lines", "multi", "M10", "command-lines", [pairs(":",
        pairs(":", F("Name", "string", "sfe0010", inote="Service Name", min=1, ro=1),
              F("ID", "enm", "ufe0001", inote="Container Name", ro=1, values=CONTAINERS)),
        pairs(":", F("Image", "string", "s1", inote="Container Image"), F("Cmd", "string", "s2", inote="Container Cmd", opt=1)))], max=0)),
    LINE, label("Mounts an app asks for"),
    *shown_only(_required(False), _required(True)),
    label("Further mounts of single containers or of all"),
    _extra(False), _extra(True),
    LINE, label("Variables, for one container or for all"),
    F("Environment", "multi", "M13", None, [F("", "not", "bfe000a", None, [pairs("=",
        pairs(":", F("Name", "string", "sfe0010", opt=1), F("Key", "string", "s1", min=1)), F("Val", "string", "s2"))])]),
    F("Variables To Use In Environment", "multi", "M1b", None, [pairs("=", F("Name", "string", "s1"), F("Value", "string", "s2"))], ro=1),
    F("Required HW Devices", "multi", "M27", None, [pairs(":",
        pairs(":", F("Match String", "string", "s1", inote="Match String", ro=1),
              F("", "enm", "u2", inote="Assumed HW Device", ro=1, values=default(NONE, "none", HARDWARE))),
        pairs(":", F("", "enm", "u3", inote="Set HW Device", values=default(NONE, "default", HARDWARE)),
              F("Container Dev Name", "string", "s4", inote="Container /dev/name override", ro=1)))], hideonempty=1, max=0),
    F("HW Device Access", "multi", "M28", None, [pairs(":", F("HW Device", "enm", "ufe0001", inote="Hardware device", values=HARDWARE),
        F("Container Dev Name", "string", "s4", inote="Container /dev/name override", opt=1))]),
    F("Secrets", "multi", "M2b", None, [pairs("=", F("Name", "string", "s1", inote="Name", ro=1),
        pairs("or", F("Value", "secret", "s2", inote="Value String", opt=1),
              F("File", "string", "s3", inote="Value Host File", opt=1, values=files(False))))], hideonempty=1, max=0, on="newfileman"),
    F("Configs", "multi", "M2c", None, [pairs("=", F("Name", "string", "s1", ro=1), F("Config", "multilinestring", "s2", lines=20, mono=1))],
      hideonempty=1, max=0, width=NONE),
    tab("YAML"),
    F("YAML", "multilinestring", "s9", "yaml", lines=20, mono=1, width=NONE),
    tab("Cmds"),
    F("Cmds", "multistring", "Sc", "cmds", [F("Cmd", "multilinestring", lines=3, mono=1)], ro=1, _sep="\n"),
    tab("Stats"),
    F("CPU Usage", "fixedpoint", "u15", "cpu-usage", postfix="%", ro=1, scale=10, width=100),
    F("Memory Current", "bigbytes", "qf", "memory-current", ro=1, width=100),
    F("Swap Current", "bigbytes", "q10", "swap-current", ro=1, width=100),
    F("App Size", "bigbytes", "q14", "app-size", ro=1, width=100),
    F("Data Size", "bigbytes", "q1f", "data-size", ro=1, width=100),
    F("Network Usage", "tuple", separate=1, c=[F("Network Tx", "bigbitrate", "q18", "tx-rate", lastcol=1, ro=1, width=80),
                                               F("Network Rx", "bigbitrate", "q19", "rx-rate", lastcol=1, ro=1, width=80)]),
    graph("CPU Usage Graph", "CPU Usage", big=False), graph("Memory Usage Graph", "Memory Current"),
    graph("Swap Usage Graph", "Swap Current"), graph("Disk Usage Graph", "App Size", "Data Size"),
    graph("Network Usage Graph", "Network Tx", "Network Rx"),
    button("Cleanup", 1, APPS, confirm="Stop the app and discard its temporary data?"), button("Update", 2, APPS), button("Restart", 3, APPS),
    {"type": "filter", "conds": [{"name": "installed", "on": "installed"}, {"name": "custom", "on": "custom"},
                                 {"name": "store", "on": "noncustom"}], "filteron": "Category", "values": static()},
    *FILE_LISTS,
    when("installed", field_is("installed", "bool", 1)), when("noncustom", field_is("custom", "bool", 0)),
    when("custom", field_is("custom", "bool", 1)),
]


def _folder(name, flag, id, key=None, **attrs):
    """A folder setting, once for each file list a client can have."""
    return [optional(("Old " if old else "") + name, flag, F("", "string", id, values=files(old, 5)), key, **attrs,
                     **({"title": name} if old else {})) for old in (False, True)]


NO_PORTS = "OpenROS publishes no ports of an app, so apps use no address of the router"
MEDIA = _folder("Media Path", "b6f", "s6e", **only("", "OpenROS keeps media in one folder of its own"))
DOWNLOAD = _folder("Download Path", "b79", "s78", "download-path",
                   read=lambda row: "" if row["download-path"] == row["assumed-download-path"] else row["download-path"])
APP_SETTINGS = [
    label("OpenROS keeps app images itself"),
    F("Disk", "enm", "u81", values=APP_DISK, **only("none", OWN_STORE)),
    LINE, label("Apps have a network of their own and no address in the LAN"),
    F("Assumed Lan Bridge", "enm", "u6c", opt=1, ro=1, values=INTERFACES, read=lambda row: "none"),
    optional("Lan Bridge", "b6b", F("", "enm", "u6a", values=BRIDGES), **only("", "Apps of OpenROS have a network of their own")),
    LINE,
    F("Assumed Router IP", "ipaddr", "u7f", opt=1, ro=1),
    optional("Router IP", "b7e", F("", "ipaddr", "u7d"), **only("", NO_PORTS)),
    LINE,
    F("Assumed Media Path", "string", "s70", "assumed-media-path", opt=1, ro=1),
    {"type": "deck", "panes": [{"on": "newfileman", "c": [MEDIA[0]]}, {"on": "oldfileman", "c": [MEDIA[1]]}]},
    F("Assumed Download Path", "string", "s7a", "assumed-download-path", opt=1, ro=1),
    dict(DOWNLOAD[0], on="newfileman"), dict(DOWNLOAD[1], on="oldfileman"),
    LINE,
    F("Show In Webfig", "bool", "b80", "show-in-webfig"),
    F("Auto Update", "bool", "b83", "auto-update"),
    F("Certificate Status", "string", "s85", ro=1, read=lambda row: ""),
    F("Certificate", "enm", "u84", ro=1, values=default(NONE, "none", dynamic(19, 1)), read=lambda row: "none"),
    F("Registry Mirrors", "multituple", sep="->", c=[F("Src", "multistring", "S7b", None, [F("", "string", min=1)], **only(NO_ITEMS, LOCAL)),
                                                     F("Dst", "multistring", "S7c", None, [F("", "string", min=1)], **only(NO_ITEMS, LOCAL))]),
    F("App Store Urls", "multistring", "S67", None, [F("", "string", min=1)], **only(NO_ITEMS, LOCAL)),
    *FILE_LISTS,
]
APP_SETUP = [
    tab("Disk for apps"), label("OpenROS keeps app images itself. Leave this at none"),
    F("Apps Disk", "enm", "u81", "disk", values=APP_DISK),
    tab("LAN bridge"), label("Not used: apps have a network of their own"),
    F("Lan Bridge", "enm", "u6a", values=BRIDGES),
    tab("Address of this router"), label("OpenROS does not publish ports of an app"),
    F("Router IP", "union", None, "router-ip", [F("", "ipaddr", "u7d", zeroinvalid=1), F("", "enm", "u82", values=dynamic(159, 5))], single=1),
]


WINDOWS = [
    W("Container", [
        T("Container", "map", (146, 1), "container", CONTAINER, name="Container", nameval="Name", refetchonopen=8, refreshfilter=2),
        T("Repull", "doit", (146,), run={2: _operate("start"), 3: _operate("stop"), 8: _operate("restart"), 4: _repull}, cmd=4, hide=1, c=[
            F("id", "number", "ufe0001", nonpublic=1),
            F("Old File", "opt", None, None, [F("", "string", "s1", values=files(True, 0))], title="File", on="oldfileman"),
            F("File", "opt", None, None, [F("", "string", "s1", values=files(False, 0))], on="newfileman"),
            F("Remote Image", "opt", None, None, [F("", "string", "s13")]), *FILE_LISTS]),
        T("Config", "item", (146, 5), "container/config", CONFIG),
        T("Mounts", "map", (146, 4), "container/mounts", name="Mount", c=[
            ENABLE,
            F("List", "string", "sfe0010", "list", values=dynamic(146, 8), width=100),
            F("Old Src", "string", "sca", "src", title="Src", on="oldfileman", values=files(True), width=100),
            F("Src", "string", "sca", "src", on="newfileman", values=files(False), width=100),
            F("Dst", "string", "scb", "dst", width=100),
            F("Mode", "enm", "ucd", "mode", values=ACCESS, width=100),
            REMARK, *FILE_LISTS]),
        bare((146, 8), _lists("container/mounts"), nameval="Name"),
        T("Envs", "map", (146, 3), "container/envs", name="Env", nameval="List", c=[
            ENABLE,
            F("List", "string", "sfe0010", "list", values=dynamic(146, 7), width=100),
            F("Key", "string", "s66", "key", width=100),
            F("Value", "string", "s67", "value", width=100),
            REMARK]),
        bare((146, 7), _lists("container/envs"), nameval="Name"),
        T("Log", "map", (146, 6), "container/log", name="Log Entry", autostart=1, logstyle=1, nameval="Message", ordered=1, ro=1, c=[
            F("Time", "dateandtime", "u190", "time", width=130),
            F("Container", "enm", "u191", "container", values=CONTAINERS, width=115),
            F("Message", "string", "s192", "message", width=1000)]),
        T("Layers", "map", (146, 9), rows=_layers, name="Layer", nameval="Name", ro=1, c=[
            F("Name", "string", "sfe0010", "name", width=100),
            F("Layer Dir", "string", "s1f6", width=100),
            F("Size", "union", None, "bytes", [F("", "bigbytes", "q1f7"),
                                               F("", "enm", "u1fa", values=static(n0="Unvavailable", n1="Pending", n2="Ready"))], single=1, width=100),
            F("Type", "enm", "u1f9", "type", values=static(n0="Layer", n1="Root Dir", n2="User Data"), width=50,
              read=lambda row: "Layer"),
            F("Containers", "multinumber", "U1f8", "containers", [F("", "enm", values=CONTAINERS)], width=100)]),
    ], icon=14, prio=999),
    W("App", [
        T("App", "map", APPS, "app", APPLICATION, name="App", nameval="Name", refetchonopen=8, refreshfilter=2, rows=_apps, change=_app,
          run={1: _operate_app("cleanup"), 2: _operate_app("update"), 3: _operate_app("restart")}),
        T("Setup", "setup", (159, 2), rows=list, _shares=1, run={STEP: wizard(APP_SETUP, _apps_setup)}, c=APP_SETUP),
        T("Settings", "item", (159, 2), "app/settings", APP_SETTINGS),
        T("Network", "map", (159, 3), "app/network", name="Network", nameval="Name", nonaddable=1, ro=1, c=[
            F("invalid", "flag", "bfe0008", hint="I"), F("external", "flag", "bd1", hint="e"),
            F("Name", "string", "sfe0010", "name", width=100),
            F("Allow Outgoing Access", "bool", "bcb", "allow-outgoing-access"),
            F("Network", "ipaddr", "uc8", opt=1, ro=1, width=90), F("IP", "ipaddr", "ucd", opt=1, ro=1, width=90),
            F("Status", "string", "sca", "status", ro=1, width=100),
            F("Interface", "enm", "ucc", ro=1, values=INTERFACES, width=100),
            F("Used IPs", "multituple", ro=1, sep=":", width=300, c=[F("IP", "multiipaddr", "Uc9", "ip", [F("", "ipaddr")]),
                                                                    F("Name", "multistring", "Sce", "name", [F("", "string")])]),
            F("Cmds", "multistring", "Scf", "cmds", [F("Cmd", "multilinestring", lines=4, mono=1)], ro=1, width=300, _sep="\n")]),
        bare((159, 5), lambda: [{".id": "*1", "name": "auto"}], nameval="Name"), bare((159, 6), _categories, nameval="Name"),
    ], icon=14, pred={"type": "syscap", "value": 112}, prio=999),
    *DUDE, DUDE_INFO, *IOT, *BOARD, *SWITCH,
]
