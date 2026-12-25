# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox windows of parts that only some routers have: partitions, Btrfs disks, a display, an eSIM, port mappings."""
from datetime import datetime, timezone

import openros_btrfs as btrfs
import openros_sections as sections
from openros_winbox_extra_fields import NONE, any_of, button, chosen, none_of, said, typed
from openros_winbox_forms import (
    ABOUT, ENABLE, ENDED, F, INTERFACES, LINE, REMARK, T, W, command, default, dynamic, pair, seconds, static, text)

SLOTS, DISKS, VOLUMES, SUBVOLUMES = dynamic(92, 1), dynamic(79, 1), dynamic(79, 7), dynamic(79, 8)


def _refuse(sentence):
    def run(*_):
        raise ValueError(sentence)
    return run


def _moment(key):
    """Seconds since 1970 as the date and time a date field expects."""
    return lambda row: None if not row.get(key) else datetime.fromtimestamp(row[key], timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


# ---- Partition ----
def _slot(verb, done):
    def work(task):
        name = task.attrs.get("name")
        row = next((row for row in sections.read("partition") if row["name"] == name), None)
        if row is None:
            raise ValueError("Choose a saved configuration")
        task.answer.update(status="working")
        sections.change("partition", verb, {".id": row[".id"]})
        task.answer.update(status=done)
    return work


def _fallback(value, attrs):
    if value in ("next", "etherboot"):
        raise ValueError("Choose a saved configuration to fall back to")
    attrs["fallback-to"] = value


def _copy(title, name, verb, done, start):
    return command(title, "action", (92, 1), _slot(verb, done), [F(name, "enm", "ufe0001", "name", values=SLOTS)],
                   [F("Status", "string", "s1", "status", cols=10)], start=start, poll=start + 1, cancel=start + 2, autoclose=1)


PARTITION = W("Partition", [
    T("Partitions", "map", (92, 1), "partition", name="Partition", nameval="Name", nonaddable=1, ordered=1, prefix="part",
      run={4: "activate", 5: _refuse("OpenROS keeps saved configurations here and does not divide the disk")}, c=[
        F("Name", "string", "sfe0010", "name", min=1, width=100),
        F("Fallback To", "enm", "u4", "fallback-to", write=_fallback, width=100,
          values=pair(SLOTS, static(n4294967294="etherboot", n4294967295="next"))),
        F("Version", "string", "s5", "version", ro=1, width=150),
        F("Size", "number", "u1", "size", postfix="MiB", ro=1, read=lambda row: None if "size" not in row else str(-(-row["size"] >> 20))),
        REMARK, button("Activate", 4, nonglobal=1), button("", NONE, **{"global": 1}),
        F("active", "flag", "b2", "status", hint="A", read=lambda row: "true" if row.get("status") == "staged" else "false"),
        F("running", "flag", "b3", hint="R")]),
    T("Repartition", "doit", (92, 1), cmd=5, confirm="Change the number of partitions?", c=[F("Partitions", "number", "u1", max=8, min=1)]),
    _copy("Copy To", "Destination Partition", "save-config-to", "saved", 1),
    _copy("Save Config To", "Partition", "save-config-to", "saved", 6),
    _copy("Restore Config From", "Partition", "restore-config-from", "used after the next restart", 9),
], icon=33, pred=none_of(any_of({"type": "board", "re": 0, "value": "x86"}, {"type": "arch", "value": "smips"}, {"type": "arch", "value": "mmips"})),
    prio=999)


# ---- BTRFS ----
ERRORS = (("Write Errors", "Q78", "write-errors"), ("Read Errors", "Q79", "read-errors"), ("Flush Errors", "Q7a", "flush-errors"),
          ("Corruption Errors", "Q7b", "corruption-errors"), ("Generation Errors", "Q7c", "generation-errors"))
PROFILES = static(n0="Single", n1="Dup", n2="RAID0", n3="RAID1", n4="RAID1C3", n5="RAID1C4", n6="RAID10")


def _control(tool, action):
    return lambda request, reply, row: btrfs.control(row["uuid"], tool, action)


def _on(work, *fields):
    """A form that names a file system and more. The names come from the fields of that form."""
    def run(request, reply, row):
        values = said(request, *fields)
        if row is None or len(values) < len(fields):
            raise ValueError("Fill in every field")
        work(row["uuid"], *values.values())
    return run


def _balance(request, reply, row):
    btrfs.balance(row["uuid"], **{key: value.lower() for key, value in said(request, *BALANCE[1:]).items()})


def _where(name="Label"):
    return F(name, "enm", "ufe0001", values=VOLUMES)


def _disk(name, id, key):
    return F(name, "enm", id, key, values=DISKS)


ADD, TAKE, SWAP = [_where(), _disk("Device", "u2", "device")], [_where(), _disk("Device", "u1", "device")], [
    _where(), _disk("Device To Remove", "u1", "old"), _disk("Device To Add", "u2", "new")]
BALANCE = [_where(), *(F(name.title() + " Profile", "enm", id, name, values=PROFILES) for name, id in (("data", "u6"), ("metadata", "u7"), ("system", "u8")))]


def _other(key):
    return lambda row: (row.get(key) or {}).get("name")


NARROW = {"width": 60}
BTRFS = W("BTRFS", [
    T("BTRFS", "map", (79, 7), name="BTRFS", rows=btrfs.volumes, change=btrfs.change_volume, nameval="Label", nonaddable=1,
      run={1: _on(btrfs.add_device, ADD[1]), 2: _on(btrfs.remove_device, TAKE[1]), 3: _on(btrfs.replace_device, *SWAP[1:]),
           4: _control("replace", "cancel"), 10: _balance, 11: _control("balance", "cancel"), 20: _control("scrub", "start"),
           21: _control("scrub", "cancel")}, c=[
        ABOUT, F("Label", "string", "s1", "label", **NARROW), F("Default Subvolume", "enm", "u6", "default-subvolume", values=SUBVOLUMES, **NARROW),
        F("UUID", "string", "s2", "uuid", ro=1, **NARROW),
        F("Devs", "multinumber", "U5", "devs", [F("", "enm", values=default(0, "missing", DISKS))], ro=1, **NARROW),
        F("Spaces", "multistring", "S6e", "spaces", [F("", "string")], ro=1, **NARROW),
        *(F(name + " Status", "string", id, name.lower() + "-status", ro=1, **NARROW) for name, id in (("Balance", "s6f"), ("Replace", "s71"), ("Scrub", "s73"))),
        *(F(name, "multibignumber", id, key, [F("", "bignumber")], ro=1, **NARROW) for name, id, key in ERRORS),
        *({"name": name, "type": "contextmenu", "link": [{"dst": "Label"}], "open": "BTRFS", "tab": name} for name in (
            "Add Device", "Remove Device", "Replace Device", "Balance Start")),
        F("Missing Devs", "flag", "b9", "missing", hint="I"), F("Balancing", "flag", "b70", "balancing", hint="b"),
        F("Replacing", "flag", "b72", "replacing", hint="r"), F("Scrubbing", "flag", "b74", "scrubbing", hint="s"),
        button("Replace Cancel", 4), button("Balance Cancel", 11), button("Scrub Start", 20), button("Scrub Cancel", 21)]),
    *(T(name, "doit", (79, 7), cmd=number, hide=1, nonpublic=1, c=c) for name, number, c in (
        ("Add Device", 1, ADD), ("Remove Device", 2, TAKE), ("Replace Device", 3, SWAP), ("Balance Start", 10, BALANCE))),
    T("Subvolume", "map", (79, 8), name="Subvolume", rows=btrfs.subvolumes, change=btrfs.change_tree, nameval="Name", c=[
        ABOUT, F("Name", "string", "s2", "name", read=lambda row: row["leaf"], min=1, **NARROW), F("FS", "enm", "u1", "fs", values=VOLUMES, **NARROW),
        F("Parent", "enm", "ua", "parent", values=SUBVOLUMES, read=_other("parent-row"), **{"def": NONE}, opt=1, **NARROW),
        F("Mount", "bool", "b1a", "mount", **NARROW), F("Mountpoint", "string", "s1c", "mountpoint", **NARROW),
        F("Read Only", "bool", "bc", "read-only", **NARROW),
        F("Top Level", "enm", "ub", "top", values=SUBVOLUMES, read=_other("top-row"), opt=1, ro=1, **NARROW),
        F("Fullname", "string", "s19", "fullname", ro=1, **NARROW), F("UUID", "string", "s3", "uuid", ro=1, **NARROW),
        F("Received UUID", "string", "s5", "received-uuid", ro=1, **NARROW),
        F("Creation Date", "dateandtime", "u6", "creation-date", read=_moment("creation-date"), ro=1, **NARROW),
        F("Subvolume", "bignumber", "q7", "subvolume", ro=1, **NARROW), F("Generation", "bignumber", "q8", "generation", ro=1, **NARROW),
        F("Dead", "bool", "b17", ro=1, **NARROW), F("Snapshot", "bool", "b18", "snapshot", ro=1, **NARROW),
        F("Send Trans ID", "bignumber", "qd", "send-trans-id", ro=1, **NARROW),
        F("Send Time", "dateandtime", "ue", "send-time", read=_moment("send-time"), opt=1, ro=1, **NARROW),
        F("Receive Trans ID", "bignumber", "qf", "receive-trans-id", ro=1, **NARROW),
        F("Receive Time", "dateandtime", "u10", "receive-time", read=_moment("receive-time"), opt=1, ro=1, **NARROW),
        F("Snapshots", "multinumber", "U11", "snapshots", [F("", "enm", values=SUBVOLUMES)], ro=1,
          read=lambda row: ",".join(item["name"] for item in row["snapshots"]), **NARROW),
        F("Path", "string", "s12", "path", ro=1, **NARROW),
        F("Default", "flag", "b16", "default", hint="*"), F("Snapshot", "flag", "b18", "snapshot", hint="s"),
        F("Read Only", "flag", "bc", "read-only", hint="r"), F("Dead", "flag", "b17", hint="d"), F("Mounted", "flag", "b1b", "mount", hint="m")]),
    T("Transfer", "map", (79, 9), "disk/btrfs/transfer", name="Transfer", rows=btrfs.streams, change=btrfs.change_stream, nameval="Type", c=[
        F("Type", "enm", "u9", "type", values=static(n0="send", n1="receive"), **NARROW), F("FS", "enm", "ue", "fs", values=VOLUMES, **NARROW),
        F("Send Parent", "enm", "ua", "send-parent", values=SUBVOLUMES, **{"def": NONE}, opt=1, **NARROW),
        F("Send Subvolumes", "multinumber", "Ub", "send-subvolumes", [F("", "enm", values=SUBVOLUMES)], **NARROW),
        F("File", "string", "sc", "file", **NARROW), F("SSH Address", "string", "s14", **NARROW), F("SSH Receive Mount", "string", "s18", **NARROW),
        F("SSH Port", "number", "u15", max=65535, **NARROW), F("SSH User", "string", "s16", **NARROW),
        F("Bytes", "bigbytes", "qd", "bytes", ro=1, **NARROW), F("Status", "string", "sf", "status", ro=1, **NARROW)]),
], nonpublic=1, pred={"type": "syscap", "value": 21})


# ---- LCD ----
SCREENS = {"main": "main menu"}


def _whole(name, id, key, **attrs):
    """A time that the display keeps in whole seconds."""
    def write(value, out):
        out[key] = f"{round(seconds(value or '0'))}s"
    return F(name, "interval", id, key, write=write, **attrs)


def _backlight(request, reply, row):
    if sections.read("lcd")[0]["backlight"] != bool(request.has(1) and request.get(1)):
        sections.change("lcd", "backlight", {})


def _speed(row):
    from openros_display import _scale
    return None if row["max-speed"] == "auto" else str(_scale(row["max-speed"]))


def _link(name):
    return {"name": name, "type": "contextmenu", "link": [], "autostart": 1, "open": "LCD"}


def _boards():
    """The boards with a display, among them every CRS but a few models."""
    def board(value, re=0):
        return {"type": "board", "re": re, "value": value}
    plain = any_of({"type": "syscap", "value": 53}, {"type": "syscap", "value": 63}, board("CRS112-8P-4S"), board("CRS112-8G-4S"),
                   board("CRS418.*", 1), board("CCR1009-8G-1S"))
    return any_of(*(board("RB" + name) for name in ("2011UAS", "2011UiAS", "2011UAS-2HnD", "2011UiAS-2HnD", "2011UiAS-2HnD r2", "3011UiAS")),
                  board("CCR"), none_of(any_of(none_of(board("CRS")), none_of(none_of(plain)))))


DISPLAY = W("LCD", [
    T("LCD", "item", (124, 1), "lcd", run={1: "recalibrate", 4: _backlight}, c=[
        F("Enabled", "bool", "bfe000a", "enabled", inv=1), F("Touchscreen", "bool", "b6e", "touchscreen"), LINE,
        _whole("Backlight Timeout", "u65", "backlight-timeout", max=7200, min=300, opt=1), F("Read Only Mode", "bool", "b69", "read-only-mode"), LINE,
        F("Default Screen", "enm", "u6f", "default-screen", alias=SCREENS, values=static(
            n1="main menu", n2="interfaces", n3="stats", n4="stat slideshow", n5=" informative slideshow", n6="log", n7="stats all")),
        F("Time Interval", "enm", "u67", values=static("", "min", "hour", "daily", "weekly")),
        F("Color Scheme", "enm", "u72", "color-scheme", compact=1, radio=1, values=static("", "dark", "light")),
        F("Flip Screen", "bool", "b73", "flip-screen"), button("Recalibrate", 1),
        {**button("Backlight", 4, **{"global": 1}), "ok": "OK", "c": [F("Backlight", "bool", "b1")]},
        {**_link("Screens"), "tab": "LCD Screen List"}, {**_link("Interfaces"), "tab": "LCD Interface List"}]),
    T("Pin", "item", (124, 1), "lcd/pin", [F("Pin Number", "secret", "s6a", "pin-number"), F("Hide Pin Number", "bool", "b6b", "hide-pin-number")]),
    T("LCD Screen List", "map", (124, 2), "lcd/lcd-screen-list", name="LCD Screen", hide=1, nameval="Name", nonaddable=1, ordered=1, c=[
        F("Name", "string", "sc9", "name", ro=1, width=100), _whole("Timeout", "uca", "timeout", max=60, min=1, width=100), ENABLE, {"type": "preset"}]),
    T("LCD Interface List", "map", (124, 3), "lcd/lcd-interface-list", name="LCD Interface", ident="interface", run={1: "display"}, hide=1, nameval="Name", c=[
        F("Name", "enm", "ufe0001", "name", values=INTERFACES, width=180), F("Timeout", "number", "u12d", "timeout", max=60, min=1, postfix="s", width=60),
        F("Max Speed", "bigunit", "q12e", "max-speed", read=_speed, write=lambda value, out: out.update({"max-speed": value or "auto"}), opt=1, postfix="bps", width=100),
        ENABLE, {"type": "preset"}, {"type": "invalid"}, F("displayed", "flag", "b12f", "displayed", hint="D"), button("Display", 1),
        {**_link("Pages"), "tab": "LCD Page List"}]),
    T("LCD Page List", "map", (124, 4), "lcd/lcd-page-list", name="LCD Page", hide=1, nameval="Interfaces", c=[
        F("Interfaces", "multinumber", "U191", "interfaces", [F("", "enm", values=INTERFACES)], width=200), {"type": "preset"}]),
], icon=30, pred=_boards())


# ---- LTE eSIM ----
ESIM, MODEM = "interface/lte/esim", dynamic(20, 0, pred=typed("type", 58))


PORT = F("Interface", "enm", "ufe0001", "interface", values=MODEM)


def _on_modem(name):
    """OpenROS works with one modem, the one chosen in LTE Settings. A form that names another must not change this one."""
    import openros_cellular as cellular
    selected = cellular._selected()
    if selected and name != selected["name"]:
        raise ValueError("Choose the modem that is selected in LTE Settings")


def _profile(verb):
    def run(request, reply, row):
        sections.change(ESIM, verb, {".id": chosen((20, 128), request)[".id"]})
    return run


def _nickname(request, reply, row):
    sections.change(ESIM, "set", {".id": chosen((20, 128), request)[".id"], **said(request, F("Nickname", "string", "s2", "nickname"))})


def _refresh(request, reply, row):
    _on_modem(said(request, PORT).get("interface"))
    return sections.change(ESIM, "refresh", {})


def _provision(task):
    """Starting this command with a code is the consent that the console asks for by name."""
    _on_modem(task.attrs.get("interface"))
    task.answer.update(status="reading the card")
    card = sections.change(ESIM, "refresh", {})
    task.answer.update(status="downloading the profile")
    made = sections.change(ESIM, "provision", {"expected-eid": card["eid"], "activation-code": task.attrs.get("activation-code", ""), "accept-charges": "true"})
    task.answer.update(**{key: made.get(key, "") for key in ("spn", "profile-name", "iccid")}, status="done")
    if task.attrs.get("activate") == "true":
        sections.change(ESIM, "activate", {".id": made[".id"]})
        task.answer.update(status="done and active")


def _identity(request, reply, row):
    reply.add(0x20000000, 0xFE0010, _refresh(request, reply, row)["eid"])
    reply.add(0, ENDED, True)


CARD = W("LTE eSIM", [
    T("LTE eSIM", "map", (20, 128), ESIM, name="eSIM", nameval="Nickname", nonaddable=1, ro=1, c=[
        F("Interface", "enm", "u12", "interface", values=MODEM, width=50), F("Nickname", "string", "s8", "nickname", width=50),
        F("Profile Name", "string", "s2", "profile-name", width=80), F("SPN", "string", "s9", "spn", width=100),
        F("ICCID", "string", "sb", "iccid", width=150), F("Active", "flag", "ba", "active", hint="A"),
        {"name": "Set Nickname", "type": "contextmenu", "link": [{"dst": "Dummy ID"}], "open": "LTE eSIM", "tab": "Set Nickname"},
        button("Activate", 1013, (20, 61), nonglobal=1), button("Deactivate", 1012, (20, 61), nonglobal=1),
        button("Delete", 1016, (20, 61), confirm="Remove this profile from the card?", nonglobal=1)]),
    T("Set Nickname", "doit", (20, 61), cmd=1015, hide=1, nonpublic=1, run={
        1012: _profile("deactivate"), 1013: _profile("activate"), 1014: _refresh, 1015: _nickname, 1016: _profile("remove")}, c=[
        F("Dummy ID", "number", "ufe0001", nonpublic=1), F("Nickname", "string", "s2")]),
    T("Refresh Profile List", "doit", (20, 61), cmd=1014, c=[PORT]),
    command("Provision", "action", (20, 61), _provision, [
        PORT, F("Activation Code", "string", "s14", "activation-code", min=1), F("Activate", "bool", "b3", "activate"),
        F("Confirmation Code", "string", "s13", opt=1), F("SM-DP+Oid", "string", "s18", opt=1), LINE], [
        F("SPN", "string", "s9", "spn"), F("Profile Name", "string", "s2", "profile-name"), F("ICCID", "string", "sb", "iccid"),
        F("Status", "string", "sfe0010", "status")], start=1018, poll=1019, cancel=1020),
    T("eSIM ID", "action", (20, 61), startcmd=1017, pollcmd=1017, cancelcmd=1017, autorefresh=1000, request=[PORT], run={1017: _identity},
      c=[F("EID", "string", "sfe0010")]),
], nonpublic=1)


# ---- Port Mapping ----
def _outside():
    """The interface that faces the internet: the one member of the interface list WAN, as Quick Set makes it."""
    found = [row["interface"] for row in sections.read("interface/list/member") if row.get("list") == "WAN" and row.get("disabled") not in (True, "true")]
    if len(found) != 1:
        raise ValueError("Put the one interface that faces the internet in the interface list WAN" if not found else
                         "The interface list WAN has several interfaces. Add this mapping in the console")
    return found[0]


def _mapping(verb, attrs, row):
    if attrs.get("to-port") == "0" or verb == "add" and "to-port" not in attrs:
        attrs["to-port"] = attrs.get("port") or text(row and row["port"])
    if verb == "add":
        attrs = {"protocol": "tcp", **attrs, "interface": _outside(), "disabled": "false"}
    return sections.change("ip/port-mapping", verb, {**({".id": row[".id"]} if row else {}), **attrs})


def _joined(first, second, sep):
    return {"type": "concat", "first": first, "second": second, "sep": sep}


MAPPING = W("Port Mapping", [
    T("Port Mapping", "map", (120, 105), "ip/port-mapping", name="Port Mapping", change=_mapping,
      nameval=_joined("Port", _joined("To Address", "To Port", ":"), "->"), c=[
        F("Description", "string", "sfe0009", "description", width=150),
        F("Protocol", "enm", "u1", "protocol", compact=1, radio=1, values=static(n6="tcp", n17="udp"), width=65),
        F("Port", "number", "u2", "port", max=65535, width=80), LINE,
        F("To Address", "ipaddr", "u3", "to-address", width=120, zeroinvalid=1), F("To Port", "number", "u4", "to-port", max=65535, width=80)]),
], nonpublic=1, owner={"title": "Quick Set"})

WINDOWS = [MAPPING, CARD, DISPLAY, PARTITION, BTRFS]
