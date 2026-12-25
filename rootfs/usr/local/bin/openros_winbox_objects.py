# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""OpenROS management objects and typed adapters for authenticated M2 sessions.

Each write has an explicit field schema and a fixed CLI operation. No supplied
menu, command name, script, file path or executable reaches a subprocess.
"""
from __future__ import annotations

import hashlib
import ipaddress as ip
import json
import pwd
import openros_winbox_dhcp as dhcp
import openros_winbox_forms as forms
import openros_winbox_links as links
import openros_winbox_network as net
import openros_winbox_sections as sections
import openros_safemode as safe
import secrets
import socket
import subprocess
import sys
import time
import traceback
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from openros_facts import cpu_percent
from openros_management import ApiError, change, cli, rows_for
from openros_engine import WRITE_LOCK
from openros_network import command, load as network_config
from openros_winbox_codec import (
    M2, T_BOOL as B, T_DWORD as U, T_QWORD as Q, T_RAW as R, T_STRING as S,
    T_DWORD_ARRAY as UINTS, T_MESSAGE as MSG, T_MESSAGE_ARRAY as ARRAY,
    SYS_TO, SYS_FROM, SYS_TYPE, SYS_CMD, SYS_STATUS, SYS_ERRNO, SYS_ERRSTR, STD_ID,
)

GET, SET, LIST, ADD, REMOVE = 0xFE0002, 0xFE0003, 0xFE0004, 0xFE0005, 0xFE0006
ITEM_GET, ITEM_SET, SUBSCRIBE, UNSUBSCRIBE = 0xFE000D, 0xFE000E, 0xFE0012, 0xFE0013
OBJECTS, CURSOR, NEXT, DYNAMIC, INVALID, COMMENT = 0xFE0002, 0xFE0003, 0xFE0005, 0xFE0007, 0xFE0008, 0xFE0009
DISABLED, FINISHED, NAME, DEAD, LIMIT, COUNT = 0xFE000A, 0xFE000B, 0xFE0010, 0xFE0013, 0xFE0018, 0xFE0019
NO_ITEM, UNSUPPORTED, DUPLICATE, DENIED, FAILED = 0xFE0004, 0xFE0003, 0xFE0007, 0xFE0009, 0xFE0006
# A client that opens an empty form asks for the usual values of the table with this bit.
ASKS_FRESH, FRESH = 0x20000000, 0xFE001D
MAX_BODY = 54000
# Typed windows come last: they replace the generic form of the same table.
TABLES = {**sections.tables(), **{path: forms.base(path) for path in forms.tables()}}
ITEMS = sections.singles() | set(forms.items())
KINDS = {"ether": 1, "bridge": 12, "vlan": 30, "bond": 40, "wireguard": 70,
         "loopback": 80, "dummy": 81, "veth": 82, "vrf": 83, "macvlan": 84, "ipvlan": 85,
         **dict.fromkeys(("gre", "gretap", "erspan", "ipip", "sit", "ip6gre", "ip6tnl"), 86)}


class ObjectError(Exception):
    def __init__(self, message, code=FAILED):
        super().__init__(message)
        self.code = code


@dataclass
class Record:
    fields: M2
    data: dict

    @property
    def id(self):
        return self.fields.get(STD_ID)


def number(value):
    """Use real small numeric IDs for managed records, stable keys for kernel rows."""
    if isinstance(value, str) and value.startswith("*") and 1 <= len(value[1:]) <= 8:
        return int(value[1:], 16)
    return int.from_bytes(hashlib.sha256(str(value).encode()).digest()[:4], "big") & 0x7fffffff or 1


def text(msg, key, default=None):
    value = msg.one(S, key)
    if value is None:
        return default
    result = value.decode() if isinstance(value, bytes) else value
    if len(result) > 512 or not result.isprintable():
        raise ValueError("Invalid string value")
    return result


def ipv4(addr):
    return int.from_bytes(ip.IPv4Address(addr).packed, "little")


def dotted(value):
    return str(ip.IPv4Address(value.to_bytes(4, "little")))


def network(obj, key, prefix_key, cidr):
    parsed = ip.IPv4Interface(cidr)
    return obj.add(U, key, ipv4(parsed.ip)).add(U, prefix_key, ipv4(parsed.netmask))


def cidr(msg, key, mask_key):
    value = msg.one(U, key)
    if value is None:
        raise ValueError("An IPv4 address is required")
    mask = msg.one(U, mask_key, 0xFFFFFFFF)
    # Network fields normally use a netmask. Accept explicit prefix lengths
    # from clients when they cannot represent a contiguous mask.
    try:
        return str(ip.IPv4Interface(f"{dotted(value)}/{dotted(mask)}"))
    except ValueError:
        if mask > 32:
            raise
        return str(ip.IPv4Interface(f"{dotted(value)}/{mask}"))


def interface_rows():
    result = []
    for link in json.loads(command("ip", "-s", "-d", "-j", "link", "show")):
        ident, name = link["ifindex"], link["ifname"]
        info = link.get("linkinfo", {})
        kind = info.get("info_kind", link.get("link_type", "ether"))
        up = "UP" in link["flags"]
        running = up and link.get("operstate") in ("UP", "UNKNOWN")
        obj = M2().add(U, STD_ID, ident).add(S, NAME, name)
        obj.add(S, 0x10006, name).add(S, 0x10031, name).add(U, 0x10001, KINDS.get(kind, 0))
        obj.add(U, 0x10064, link["mtu"]).add(U, 0x10069, link["mtu"])
        obj.add(B, 0x1000E, running).add(B, DISABLED, not up).add(B, 0x10029, "master" in link)
        if link.get("address", "").count(":") == 5 and link.get("link_type") in ("ether", "loopback"):
            obj.add(R, 0x3E9, bytes.fromhex(link["address"].replace(":", "")))
        if kind == "vlan":
            obj.add(U, 0x7D1, info.get("info_data", {}).get("id", 0))
            if "link_index" in link:
                obj.add(U, 0x7D2, link["link_index"])
            elif link.get("link"):
                obj.add(U, 0x7D2, interface_id(link["link"]))
        for i, direction in enumerate(("rx", "tx")):
            stats = link.get("stats64", link.get("stats", {})).get(direction, {})
            for k, offset, typ in (("bytes", 0xFC, Q), ("packets", 0xFE, Q),
                                   ("dropped", 0xF8, U), ("errors", 0xFA, U)):
                if k in stats:
                    obj.add(typ, 0x10000 + offset + i, stats[k] & (0xffffffff if typ == U else 0xffffffffffffffff))
        result.append(Record(obj, {"name": name, "kind": kind}))
    return result


def interface_id(name):
    return forms.interfaces().get(name, 0xffffffff)


def interface_name(value):
    if not value or value > 0x7fffffff:
        raise ValueError("Invalid interface reference")
    name = next((name for name, number in forms.interfaces().items() if number == value), None)
    if name is None:
        raise ObjectError("Interface no longer exists", NO_ITEM)
    return name


def resource_data(obj):
    from openros_facts import resource
    from openros_winbox_shell_session import resources
    facts = resource()
    obj.add(U, 1, int(facts["uptime"])).add(U, 0x18, facts["cpus"]).add(U, 2, facts["memory"]).add(U, 3, facts["free-memory"])
    obj.add(S, 4, facts["cpu"]).add(U, 9, facts["load"])
    if facts["frequency"] is not None:
        obj.add(U, 5, facts["frequency"])
    obj.add(U, 0xA, min(facts["disk"] // 1024, 0xffffffff)).add(U, 0xB, min(facts["free-disk"] // 1024, 0xffffffff))
    obj.add(U, 0xC, int(time.time())).add(S, 0x16, facts["version"])
    obj.add(S, 0x1B, "OpenROS").add(S, 0x19, facts["name"]).add(S, 0x1A, facts["machine"])
    return resources(obj, facts)


def records(base):
    if base.startswith(forms.PREFIX):
        return forms.records(forms.path(base))
    if base.startswith(sections.PREFIX):
        return sections.records(base.removeprefix(sections.PREFIX))
    # The menus whose console and API commands still go through these views.
    for module in (links, dhcp, net):
        if base in module.MENUS:
            return module.records(base)
    raise ObjectError("Unknown object table", UNSUPPORTED)


def error(reply, code, reason):
    reply.add(U, SYS_STATUS, 2).add(U, SYS_ERRNO, code)
    return reply.add(S, SYS_ERRSTR, reason[:240])


@lru_cache(maxsize=1)
def _starts():
    return json.loads((Path(__file__).parent / "openros_fresh.json").read_text(encoding="utf-8"))


def fresh(path):
    """The values a new item of a table starts with. A window asks for them when somebody opens an empty form."""
    from openros_webfig import message
    names, found = forms.Names(), {}
    for code, value in _starts().get(",".join(map(str, path)), {}).items():
        if isinstance(value, dict) and "in" in value:
            numbers = names.table(value["in"])[1]
            value = [numbers.get(name) for name in value["names"]] if "names" in value else numbers.get(value["name"])
            if value is None or isinstance(value, list) and None in value:
                continue  # This router has no such item.
        found[code] = value
    return message(found)


def selected(rows, ident):
    found = [r for r in rows if r.id == ident]
    if len(found) != 1:
        raise ObjectError("No unique object with that ID", NO_ITEM)
    return found[0]


class ObjectService:
    """One client's cursor snapshots and subscriptions. No cross-client IDs."""

    def __init__(self):
        self.pages = {}
        self.subscriptions = {}
        self.next_poll = 0
        self.dirty = set()
        self.tasks = forms.Tasks()

    def list(self, path, base, req, rep):
        limit = min(req.one(U, LIMIT, 0) or 512, 512)
        cursor = req.one(U, CURSOR)
        page = self.pages.get(path)
        if cursor is not None and cursor not in (0, 0xFFFFFFFF):
            if page is None or cursor != page[0] or page[1] < time.monotonic():
                raise ObjectError("Unknown or expired page", NO_ITEM)
            _, _, rows, start = page
        else:
            rows = records(base)
            if req.has(STD_ID):
                if any(t == UINTS and k == STD_ID for t, k, _ in req.items):
                    wanted = set(req.one(UINTS, STD_ID))
                else:
                    ident = req.one(U, STD_ID)
                    wanted = {ident} if ident not in (0, 0xffffffff) else None
                if wanted is not None:
                    rows = [row for row in rows if row.id in wanted]
            start = 0
        objs, size = [], 0
        for index in range(start, min(len(rows), start + limit)):
            row = rows[index]
            obj = row.fields
            if forms.ordered(path):
                nxt = rows[index + 1].id if index + 1 < len(rows) else 0xFFFFFFFF
                obj = copy_fields(obj).add(U, NEXT, nxt)
            obj_size = len(obj.serialize()) + 6
            if size + obj_size > MAX_BODY:
                if not objs:
                    raise ObjectError("Object exceeds WinBox frame size")
                break
            objs.append(obj)
            size += obj_size
        rep.add(U, COUNT, len(rows))
        rep.add(ARRAY, OBJECTS, objs)
        if not start and req.one(U, 0xFE000C, 0) & ASKS_FRESH:
            rep.add(MSG, FRESH, fresh(path))
        start += len(objs)
        self.pages.pop(path, None)
        if start < len(rows):
            token = 1 + secrets.randbelow(0x7FFFFFFE)
            self.pages[path] = (token, time.monotonic() + 90, rows, start)
            rep.add(U, CURSOR, token)
        else:
            rep.add(B, FINISHED, True)
        return rep

    def handle(self, path, cmd, req, rep):
        try:
            return self.process(path, cmd, req, rep)
        except ObjectError as exc:
            return error(rep, exc.code, str(exc))
        except ApiError as exc:
            return error(rep, {403: DENIED, 404: NO_ITEM, 405: UNSUPPORTED}.get(exc.status, FAILED), str(exc))
        except (OSError, subprocess.SubprocessError):
            return error(rep, FAILED, "Management service unavailable")
        except ValueError as exc:
            return error(rep, FAILED, str(exc))
        except (TypeError, KeyError, IndexError, OverflowError, StopIteration, AttributeError) as exc:
            # A fault of ours. The log names the place only, since a message could hold a value.
            place = " < ".join(f"{Path(at.filename).name}:{at.lineno}" for at in reversed(traceback.extract_tb(exc.__traceback__)[-4:]))
            print("WinBox table", list(path), "failed:", type(exc).__name__, "at", place, file=sys.stderr, flush=True)
            return error(rep, FAILED, "Invalid object data")

    def process(self, path, cmd, req, rep):
        base = TABLES.get(path)
        if not base:
            raise ObjectError("Unknown object table", UNSUPPORTED)
        if forms.runs(path, cmd, req):
            return forms.run(self.tasks, path, cmd, req, rep)
        target = tuple(req.one(UINTS, SYS_FROM, []))
        key = path, target
        if cmd == UNSUBSCRIBE:
            self.subscriptions.pop(key, None)
            return rep
        if cmd == 0xFE0001:
            commands = [LIST, GET, SUBSCRIBE, UNSUBSCRIBE]
            if base in ITEMS:
                commands.append(ITEM_GET)
            writes = (forms.verbs(path) if base.startswith(forms.PREFIX)
                      else list(sections.commands(base.removeprefix(sections.PREFIX))))
            entries = [M2().add(B, 2, True).add(U, STD_ID, op).add(U, 1, 128 if op in writes else 64)
                       for op in commands + writes]
            return rep.add(ARRAY, OBJECTS, entries)
        if cmd == SUBSCRIBE:
            if key not in self.subscriptions and len(self.subscriptions) >= 32:
                raise ObjectError("Subscription limit reached")
            rows = records(base)
            self.subscriptions[key] = snapshot(rows)
            return rep
        if cmd == LIST:
            return self.list(path, base, req, rep)
        if cmd in (GET, ITEM_GET):
            if cmd == ITEM_GET and base.startswith(forms.PREFIX):
                found = forms.records(path, settings=True)
                if found:
                    rep.items.extend(found[0].fields.items)
                    return rep
            rows = records(base)
            if base in ITEMS:
                row = rows[0]
            else:
                ident = req.one(U, STD_ID)
                if ident in (None, 0xFFFFFFFF):
                    return rep.add(U, STD_ID, 0xFFFFFFFF).add(B, DISABLED, False)
                row = selected(rows, ident)
                if base == sections.PREFIX + "file":
                    sections.file_details(row)
            rep.items.extend(row.fields.items)
            return rep
        if base.startswith(forms.PREFIX):
            rep = forms.handle(path, cmd, req, rep)
            # A change can show in other windows of the same menu, so every open table is compared again.
            self.pages.pop(path, None)
            self.dirty.update(table for table, _ in self.subscriptions)
            return rep
        if base.startswith(sections.PREFIX):
            with safe.consistent(), WRITE_LOCK:
                result = sections.write(base.removeprefix(sections.PREFIX), cmd, req)
            self.pages.pop(path, None)
            self.dirty.add(path)
            if result is not None:
                rep.add(U, STD_ID, result)
            return rep
        raise ObjectError("Unsupported object operation", UNSUPPORTED)

    def notifications(self):
        """Diff current data so changes from CLI and other clients also reach subscribers."""
        now = time.monotonic()
        check = set(self.dirty)
        self.dirty.clear()
        if now >= self.next_poll:
            self.next_poll = now + 2
            check.update(path for path, _ in self.subscriptions)
        for path in check:
            keys = [key for key in self.subscriptions if key[0] == path]
            if not keys:
                continue
            try:
                rows = records(TABLES[path])
                current = snapshot(rows)
            except (ValueError, KeyError, ObjectError, OSError, subprocess.SubprocessError):
                continue
            for key in keys:
                old = self.subscriptions[key]
                self.subscriptions[key] = current
                changed = [row.fields for row in rows if current[row.id] != old.get(row.id)]
                changed.extend(M2().add(U, STD_ID, ident).add(U, DEAD, 1) for ident in old.keys() - current.keys())
                batch = []
                size = 0
                for obj in changed:
                    n = len(obj.serialize()) + 2
                    if size + n > MAX_BODY and batch:
                        yield event(key, batch, len(rows))
                        batch, size = [], 0
                    batch.append(obj)
                    size += n
                if batch:
                    yield event(key, batch, len(rows))


def copy_fields(obj):
    clone = M2()
    clone.items = list(obj.items)
    return clone


def snapshot(rows):
    return {r.id: hashlib.blake2s(r.fields.serialize(), digest_size=16).digest() for r in rows}


def event(key, batch, count):
    path, target = key
    return (M2().add(UINTS, SYS_TO, list(target)).add(UINTS, SYS_FROM, list(path))
            .add(U, SYS_TYPE, 1).add(U, COUNT, count).add(ARRAY, OBJECTS, batch))


def validate_fields(req, allowed):
    # Reject unknown data especially on firewall rules. Dropping a match from a
    # request could turn a narrow exception into a rule matching all traffic.
    for _, key, _ in req.items:
        if key >= 0xFF0000 or key in (STD_ID, 0xFE000C, 0xFE0026):
            continue
        if key not in allowed:
            raise ObjectError(f"Unsupported write field {key:#x}", UNSUPPORTED)
    for key in (DYNAMIC, INVALID):
        if req.one(B, key, False):
            raise ObjectError("Cannot configure a dynamic or invalid record", DENIED)


def edit_interface(cmd, req, existing):
    if cmd == ADD:
        validate_fields(req, {NAME, DISABLED, 0x10006, 0x10001, 0x7D1, 0x7D2})
        name = text(req, 0x10006, text(req, NAME, ""))
        kind = {12: "bridge", 30: "vlan", 40: "bonding", 70: "wireguard"}.get(req.one(U, 0x10001))
        if not kind or not name:
            raise ValueError("Expected a supported virtual interface type and name")
        args = ["interface", "add", kind, "name=" + name,
                "disabled=" + ("yes" if req.one(B, DISABLED, False) else "no")]
        if kind == "vlan":
            args += ["link=" + interface_name(req.one(U, 0x7D2)), f"vlan-id={req.one(U, 0x7D1)}"]
        cli(*args)
        return socket.if_nametoindex(name)
    name = existing.data["name"]
    if name == "lo":
        raise ObjectError("The loopback interface is reserved", DENIED)
    if cmd == REMOVE:
        if name not in network_config()["links"]:
            raise ObjectError("Cannot remove a physical or unmanaged interface", DENIED)
        cli("interface", "remove", name)
    return existing.id


def mutate(base, cmd, req):
    """A console or API change on one of the menus of records()."""
    for module in (links, dhcp, net):
        if base in module.MENUS:
            return module.mutate(base, cmd, req)
    raise ObjectError("Unknown object table", UNSUPPORTED)
