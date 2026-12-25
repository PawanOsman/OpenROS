# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Inventory of packaged MIB text and opt-in checks of the local SNMP agent."""
from datetime import datetime, timezone
import ipaddress as ip
import json
from pathlib import Path
import pwd
import re
import socket
import subprocess
import sys
import time
from tempfile import TemporaryDirectory

import openros_extras as extras
import openros_snmp as snmp
import openros_storage as storage
import openros_provider as provider

NODES = "dude/mibs/mib-node"
MODULES = "dude/mibs/mib-module"
PROFILES = "dude/snmp-profiles"
LAST = Path("/run/openros-dude-snmp.json")
DEVICE_FIELDS = {"port", "community", "security", "auth-method", "auth-password", "crypt-method", "crypt-password"}
SECRET_FIELDS = {PROFILES: {"auth-password", "crypt-password"}}
SCHEMAS = {
    NODES: ("", "!name !parent !number !modules !type !access !status !description !hint !unit !default-value "
            "!indexes !augments !varbinds !ranges !enums !oid !syntax"),
    MODULES: ("", "!name !imports !missing-imports !nodes !file !resolved !unresolved !omitted-nodes !conventions"),
    PROFILES: ("add set remove refresh", "*name identity-id version #tries #try-timeout #poll-interval interface #port community "
                                         "security auth-method auth-password crypt-method crypt-password !status !uptime-ticks !time "
                                         "!in-octets !out-octets !in-errors !out-errors !in-rate !out-rate "
                                         "!if-index !if-type !if-speed !if-oper-status !if-admin-status !if-mtu !elapsed-ms"),
}
DEFAULTS = {PROFILES: {"version": "2c", "tries": 1, "try-timeout": 1}}
HINTS = {
    NODES: "Object definitions in installed MIB text. Numeric OIDs require a resolvable local parent or unambiguous import. Unknown values remain blank.",
    MODULES: "Installed text modules and their import dependencies. No downloading or compiling external modules.",
    PROFILES: "Enter a community for the SNMP probes of devices, or an SNMP Community ID to check this router. Version 1, 2c or 3. Poll interval is in seconds (30–3600, 0 for manual). Refresh checks managed loopback SNMP "
              "uptime and optional local interface status, type, MTU and bit rate. Results become stale in five minutes.",
}
DECLARATION = re.compile(
    r"(?m)^[ \t]*([\w-]+)\s+(OBJECT-TYPE|OBJECT\s+IDENTIFIER|OBJECT-IDENTITY|MODULE-IDENTITY|"
    r"NOTIFICATION-TYPE|OBJECT-GROUP|NOTIFICATION-GROUP|MODULE-COMPLIANCE|TRAP-TYPE|AGENT-CAPABILITIES)\b")
ASSIGN = re.compile(r"::=\s*\{([^{}]{1,2048})\}")
ARC = re.compile(r"(?:(?:([A-Za-z][\w-]*)\s*\(\s*(\d{1,10})\s*\))|(\d{1,10})|([A-Za-z][\w-]*))(?=\s|\Z)")
QUOTED = re.compile(r'"(?:[^"]|"")*"')


def _assignment(text, kind):
    if kind == "TRAP-TYPE":
        # SMIv1 enterprise-specific trap to SMIv2 notification OID (RFC 3584).
        enterprise = _field(text, r"\bENTERPRISE\s+([A-Za-z][\w-]*)")
        match = re.search(r"::=\s*(\d{1,10})\b", text)
        if match and enterprise and int(match[1]) <= 0x7fffffff:
            return match.start(), enterprise, (0, int(match[1])), enterprise + ".0"
        return None
    match = ASSIGN.search(text)
    if not match:
        return None
    path, pos, anchor, arcs, labels = match[1].strip(), 0, "", [], []
    while pos < len(path):
        token = ARC.match(path, pos)
        if not token or len(labels) >= 128:
            return None
        if token[4]:
            if pos:
                return None
            anchor = token[4]
        else:
            number = int(token[2] or token[3])
            if number > 0xffffffff:
                return None
            arcs.append(number)
        labels.append(token[1] or token[4] or "")
        pos = token.end()
        while pos < len(path) and path[pos].isspace():
            pos += 1
    if len(labels) < 2:
        return None
    parent = labels[-2] or ".".join(([anchor] if anchor else []) + list(map(str, arcs[:-1])))
    return match.start(), anchor, tuple(arcs), parent


def _field(text, expression, limit=1024):
    match = re.search(expression, text)
    return " ".join(match[1].split())[:limit] if match else ""


def _literal(masked, text, field):
    # Preserve offsets while ignoring keywords embedded in other quoted strings.
    marker = re.search(r"\b" + field + r"\b", masked)
    if marker:
        quoted = QUOTED.match(text[marker.end():].lstrip())
        if quoted:
            return " ".join(quoted[0][1:-1].replace('""', '"').split())[:1024]
    return ""


def _syntax(details):
    match = re.search(r"(?ms)^[ \t]*SYNTAX[ \t]+(.+?)(?=\n[ \t]*(?:UNITS|MAX-ACCESS|MIN-ACCESS|"
                      r"ACCESS|STATUS|DESCRIPTION|REFERENCE|INDEX|AUGMENTS|DEFVAL|::=)\b|\Z)", details)
    return " ".join(match[1].split())[:1024] if match else ""


def _constraints(syntax):
    enums = _field(syntax, r"\{([^{}]+)\}")
    ranges = "" if enums else _field(syntax, r"\((?:SIZE\s*\()?\s*([0-9A-Za-z.+\-|\s]+)\)")
    return {"ranges": ranges, "enums": enums}


def _imports(text):
    source = re.search(r"\bIMPORTS\b([^;]*);", text)
    result = {}
    if source:
        start = 0
        for group in re.finditer(r"\bFROM\s+([\w-]+)", source[1]):
            for name in re.findall(r"[\w-]+", source[1][start:group.start()]):
                result[name] = group[1]
            start = group.end()
    return result


def _resolve(nodes, dependencies, conventions):
    # Do not join equally named definitions from unrelated modules.
    roots = {"ccitt": "0", "itu-t": "0", "iso": "1", "joint-iso-ccitt": "2", "joint-iso-itu-t": "2",
             "org": "1.3", "dod": "1.3.6", "internet": "1.3.6.1",
             "directory": "1.3.6.1.1", "mgmt": "1.3.6.1.2", "mib-2": "1.3.6.1.2.1",
             "experimental": "1.3.6.1.3", "private": "1.3.6.1.4", "enterprises": "1.3.6.1.4.1",
             "security": "1.3.6.1.5", "snmpV2": "1.3.6.1.6", "snmpModules": "1.3.6.1.6.3"}
    by_name = {(row["modules"], row["name"]): row for row in nodes}
    resolved = {}

    def resolve(module, name, visited):
        key = module, name
        if key in resolved:
            return resolved[key]
        if key in visited or len(visited) >= 64:
            return ""
        if key not in by_name:
            if module in ("SNMPv2-SMI", "RFC1155-SMI", "RFC1213-MIB") or roots.get(name) in ("0", "1", "2"):
                return roots.get(name, "")
            return ""
        row = by_name[key]
        parent = row["_anchor"]
        parts = []
        if parent:
            prefix = resolve(dependencies[module].get(parent, module), parent, visited | {key})
            if not prefix:
                return ""
            parts.extend(prefix.split("."))
        parts.extend(map(str, row["_arcs"]))
        if len(parts) > 128 or int(parts[0]) > 2 or (int(parts[0]) < 2 and int(parts[1]) > 39):
            return ""
        resolved[key] = ".".join(parts)
        return resolved[key]

    for row in nodes:
        module = row["modules"]
        row["oid"] = resolve(module, row["name"], set())
        if row["augments"] and not row["indexes"]:
            base = row["augments"]
            target = by_name.get((dependencies[module].get(base, module), base))
            if target and not target["augments"]:
                row["indexes"] = target["indexes"]
        syntax = row["syntax"]
        seen = set()
        while syntax and len(seen) < 8:
            name = syntax.split()[0]
            module = dependencies.get(module, {}).get(name, module)
            key = module, name
            if key in seen or key not in conventions:
                break
            seen.add(key)
            inherited, hint = conventions[key]
            row["hint"] = row["hint"] or hint
            for prop, value in _constraints(inherited).items():
                row[prop] = row[prop] or value
            syntax = inherited
    for row in nodes:
        del row["_anchor"], row["_arcs"]


def _catalog():
    modules, nodes = {}, []
    dependencies, conventions = {}, {}
    size = 0
    directory = Path("/usr/share/snmp/mibs")
    files = list(directory.glob("*"))
    for subdir in ("iana", "ietf"):
        if not (directory / subdir).is_symlink():
            files.extend((directory / subdir).glob("*"))
    for file in sorted(files):
        if not file.is_file() or file.is_symlink():
            continue
        try:
            data = storage._read(file, 1 << 20)
        except (ValueError, OSError):
            continue
        size += len(data)
        if size > 8 << 20 or len(modules) >= 128:
            break
        text = re.sub(r'(?m)"(?:[^"]|"")*"|--[^\n]*', lambda m: "" if m[0].startswith("--") else m[0],
                      data.decode("utf-8", "replace"))
        masked = QUOTED.sub(lambda m: " " * len(m[0]), text)
        module = _field(masked, r"(?m)^[ \t]*([\w-]+)\s+DEFINITIONS\s*::=")
        if not module or module in modules:
            continue
        dependencies[module] = _imports(masked)
        parents = sorted(set(dependencies[module].values()))
        definitions = list(re.finditer(r"(?m)^[ \t]*([\w-]+)\s*::=\s*TEXTUAL-CONVENTION\b", masked))
        for i, match in enumerate(definitions):
            limit = definitions[i+1].start() if i+1 < len(definitions) else len(text)
            block = masked[match.end():min(match.end()+16384, limit)]
            boundary = DECLARATION.search(block)
            if boundary:
                block = block[:boundary.start()]
            body = text[match.end():match.end()+len(block)]
            conventions[module, match[1]] = (_syntax(block), _literal(block, body, "DISPLAY-HINT"))
        declarations = list(DECLARATION.finditer(masked))
        begin = len(nodes)
        for i, start in enumerate(declarations):
            if len(nodes) >= 8192:
                break
            end = declarations[i+1].start() if i+1 < len(declarations) else len(text)
            block = masked[start.end():min(end, start.end()+32768)]
            address = _assignment(block, start[2])
            if not address:
                continue
            offset, anchor, arcs, parent = address
            details = block[:offset]
            body = text[start.end():start.end()+offset]
            syntax = _syntax(details)
            marker = re.search(r"\bDEFVAL\b", details)
            default = _field(body[marker.end():], r"^\s*\{((?:[^{}]|\{[^{}]*\})*)\}") if marker else ""
            nodes.append(extras._row(NODES, (module, start[1]), name=start[1], parent=parent,
                                    number=arcs[-1], modules=module, _anchor=anchor, _arcs=arcs,
                                    type=_field(details, r"\bSYNTAX\s+([\w-]+)") or start[2],
                                    syntax=syntax, hint=_literal(details, body, "DISPLAY-HINT"),
                                    access=_field(details, r"\b(?:MAX-)?ACCESS\s+([\w-]+)"),
                                    status=_field(details, r"\bSTATUS\s+([\w-]+)"),
                                    description=_literal(details, body, "DESCRIPTION"),
                                    unit=_literal(details, body, "UNITS"),
                                    indexes=_field(details, r"\bINDEX\s*\{([^}]+)\}"),
                                    augments=_field(details, r"\bAUGMENTS\s*\{([^}]+)\}"),
                                    varbinds=_field(details, r"\b(?:OBJECTS|VARIABLES|NOTIFICATIONS)\s*\{([^}]+)\}"),
                                    **_constraints(syntax), **{"default-value": default}))
        modules[module] = parents, file.name, len(declarations), len(definitions), nodes[begin:]
    _resolve(nodes, dependencies, conventions)
    rows = []
    for name, (parents, filename, count, types, parsed) in modules.items():
        resolved = sum(bool(r["oid"]) for r in parsed)
        rows.append(extras._row(MODULES, name, name=name, imports=",".join(parents), nodes=len(parsed),
                                file=filename, conventions=types, resolved=resolved, unresolved=len(parsed)-resolved,
                                **{"missing-imports": ",".join(p for p in parents if p not in modules),
                                   "omitted-nodes": count-len(parsed)}))
    return rows, nodes


def validate(tables):
    for profile in tables[PROFILES]:
        if profile.get("poll-interval",0) and not 30<=profile["poll-interval"]<=3600:
            raise ValueError("Choose manual refresh or a polling period between 30 and 3600 seconds")
        if profile.get("interface") and not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._:-]{0,14}", profile["interface"]):
            raise ValueError("Choose a simple local interface name")
        if "identity-id" not in profile:
            _device_profile(profile)
            continue
        if profile.keys() & DEVICE_FIELDS:
            raise ValueError("Use an SNMP identity of this router or credentials for other devices, not both")
        if (profile["version"] not in ("2c", "3") or not re.fullmatch(r"\*[0-9A-F]{8}", profile["identity-id"])
                or not 1 <= profile["tries"] <= 2 or not 1 <= profile["try-timeout"] <= 2):
            raise ValueError("Use an SNMP identity record ID, version 2c or 3, 1–2 tries and a 1–2 second timeout")


def _device_profile(profile):
    """How the SNMP probes of the Dude reach a device."""
    if profile.get("poll-interval") or profile.get("interface"):
        raise ValueError("Polling and an interface need an SNMP identity of this router")
    if (profile["version"] not in ("1", "2c", "3") or not 1 <= profile["tries"] <= 10 or not 1 <= profile["try-timeout"] <= 10
            or not 1 <= profile.get("port", 161) <= 65535):
        raise ValueError("Use version 1, 2c or 3, 1–10 tries, a timeout of 1–10 seconds and a port")
    for key in ("community", "auth-password", "crypt-password"):
        value = profile.get(key, "")
        if value and not re.fullmatch(r"[!#-\[\]-~]{1,64}", value):
            raise ValueError("Use up to 64 printable characters without spaces, quotes or backslashes for " + key)
    security = profile.get("security", "none")
    if (security not in ("none", "authorize", "private") or profile.get("auth-method", "sha1") not in ("md5", "sha1")
            or profile.get("crypt-method", "aes") not in ("des", "aes")):
        raise ValueError("Choose security none, authorize or private with md5 or sha1, and des or aes")
    if profile["version"] == "3":
        needed = {"none": (), "authorize": ("auth-password",), "private": ("auth-password", "crypt-password")}[security]
        if not profile.get("community") or any(len(profile.get(key, "")) < 8 for key in needed):
            raise ValueError("Version 3 needs a user name as community and passwords of at least 8 characters")


def _poll(profile):
    if "identity-id" not in profile:
        raise ValueError("This profile is for the SNMP probes of devices. Add a service with such a probe to use it")
    fields = {"uptime-ticks": ".1.3.6.1.2.1.1.3.0"}
    name = profile.get("interface")
    if name:
        index = socket.if_nametoindex(name)
        for column, key in ((1, "if-index"), (3, "if-type"), (4, "if-mtu"), (5, "if-speed"),
                            (7, "if-admin-status"), (8, "if-oper-status")):
            fields[key] = f".1.3.6.1.2.1.2.2.1.{column}.{index}"
        fields["if-high-speed"] = f".1.3.6.1.2.1.31.1.1.1.15.{index}"
        for column,key in ((10,"in-octets"),(16,"out-octets"),(14,"in-errors"),(20,"out-errors")):
            fields[key] = f".1.3.6.1.2.1.2.2.1.{column}.{index}"
    with snmp._locked():
        data = snmp._load()
        settings = data["settings"]
        target = "127.0.0.1"
        if not settings["enabled"] or settings["src-address"] != target or not snmp._running():
            raise ValueError("Enable managed SNMP on 127.0.0.1 to use this local profile")
        owner = json.loads(storage._read(snmp.OWNER, 256))
        try:
            account = pwd.getpwnam("Debian-snmp")
        except KeyError:
            raise ValueError("SNMP service account unavailable") from None
        if not snmp._bound(Path("/proc") / str(owner["pid"]), account, target):
            raise ValueError("Managed agent does not own this endpoint")
        identity = next((r for r in snmp._active(data) if r[".id"] == profile["identity-id"]), None)
        if (not identity or not any(ip.ip_address(target) in ip.ip_network(n) for n in identity["addresses"].split(","))
                or (identity["security"] == "private") != (profile["version"] == "3")):
            raise ValueError("Use an active matching identity permitted to read from loopback")
        if profile["version"] == "3":
            lines = ["defSecurityName " + identity["name"], "defSecurityLevel authPriv", "defAuthType SHA-256",
                     "defPrivType AES", "defAuthPassphrase " + identity["authentication-password"],
                     "defPrivPassphrase " + identity["encryption-password"]]
        else:
            lines = ["defCommunity " + identity["name"]]
        # Leave credentials out of process arguments, environment and returned data.
        with TemporaryDirectory(prefix="openros-dude-snmp-", dir="/run") as directory:
            storage._write(Path(directory) / "snmp.conf", ("\n".join(lines) + "\n").encode())
            args = [snmp._binary("snmpget"), "-v", profile["version"], "-r", str(profile["tries"] - 1),
                    "-t", str(profile["try-timeout"]), "-OqvteU", "udp:127.0.0.1:161", *fields.values()]
            proc = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  timeout=6, env={"PATH": snmp.PATH, "LC_ALL": "C", "HOME": directory, "MIBS": "",
                                                  "SNMPCONFPATH": directory, "SNMP_PERSISTENT_DIR": directory})
            lines = proc.stdout.splitlines()
            if proc.returncode or len(lines) != len(fields):
                return {"status": "unavailable"}
            result = {}
            for key, line in zip(fields, lines):
                if re.fullmatch(rb"\d{1,10}", line.strip()):
                    result[key] = int(line)
                elif key not in ("if-high-speed","in-octets","out-octets","in-errors","out-errors"):
                    return {"status": "unavailable"}
            if name:
                if result["if-index"] != index or socket.if_nametoindex(name) != index:
                    return {"status": "interface changed"}
                speed = result.pop("if-high-speed", 0)
                if speed and result["if-speed"] in (0, 4294967295):
                    result["if-speed"] = speed * 1000000
            return {"status": "ok", **result}


def _results():
    try:
        return json.loads(storage._read(LAST, 65536))
    except FileNotFoundError:
        return {}


def refresh(tables, attrs):
    row = next((r for r in tables[PROFILES] if r[".id"] == attrs.get(".id")), None)
    if not row or attrs.keys() != {".id"}:
        raise ValueError("Select one SNMP profile")
    return _save_result(tables,row,_measure(row))


def _measure(row):
    before = time.monotonic()
    try:
        result = _poll(row)
    except (OSError, ValueError, subprocess.SubprocessError):
        result = {"status": "unavailable"}
    result["time"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    result["elapsed-ms"] = round(1000*(time.monotonic() - before), 2)
    return result


def _save_result(tables,row,result):
    records = {r[".id"]: r for r in tables[PROFILES]}
    saved = {k: v for k, v in _results().items() if k in records and v["profile"] == records[k]}
    old = saved.get(row[".id"],{}).get("result",{})
    if (old.get("status")==result["status"]=="ok" and result.get("if-index")==old.get("if-index")
            and result.get("uptime-ticks",0)>old.get("uptime-ticks",0)):
        elapsed = (result["uptime-ticks"]-old["uptime-ticks"])/100
        for direction in ("in","out"):
            field = direction+"-octets"
            # Counter32 wraps are ambiguous at high speed. Omit the rate if
            # even one wrap is possible at the reported interface speed.
            speed = result.get("if-speed")
            if (speed and 0<elapsed*speed<8*(1<<32) and field in result and field in old
                    and result[field]>=old[field]):
                result[direction+"-rate"] = int(8*(result[field]-old[field])/elapsed)
    saved[row[".id"]] = {"profile": row, "result": result,"at":time.monotonic()}
    storage._write(LAST, json.dumps(saved).encode())
    return {**row, **result}


def schedule(tables):
    if any(r.get("poll-interval") for r in tables[PROFILES]):
        provider.worker(__file__,"dude-profiles")


def _worker():
    import openros_dude as owner
    while owner.packages.enabled("dude"):
        try:
            with provider.locked("dude"):
                tables = owner.DB.load()
                saved = _results()
                due = [r for r in tables[PROFILES] if owner._enabled(tables) and r.get("poll-interval")
                       and (saved.get(r[".id"],{}).get("profile")!=r or
                            time.monotonic()-saved[r[".id"]].get("at",-3601)>=r["poll-interval"])]
            for row in due:
                with provider.locked("dude"):
                    current = owner.DB.load()
                    if not owner._enabled(current) or row not in current[PROFILES]:
                        continue
                result = _measure(row)
                with provider.locked("dude"):
                    current = owner.DB.load()
                    if owner._enabled(current) and row in current[PROFILES] and _results().get(row[".id"])==saved.get(row[".id"]):
                        _save_result(current,row,result)
        except (OSError,ValueError,KeyError):
            pass
        time.sleep(5)


def read(path, tables):
    if path == PROFILES:
        saved = _results()
        rows = []
        for row in tables[path]:
            sample = saved.get(row[".id"], {})
            result = dict(sample["result"]) if sample.get("profile") == row else {
                "status": "pending" if "identity-id" in row else "for devices"}
            if result["status"] == "ok":
                age = (datetime.now(timezone.utc) - datetime.fromisoformat(result["time"])).total_seconds()
                if not 0 <= age <= max(300,2*row.get("poll-interval",0)):
                    result["status"] = "stale"
                elif row.get("interface"):
                    try:
                        if socket.if_nametoindex(row["interface"]) != result.get("if-index"):
                            result["status"] = "interface changed"
                    except OSError:
                        result["status"] = "interface missing"
            rows.append({**row, **result})
        return rows
    modules, nodes = _catalog()
    return modules if path == MODULES else nodes


if __name__=="__main__" and sys.argv[1:]==["--worker"]:
    _worker()
