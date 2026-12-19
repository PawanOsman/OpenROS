# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Local RouterOS-style script repository and bounded execution context."""
from contextlib import contextmanager
from contextvars import ContextVar
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import syslog
import time

from openros_network import atomic
import openros_script as language
import openros_script_jobs as execution
import openros_script_routing as routing_export

STORE = Path("/etc/openros/scripts.json")
RUNTIME = Path("/run/openros-scripts")
MAX_SOURCE = 65536
DEFAULT_POLICY = "read,write,policy,test"
CURRENT = ContextVar("openros_script_jobs", default=())


def policy(value):
    if not isinstance(value, str):
        raise ValueError("invalid script policy")
    permissions = value.split(",")
    allowed = DEFAULT_POLICY.split(",")
    if ("read" not in permissions or set(permissions) - set(allowed)
            or len(permissions) != len(set(permissions))):
        raise ValueError("expected policy=read with optional write,policy,test")
    return ",".join(k for k in allowed if k in permissions)


class Source(str):
    """Attach the named script's permissions to the exact source read under lock."""
    def __new__(cls, row):
        source = super().__new__(cls, row["source"])
        source.name = row["name"]
        source.policy = policy(row.get("policy", DEFAULT_POLICY))
        return source


def effective(source):
    parent = CURRENT.get()
    if parent:
        inherited = parent[-1]["policy"]
    else:
        inherited = policy(os.environ.get("OPENROS_SCHEDULER_POLICY", DEFAULT_POLICY))
    own = getattr(source, "policy", DEFAULT_POLICY).split(",")
    return ",".join(k for k in inherited.split(",") if k in own)


@contextmanager
def job(source, allow_job_edits=True, *, event=False):
    stack = CURRENT.get()
    slot = execution.CURRENT.get()
    name = getattr(source, "name", os.environ.get("OPENROS_SCHEDULER_NAME", ""))
    record = {".id": execution.identifier() if stack or slot is None else slot.ident, "script": name, "owner": "admin",
              "policy": effective(source), "started": int(time.time()),
              "event": event or bool(stack and stack[-1].get("event")),
              "allow_edits": allow_job_edits and (not stack or stack[-1]["allow_edits"])}
    active = (*stack, record)
    if slot:
        slot.publish(active)
    token = CURRENT.set(active)
    try:
        yield
    finally:
        CURRENT.reset(token)
        if slot:
            slot.publish(stack)


def jobs(args):
    action = args[0] if args else "print"
    rows = execution.snapshot(RUNTIME)
    if action == "remove":
        stack = CURRENT.get()
        if stack and (stack[-1]["policy"] != DEFAULT_POLICY or not stack[-1]["allow_edits"]):
            raise ValueError("script policy denies job cancellation")
        if len(args) != 2:
            raise ValueError("Select one script job")
        ref = args[1].removeprefix("numbers=").removeprefix(".id=")
        if not ref.startswith("*") and not ref.isdecimal():
            raise ValueError("Select one script job by number or ID")
        row = next((r for i, r in enumerate(rows) if ref in (str(i), r[".id"])), None)
        if not row:
            raise ValueError("No such script job")
        return execution.cancel(RUNTIME, row[".id"])
    if action not in ("print", "get", "find"):
        raise ValueError("expected job print, find, get or remove")
    return query(rows, action, args[1:])


@contextmanager
def locked(name, timeout=5):
    RUNTIME.mkdir(mode=0o700, exist_ok=True)
    with (RUNTIME / (name + ".lock")).open("a") as lock:
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ValueError("script engine is busy")
                time.sleep(.04)
        yield


def state(path, default):
    value = json.loads(path.read_text()) if path.is_file() else default
    if not isinstance(value, dict):
        raise ValueError("invalid script state")
    return value


def save_globals(path, values):
    """Keep IP, time and internal ID types across CLI processes in tmpfs."""
    def pack(v):
        if isinstance(v, dict):
            return ["map", {k: pack(item) for k, item in v.items()}]
        if isinstance(v, list):
            return ["list", [pack(item) for item in v]]
        if isinstance(v, language.Octets):
            return ["octets", str(v)]
        if isinstance(v, language.Function):
            return ["code", v.source]
        if isinstance(v, (language.Address, language.Duration, language.ItemId)):
            return [language.kind(v), str(v)]
        return v
    atomic(path, json.dumps({"format": "openros-globals-v1", "data": pack(values)}, allow_nan=False))


def load_globals(path):
    def unpack(v):
        if not isinstance(v, list):
            return v
        kind, value = v
        if kind == "map":
            return {k: unpack(item) for k, item in value.items()}
        if kind == "list":
            return [unpack(item) for item in value]
        if kind in ("ip", "ip6", "ip-prefix", "ip6-prefix"):
            return language.Address(value)
        if kind == "time":
            return language.Duration(value)
        if kind == "id":
            return language.ItemId(value)
        if kind == "octets":
            return language.Octets(value)
        if kind == "code" and isinstance(value, str) and len(value.encode()) <= MAX_SOURCE:
            return language.Function(language.Lexer(value).tokens(), value)
        raise ValueError("invalid global value type")
    raw = state(path, {})
    values = unpack(raw["data"]) if raw.get("format") == "openros-globals-v1" else raw
    if not isinstance(values, dict):
        raise ValueError("invalid global environment")
    language.bounded(values)
    return values


def check_source(source):
    if not source.strip() or len(source.encode()) > MAX_SOURCE or "\x00" in source:
        raise ValueError("expected script source between 1 and 65536 bytes")
    language.validate(source)


def options(args):
    pos, kv = [], {}
    for arg in args:
        key, eq, value = arg.partition("=")
        if not eq:
            pos.append(arg)
        elif key in kv:
            raise ValueError(f"duplicate field {key}")
        else:
            kv[key] = value
    return pos, kv


def select(rows, ref):
    for i, row in enumerate(rows):
        if ref is not None and ref in (row.get("name", row.get("script")), row[".id"], str(i)):
            return row
    raise ValueError("script not found")


def selection(rows, ref, lookup=select):
    """Resolve a bounded find result before any removal can renumber a row."""
    refs = ref.split(",") if isinstance(ref, str) else []
    if not refs or len(refs) > 32 or not all(refs):
        raise ValueError("select between one and 32 items")
    selected = [lookup(rows, item) for item in refs]
    if len({row[".id"] for row in selected}) != len(selected):
        raise ValueError("duplicate item selector")
    return selected


def query(rows, action, args):
    stack = CURRENT.get()
    if stack and (stack[-1]["policy"] != DEFAULT_POLICY or not stack[-1]["allow_edits"]):
        # Redact before applying find/where, counts, sorting or projections.
        rows = [{k: v for k, v in row.items() if k not in ("source", "on-event")} for row in rows]
    # Keep the wire strings while returning typed IDs and durations to the
    # interpreter. Never mutate the repository or a live scheduler row.
    rows = [dict(row) for row in rows]
    for row in rows:
        if ".id" in row:
            row[".id"] = language.ItemId(row[".id"])
        for field in ("interval", "start-time"):
            if isinstance(row.get(field), str) and row[field] != "startup":
                try:
                    language.nanoseconds(row[field])
                except ValueError:
                    continue
                row[field] = language.Duration(row[field])
    args = [x for x in args if x not in ("as-value", "detail", "without-paging")]
    if action != "get":
        from openros_script_commands import project
        if (action == "print" and len(args) == 1 and re.fullmatch(r"[\w*.-]+", args[0])
                and args[0] not in ("where", "count-only", "brief", "terse", "value-list")):
            return [select(rows, args[0])]
        return project(rows, action, args, single=False)
    pos, kv = options(args)
    ref = kv.pop("numbers", None) or kv.pop(".id", None) or (pos.pop(0) if pos else kv.pop("name", None))
    field = kv.pop("value-name", None) or (pos.pop(0) if pos else None)
    if kv or pos:
        raise ValueError("usage: get <name> <property>")
    row = select(rows, ref)
    if field and field not in row:
        raise ValueError("unknown script property")
    return row[field] if field else row


def environment_query(args, values):
    def visible(v):
        if isinstance(v, language.Function):
            return "(function)"
        if isinstance(v, list):
            return [visible(child) for child in v]
        if isinstance(v, dict):
            return {k: visible(child) for k, child in v.items()}
        return v

    action = args[0] if args else "print"
    rows = [{".id": f"*{i:X}", "name": key, "value": visible(v),
             "type": language.kind(v), "user": "admin"}
            for i, (key, v) in enumerate(values.items(), 1)
            if v is not language.NOTHING]
    if action in ("print", "get", "find"):
        return query(rows, action, args[1:])
    if action == "remove" and len(args) == 2:
        ref = args[1].removeprefix("numbers=").removeprefix(".id=")
        row = select(rows, ref)
        del values[row["name"]]
        return {".id": row[".id"], "removed": True}
    raise ValueError("expected environment print, get, find or remove")


def environment(args):
    with locked("execution"):
        path = RUNTIME / "globals.json"
        values = load_globals(path)
        action = args[0] if args else "print"
        if action in ("print", "get", "find"):
            return environment_query(args, values)
        if action == "remove" and len(args) == 2:
            result = environment_query(args, values)
            save_globals(path, values)
            return result
        raise ValueError("expected environment print, get, find or remove")


def repository(args):
    action = args[0] if args else "print"
    args = args[1:]
    if action == "environment":
        return environment(args)
    if action == "job":
        return jobs(args)
    if action == "comment":
        if len(args) != 2:
            raise ValueError("expected comment <script> <text>")
        action, args = "set", [args[0], "comment=" + args[1].removeprefix("comment=")]
    if action == "set":
        args = ["comment=" if arg == "!comment" else arg for arg in args]
    with locked("repository"):
        data = state(STORE, {"scripts": [], "next_id": 1})
        rows = data["scripts"]
        stats_path = RUNTIME / "counters.json"
        stats = state(stats_path, {})
        if action in ("get", "find", "print"):
            public = [{"policy": DEFAULT_POLICY, **r, "run-count": 0, **stats.get(r[".id"], {}),
                       "dont-require-permissions": False} for r in rows]
            return query(public, action, args)
        explicit_policy = False
        if action == "run":
            flags = [x for x in args if x.split("=", 1)[0] == "use-script-permissions"]
            if len(flags) > 1:
                raise ValueError("duplicate use-script-permissions parameter")
            if flags:
                value = flags[0].partition("=")[2] if "=" in flags[0] else "yes"
                if value not in ("yes", "no", "true", "false"):
                    raise ValueError("expected use-script-permissions=yes or no")
                explicit_policy = value in ("yes", "true")
                args = [x for x in args if x != flags[0]]
        pos, kv = options(args)
        ref = kv.pop("numbers", None) or kv.pop(".id", None)
        if action != "add":
            ref = ref or (pos.pop(0) if pos else kv.pop("name", None))
        if action in ("remove", "run"):
            if pos or kv:
                raise ValueError("expected a script name or ID")
            if action == "run":
                row = select(rows, ref)
                sid = row[".id"]
                source = Source(row)
                if explicit_policy and effective(source) != source.policy:
                    raise ValueError("caller lacks permissions required by this script")
                stats[sid] = {"run-count": stats.get(sid, {}).get("run-count", 0) + 1,
                              "last-started": int(time.time())}
                atomic(stats_path, json.dumps(stats))
                return source
            for row in selection(rows, ref):
                rows.remove(row)
                stats.pop(row[".id"], None)
            atomic(stats_path, json.dumps(stats))
            result = None
        elif action == "set" and ref and "," in ref:
            if pos or set(kv) != {"comment"} or len(kv["comment"]) > 512:
                raise ValueError("only comments may be changed on multiple scripts at once")
            selected = selection(rows, ref)
            for row in selected:
                row["comment"] = kv["comment"]
            result = [{".id": row[".id"], "name": row["name"]} for row in selected]
        elif action in ("add", "set"):
            if action == "add":
                if len(rows) >= 256 or ref:
                    raise ValueError("invalid script ID or repository full")
                if pos and "name" not in kv:
                    kv["name"] = pos.pop(0)
                if "copy-from" in kv:
                    original = select(rows, kv.pop("copy-from"))
                    for key in ("source", "comment", "policy"):
                        if key in original:
                            kv.setdefault(key, original[key])
                current = {".id": f"*{data['next_id']:X}", "comment": "", "owner": "admin"}
                data["next_id"] += 1
                rows.append(current)
            else:
                current = select(rows, ref)
            if pos and "source" not in kv:
                kv["source"] = pos.pop(0)
            if kv.pop("dont-require-permissions", "no") not in ("no", "false", "0"):
                raise ValueError("bypassing script permissions is not supported")
            if pos or kv.keys() - {"name", "source", "comment", "policy"}:
                raise ValueError("supported script properties are name, source, comment and policy")
            current.update(kv)
            current["policy"] = policy(current.get("policy", DEFAULT_POLICY))
            name = current.get("name", "")
            if (not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]{0,62}", name)
                    or any(item is not current and item["name"] == name for item in rows)):
                raise ValueError("invalid or duplicate script name")
            if len(current["comment"]) > 512:
                raise ValueError("comment too long")
            check_source(current.get("source", ""))
            result = {".id": current[".id"], "name": name}
        else:
            raise ValueError("expected script print, find, get, add, set, remove, run or environment")
        encoded = json.dumps(data, ensure_ascii=False)
        if len(encoded.encode()) > 2 << 20:
            raise ValueError("script repository exceeds 2 MiB")
        atomic(STORE, encoded + "\n")
        return result


def _resolve(host, family, server="", *, network):
    """Use local records first and only configured, numeric DNS upstreams."""
    from openros_network import load
    families = {"ipv4": (4,), "ipv6": (6,), "any": (4, 6), "any6": (6, 4)}
    if family not in families:
        raise ValueError("expected any, any6, ipv4 or ipv6")
    target = host.lower().removesuffix(".")
    if len(target) > 253 or not all(re.fullmatch(r"[a-z0-9_][a-z0-9_-]{0,62}", label)
                                     for label in target.split(".")):
        raise ValueError("invalid DNS name")
    config = load()
    for version in families[family]:
        for row in config["dns-static"].values():
            if row.get("disabled") or row["name"].lower().removesuffix(".") != target:
                continue
            if row.get("type")=="FWD" or not row.get("address"):
                continue
            address = ipaddress.ip_address(row["address"])
            if version == address.version:
                return language.Address(str(address))
    if not network:
        raise ValueError("no matching static DNS record and policy denies upstream queries")
    from openros_dhcp_client import dynamic_dns
    upstream = [str(ipaddress.ip_address(v)) for v in config.get("dns", {}).get("servers", [])]
    upstream = list(dict.fromkeys(upstream + dynamic_dns(config)))
    if server:
        server = str(ipaddress.ip_address(server))
        if server not in upstream:
            raise ValueError("choose a configured DNS server")
        upstream = [server]
    candidates = [target]
    if not server:
        # Follow the router's cache, block lists, VPN policy and split DNS.
        # Search only when an administrator has opted into trusted RA suffixes.
        upstream = ["127.0.0.1"]
        if "." not in host:
            from openros_dns_proxy import control
            try:
                state = control("ra")
            except (ValueError,OSError):
                state = {}
            if state.get("use-search"):
                candidates = [target+"."+d for d in state.get("domains",[])[:6] if len(target)+len(d)<253]
                candidates.append(target)
    try:
        import dns.exception
        import dns.resolver
    except ImportError:
        raise ValueError("upstream DNS resolver unavailable") from None
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = upstream
    resolver.timeout = 0.6
    deadline = time.monotonic() + 1.5
    for candidate in candidates:
        for version in families[family]:
            kind = "A" if version == 4 else "AAAA"
            if time.monotonic()>=deadline:
                raise ValueError("DNS lookup timed out")
            try:
                response = resolver.resolve(candidate + ".", kind, search=False,
                                            lifetime=max(0.01, deadline - time.monotonic()))
                return language.Address(str(ipaddress.ip_address(response[0].address)))
            except dns.resolver.NoAnswer:
                continue
            except dns.resolver.NXDOMAIN:
                break
            except (dns.exception.DNSException, OSError):
                raise ValueError("DNS lookup failed") from None
    raise ValueError("no matching DNS record")


def _file_command(args):
    from openros_files import change, read, MAX_FILE
    from openros_script_commands import project, _select
    if not args:
        raise ValueError("expected a file operation")
    verb, args = args[0], args[1:]
    rows = [r for r in read("file") if r["type"] == "text"]
    if verb in ("print", "find"):
        return project(rows, verb, args, single=False)
    if verb == "get":
        fields = [w for w in args if w != "as-value"]
        if len(fields) == 2 and fields[-1] in ("contents", "value-name=contents"):
            row = project(rows, "get", fields[:1], single=False)
            return change("file", "get", {".id": row[".id"]})["contents"]
        return project(rows, "get", args, single=False)
    pos, attrs = options(args)
    if verb == "read":
        if attrs.keys() - {"file", "chunk-size", "offset"} or pos not in ([], ["as-value"]):
            raise ValueError("expected file read file=... offset=... chunk-size=...")
        offset, size = attrs.get("offset", "0"), attrs.get("chunk-size", str(MAX_FILE))
        if not offset.isdecimal() or not size.isdecimal() or not 1 <= int(size) <= MAX_FILE:
            raise ValueError("invalid byte range")
        name = attrs.get("file")
        if not any(r["name"] == name for r in rows):
            raise ValueError("select a private text file")
        data = change("file", "get", {"name": name})["contents"].encode()
        start = int(offset)
        try:
            return {"data": data[start:start + int(size)].decode()}
        except UnicodeError:
            raise ValueError("chunk boundaries must fall between UTF-8 characters") from None
    if verb == "add" and not pos:
        return language.ItemId(change("file", "add", attrs)[".id"])
    for key in (".id", "numbers"):
        if key in attrs:
            pos.append(attrs.pop(key))
    if verb not in ("set", "remove") or len(pos) != 1:
        raise ValueError("expected file add, set, remove, read, get, find or print")
    targets = _select(rows, pos[0])
    if len(targets) != 1:
        raise ValueError("select one private text file")
    change("file", verb, {".id": targets[0][".id"], **attrs})


def _file_source(filename, *, verify=True):
    from openros_files import change
    if not isinstance(filename, str) or not filename.lower().endswith(".rsc"):
        raise ValueError("Expected a private .rsc text file")
    data = change("file", "get", {"name": filename})
    if data["type"] != "text":
        raise ValueError("Expected an OpenROS text file")
    source = data["contents"].removeprefix("\ufeff")
    if verify:
        check_source(source)
    return source


def import_options(args):
    """Parse file controls separately from the imported code and its menu."""
    pos, kv = options([w + "=yes" if w in ("verbose", "dry-run") else w for w in args])
    for key in ("file-name", "file"):
        if key in kv:
            pos.append(kv.pop(key))
    if len(pos) != 1 or not pos[0] or kv.keys() - {"verbose", "dry-run", "from-line", "policy"}:
        raise ValueError("expected one .rsc file and optional verbose, dry-run, from-line or policy")
    dry, verbose = kv.get("dry-run", "no"), kv.get("verbose", "no")
    start = kv.get("from-line", "1")
    if dry not in ("yes", "no", "true", "false") or verbose not in ("yes", "no", "true", "false", "progress"):
        raise ValueError("expected dry-run=yes|no and verbose=yes|no|progress")
    if not re.fullmatch("[1-9][0-9]{0,5}", start):
        raise ValueError("from-line requires a positive line number")
    verbose = {"true": "yes", "false": "no"}.get(verbose, verbose)
    if "from-line" in kv and verbose == "no":
        raise ValueError("use verbose=yes with from-line")
    return pos[0], {"dry": dry in ("yes", "true"), "verbose": verbose,
                    "start": int(start), "permissions": policy(kv["policy"]) if "policy" in kv else None}


def file_job(filename, controls, source=None):
    """Bind the exact file contents to a policy before entering the interpreter."""
    if source is None:
        source = _file_source(filename, verify=False)
    source = source.removeprefix("\ufeff")
    if not source.strip() or len(source.encode()) > MAX_SOURCE or "\0" in source:
        raise ValueError("expected a nonempty .rsc file of at most 64 KiB")
    from openros_script_commands import review
    job_source = Source({"name": filename, "source": source,
                         "policy": controls["permissions"] or DEFAULT_POLICY})
    job_source.file_import = language.ImportMode(controls["dry"], controls["verbose"], controls["start"], review)
    return job_source


def _import_file(args, stack):
    _editable(stack)
    source = file_job(*import_options(args))
    private = source.file_import.dry or effective(source) != stack[-1]["policy"]
    return language.StoredScript(source, job(source), private)


def _import_args(args):
    pos, opts = options(args)
    if "file-name" in opts:
        pos.append(opts.pop("file-name"))
    if len(pos) != 1 or opts.keys() - {"name", "comment", "policy"}:
        raise ValueError("Expected a private .rsc filename and optional name, comment or policy")
    source = _file_source(pos[0])
    opts.setdefault("name", pos[0][:-4])
    return ["add", *[k + "=" + v for k, v in opts.items()], "source=" + source]


def _editable(stack):
    if not stack or stack[-1]["policy"] != DEFAULT_POLICY or not stack[-1]["allow_edits"]:
        raise ValueError("script policy denies this job operation")


def _rsc_string(value):
    """One quoted token. Never interpolate stored code in the exporting job."""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if not isinstance(value, str) or "\0" in value:
        raise ValueError("invalid stored property")
    escaped = {'"': '\\"', "\\": "\\\\", "$": "\\$", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
    chunks = ['"']
    for char in value:
        if char in escaped:
            chunks.append(escaped[char])
        elif char.isprintable():
            chunks.append(char)
        else:
            chunks.extend(f"\\{byte:02X}" for byte in char.encode())
    return "".join(chunks) + '"'


def export_menu(menu, args):
    """Export administrative definitions from explicitly supported menus."""
    stack = CURRENT.get()
    if stack:
        _editable(stack)
    elif os.environ.get("OPENROS_SCHEDULER_JOB") or effective("") != DEFAULT_POLICY:
        raise ValueError("export requires an administrative job")
    fields = {
        "script": ("name", "policy", "comment", "source"),
        "scheduler": ("name", "policy", "comment", "disabled", "start-date",
                      "start-time", "interval", "days", "on-event"),
    }
    if menu not in fields.keys() | routing_export.MENUS or len(args) > 96:
        raise ValueError("expected a supported export menu")
    split = args.index("where") if "where" in args else len(args)
    flags, options_map = options(args[:split])
    if (len(flags) > 1 or set(flags) - {"compact", "terse", "verbose"}
            or options_map.keys() - {"file"} or not options_map.get("file", "no-file")):
        raise ValueError("expected export [compact|terse|verbose] [file=name] [where ...]")
    if menu in routing_export.MENUS:
        if split != len(args):
            raise ValueError("Routing exports include dependent records. Use the complete menu without where")
        lines = routing_export.lines(menu, _rsc_string, "verbose" in flags)
        return _save_export("\r\n".join(lines), options_map)
    if menu == "script":
        rows = repository(["print"])
    else:
        from openros_scheduler import command as scheduler
        rows = scheduler(["print"])
    if split != len(args):
        from openros_script_commands import where
        rows = where(rows, args[split + 1:])
    # Use explicit policies even in compact exports. A file imported into a
    # different installation must not inherit a broader permission default.
    lines, remaining = [], MAX_SOURCE
    for row in rows:
        parts = ["/system", menu, "add"]
        for key in fields[menu]:
            value = row.get(key, "")
            if "verbose" not in flags and key in ("days", "comment") and not value:
                continue
            parts.append(key + "=" + _rsc_string(value))
        line = " ".join(parts)
        remaining -= len(line.encode()) + 2
        if remaining < 0:
            raise ValueError("export exceeds 64 KiB, narrow the where condition")
        lines.append(line)
    return _save_export("\r\n".join(lines), options_map)


def _save_export(source, options_map):
    if len(source.encode()) + 2 > MAX_SOURCE:
        raise ValueError("Export exceeds 64 KiB")
    if "file" not in options_map:
        return source
    from openros_files import change
    filename = options_map["file"]
    if not filename.lower().endswith(".rsc"):
        filename += ".rsc"
    # Never replace a file or immediately import the resulting script.
    change("file", "add", {"name": filename, "contents": (source or "# No matching entries") + "\r\n"})
    return None


def _background(words, stack):
    _editable(stack)
    if len(words) != 3:
        raise ValueError("expected a script and optional output filename")
    source, destination = words[1:]
    if destination:
        from openros_files import read
        if (not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_. -]{0,118}\.(?:txt|log)", destination)
                or ".." in destination):
            raise ValueError("Use a new private .txt or .log file for script output")
        if any(item["name"] == destination for item in read("file")):
            raise ValueError("The output file already exists")
    check_source(source)
    return language.ItemId(execution.launch(RUNTIME, __file__, source, destination, stack[-1]))


def _beep(words, stack):
    """Use the virtual console's kernel-timed tone on a local PC speaker."""
    _editable(stack)
    if "test" not in stack[-1]["policy"].split(",") or len(words) != 3:
        raise ValueError("beep requires privileged test access")
    hz, ms = int(words[1]), int(words[2])
    if not 40 <= hz <= 12000 or not 1 <= ms <= 1000:
        raise ValueError("invalid tone")
    # Require a bound pcspkr device. KDMKTONE alone can succeed silently
    # on systems with no driver. The kernel timer survives job cancellation.
    def available():
        for name in Path("/sys/class/input").glob("input*/name"):
            try:
                if ("pcspkr" in name.resolve().parts and name.read_text().strip() == "PC Speaker"
                        and int((name.parent / "capabilities/snd").read_text().split()[-1], 16) & 4):
                    return True
            except (IndexError, ValueError, OSError):
                continue
        return False

    if not available():
        raise ValueError("PC speaker driver unavailable")
    try:
        with locked("speaker", timeout=0):
            until = RUNTIME / "speaker-until"
            if until.exists() and float(until.read_text()) > time.monotonic():
                raise ValueError("PC speaker is busy")
            fd = os.open("/dev/tty0", os.O_WRONLY | os.O_NOCTTY | os.O_NONBLOCK | os.O_NOFOLLOW)
            try:
                if os.fstat(fd).st_rdev != os.makedev(4, 0):
                    raise ValueError("virtual console unavailable")
                # KDMKTONE packs milliseconds above the PIT divisor.
                fcntl.ioctl(fd, 0x4B30, (ms << 16) | (1193180 // hz))
                atomic(until, str(time.monotonic() + ms / 1000))
            finally:
                os.close(fd)
    except OSError:
        raise ValueError("PC speaker or virtual console unavailable") from None


def command(words):
    if not words:
        raise ValueError("empty command")
    stack = CURRENT.get()
    permissions = stack[-1]["policy"] if stack else DEFAULT_POLICY
    event_context = bool(stack and stack[-1].get("event"))
    if words[0] == ":beep":
        return _beep(words, stack)
    if words[0] == ":jobname":
        return stack[-1]["script"] if stack else ""
    if words[0] == ":resolve":
        if len(words) not in (3, 4):
            raise ValueError("expected a DNS name and address family")
        return _resolve(*words[1:], network="test" in permissions.split(","))
    if words[0] in ("file", "/file"):
        _editable(stack)
        return _file_command(words[1:])
    if words[0] == ":execute":
        return _background(words, stack)
    if words[0] == ":output-file":
        _editable(stack)
        if len(words) != 3 or not words[1].lower().endswith((".txt", ".log", ".json", ".csv", ".dsv")):
            raise ValueError("use a new private .txt, .log, .json, .csv or .dsv file")
        from openros_files import change
        change("file", "add", {"name": words[1], "contents": words[2]})
        return None
    if words[0] in ("/import", "import"):
        return _import_file(words[1:], stack)
    if words[0] == ":log":
        level = {"info": syslog.LOG_INFO, "debug": syslog.LOG_DEBUG,
                 "warning": syslog.LOG_WARNING, "error": syslog.LOG_ERR}[words[1]]
        # Hook values include arbitrary option bytes. Keep the message on one
        # printable line and never hand embedded NULs to the logging API.
        message = "".join(ch if ch.isprintable() else " " for ch in words[2][:1024])
        syslog.syslog(level, "script: " + message)
        return
    if words[0] in ("system", "/system") and words[1:2] in (["scheduler"], ["script"]):
        args = words[2:]
        if event_context and not (words[1] == "script" and args[:1] == ["job"]
                                  and args[1:2] in (["print"], ["get"], ["find"])):
            raise ValueError("event handlers cannot access the repository or scheduler")
        if not args:
            raise ValueError("expected a script or schedule operation")
        if args[0] == "export":
            _editable(stack)
            return export_menu(words[1], args[1:])
        if args[0] == "run" and stack and not stack[-1]["allow_edits"]:
            raise ValueError("script policy denies running jobs in this session")
        if (args[0] not in ("get", "find", "print", "run", "environment", "job")
                and (permissions != DEFAULT_POLICY or stack and not stack[-1]["allow_edits"])):
            raise ValueError("script policy denies script or scheduler changes")
        if words[1] == "script":
            if args[0] == "environment":
                if args[1:2] == ["remove"]:
                    _editable(stack)
                return language.EnvironmentQuery(lambda values: environment_query(args[1:], values))
            if args[0] == "run-file":
                return _import_file(args[1:], stack)
            if args[0] == "import":
                _editable(stack)
                args = _import_args(args[1:])
            result = repository(args)
            if args[0] == "run":
                return language.StoredScript(result, job(result), effective(result) != permissions)
            if args[0] == "add":
                return language.ItemId(result[".id"])
            return result
        if args[0] == "run":
            raise ValueError("nested scheduler execution is unavailable")
        from openros_scheduler import command as scheduler
        result = scheduler(args)
        return language.ItemId(result[".id"]) if args[0] == "add" else result
    selection = routing_export.selection(words)
    if selection:
        _editable(stack)
        if event_context:
            raise ValueError("Routing exports are unavailable in event handlers")
        return export_menu(*selection)
    from openros_script_commands import command as device
    return device(words, write="write" in permissions.split(","), event=event_context)


def _merge(path, previous, updates):
    """Commit disjoint global writes without losing a concurrent job's changes."""
    def same(a, b):
        if type(a) is not type(b):
            return False
        if isinstance(a, dict):
            return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
        if isinstance(a, list):
            return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
        if isinstance(a, language.Function):
            return a.source == b.source
        return a == b

    missing = object()
    changed = {k for k in previous.keys() | updates.keys()
               if not same(previous.get(k, missing), updates.get(k, missing))}
    if not changed:
        return
    with locked("execution"):
        current = load_globals(path)
        for key in changed:
            stored = current.get(key, missing)
            if not same(previous.get(key, missing), stored):
                raise ValueError("Another script changed the same global variable")
            if key in updates:
                current[key] = updates[key]
            else:
                current.pop(key, None)
        language.bounded(current)
        save_globals(path, current)


def _evaluate(slot, source, output, allow_job_edits, console=False):
    path = RUNTIME / "globals.json"
    with job(source, allow_job_edits):
        mode = getattr(source, "file_import", None)
        trusted = (CURRENT.get()[-1]["policy"] == DEFAULT_POLICY and allow_job_edits
                   and not (mode and mode.dry))
        # The persistent environment belongs to the administrator. Running
        # with a lower policy must not expose values or code from that frame.
        previous = {}
        if trusted:
            with locked("execution"):
                previous = load_globals(path)
        shared = previous.copy()
        result = language.run(source, command, shared, output=output, cancel=slot.cancelled,
                              persist_functions=trusted, console=console or slot.background)
        if slot.cancelled(True):
            raise language.LimitError("script job cancelled")
        if trusted:
            _merge(path, previous, shared)
        return result


def evaluate(source, output=print, *, allow_job_edits=True, console=None):
    if not isinstance(getattr(source, "file_import", None), language.ImportMode):
        check_source(source)
    with execution.foreground(RUNTIME) as slot:
        if console is None:
            console = output is print
        return _evaluate(slot, source, output, allow_job_edits, console)


def event(action, fields, label, permissions):
    """Run a configured event in a separate local scope under the caller ceiling."""
    if CURRENT.get() or permissions not in ("read", "read,write"):
        raise ValueError("invalid event policy or nested event")
    action = action.strip()
    with execution.foreground(RUNTIME) as slot:
        if re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]{0,62}", action):
            stored = repository(["run", action])
            granted = set(stored.policy.split(","))
            permissions = ",".join(p for p in permissions.split(",") if p in granted)
            action, label = str(stored), stored.name
        source = Source({"name": label, "source": action, "policy": permissions})
        check_source(source)
        with job(source, False, event=True):
            language.run(source, command, output=lambda _: None, cancel=slot.cancelled,
                         max_steps=20000, max_delay=1, max_seconds=5, event_fields=fields)


def _worker(number, fd):
    import openros_safemode as safe
    data = json.loads(sys.stdin.buffer.read(512 * 1024))
    slot = execution.inherited(RUNTIME, number, fd, data["ident"])
    with slot.active(), safe.guard(["system", "script", "run"]):
        source = Source({"source": data["source"], "policy": policy(data["policy"]), "name": data["name"]})
        check_source(source)
        lines, size = [], 0

        def capture(line):
            nonlocal size
            if not data["output"]:
                return
            size += len(line.encode()) + 2
            if size > 32768:
                raise language.LimitError("background output exceeds 32 KiB")
            lines.append(line + "\r\n")

        _evaluate(slot, source, capture, True)
        if data["output"] and not slot.cancelled(True):
            from openros_files import change
            change("file", "add", {"name": data["output"], "contents": "".join(lines)})


def dispatch(args):
    flags = ("--json", "--as-value")
    structured = any(arg in flags for arg in args)
    args = [x for x in args if x not in flags]
    if args[:1] == ["export"]:
        source = export_menu("script", args[1:])
        if structured or source:
            print(json.dumps(source) if structured else source)
        return
    if args == ["--stdin"]:
        source = sys.stdin.read(MAX_SOURCE + 1)
        evaluate(source)
        return
    if args[:1] == ["import"]:
        args = _import_args(args[1:])
    elif args[:1] == ["run-file"]:
        evaluate(file_job(*import_options(args[1:])))
        return
    if "--source-stdin" in args:
        args.remove("--source-stdin")
        args.append("source=" + sys.stdin.read(MAX_SOURCE + 1))
    result = repository(args)
    if args[:1] == ["run"]:
        evaluate(result)
    elif result is not None:
        print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "--background":
        raise SystemExit("Use the system script menu")
    try:
        _worker(int(sys.argv[2]), int(sys.argv[3]))
    except (ValueError, OSError, KeyError, TypeError):
        raise SystemExit("Background job failed") from None
