# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Local RouterOS-style script repository and bounded execution context."""
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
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
MAX_IMPORT = 2 << 20
# A file that an export or a script writes. The private files have no room for more.
MAX_WRITTEN = 2 << 20
# What a script can be allowed on OpenROS, and every policy the reference has for one. The others guard commands that
# no script has here, so a script keeps them and they allow nothing.
DEFAULT_POLICY = "read,write,policy,test"
POLICY = "ftp,reboot,read,write,policy,test,password,sniff,sensitive,romon"
CURRENT = ContextVar("openros_script_jobs", default=())
# Who started what runs here, for a worker or an event. A command finds it out by itself.
ORIGIN = ContextVar("openros_script_origin", default=None)
# What a script that lasts calls to let Safe Mode start meanwhile.
HELD = ContextVar("openros_script_held", default=None)
# What the script of an event calls before it waits for something.
WAITS = ContextVar("openros_script_waits", default=None)


@contextmanager
def held(raw):
    """Keep Safe Mode from starting in the middle of a script. One that goes on for long lets go, and then each of its
    changes asks Safe Mode by itself."""
    import openros_safemode as safe
    with ExitStack() as stack:
        stack.enter_context(safe.guard(raw))
        token = HELD.set(stack.close)
        try:
            yield
        finally:
            HELD.reset(token)


def policy(value):
    if not isinstance(value, str):
        raise ValueError("invalid script policy")
    permissions = value.split(",") if value else []
    allowed = POLICY.split(",")
    if set(permissions) - set(allowed) or len(permissions) != len(set(permissions)):
        raise ValueError("expected a script policy of " + POLICY)
    return ",".join(k for k in allowed if k in permissions)


def rights(value):
    """The part of a policy that allows something."""
    held = value.split(",")
    return ",".join(k for k in DEFAULT_POLICY.split(",") if k in held)


class Source(str):
    """Attach the named script's permissions to the exact source read under lock."""
    def __new__(cls, row):
        source = super().__new__(cls, row["source"])
        source.name = row["name"]
        source.all = policy(row.get("policy", DEFAULT_POLICY))
        source.policy = rights(source.all)
        source.unbound = row.get("dont-require-permissions", False) is True
        # Whether a script of the repository, which has a name of its own.
        source.stored = ".id" in row
        # Whether the caller asks for these permissions and no others.
        source.exact = False
        return source


def everything(source):
    """All policies that a script runs with, also the ones that only the script of an event has a use for."""
    own = getattr(source, "all", POLICY)
    if getattr(source, "unbound", False):
        # Only somebody with every policy can store this in a script. It then runs for a caller with fewer.
        return own
    parent = CURRENT.get()
    if parent and parent[-1]["event"] and not getattr(source, "exact", False):
        # What the script of an event calls has the rights of the event, as on the reference.
        return parent[-1]["all"]
    inherited = parent[-1]["all"] if parent else os.environ.get("OPENROS_SCHEDULER_POLICY", own)
    return ",".join(k for k in inherited.split(",") if k in own.split(","))


def effective(source):
    return rights(everything(source))


def reboots(source):
    """Whether a script may restart or reset the router. One that somebody types may, others need the policy."""
    return "reboot" in everything(source).split(",")


def started(source):
    """What a job says about who runs it: the user, the way in with the scripts on it, and the session."""
    stack, stored, scheduled = CURRENT.get(), getattr(source, "stored", False), False
    if stack:
        found = {key: stack[-1].get(key) for key in execution.ORIGIN}
    elif not (found := ORIGIN.get()):
        import openros_system_accounts as accounts
        scheduled = bool(os.environ.get("OPENROS_SCHEDULER_JOB"))
        if scheduled:
            found = {"owner": accounts.ADMIN, "trace": "scheduler:" + os.environ.get("OPENROS_SCHEDULER_NAME", ""), "session": None}
        else:
            found = accounts.origin()
    if stored:
        # A schedule that names a script runs it for nobody, as on the reference.
        found = {**found, "trace": f"{found['trace']}/script:{source.name}", **({"owner": ""} if scheduled else {})}
    return found


@contextmanager
def job(source, allow_job_edits=True, *, event=""):
    """The entry of a script in the list of jobs, while it runs. event: the kind of event that started it."""
    stack = CURRENT.get()
    slot = execution.CURRENT.get()
    name = getattr(source, "name", os.environ.get("OPENROS_SCHEDULER_NAME", ""))
    record = {**started(source), ".id": execution.identifier() if stack or slot is None else slot.ident, "script": name,
              "stored": getattr(source, "stored", False), "policy": effective(source), "all": everything(source),
              "reboot": reboots(source), "started": int(time.time()), "event": event or (stack[-1]["event"] if stack else ""),
              "allow_edits": allow_job_edits and (not stack or stack[-1]["allow_edits"]),
              # Such a script does what its own policy allows, whoever starts it.
              "free": getattr(source, "unbound", False) or bool(stack and stack[-1].get("free"))}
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
        if stack and not _may(stack, "write"):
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


def running():
    """What the job menus list: the sessions, and the scripts and commands that run in them."""
    import openros_system_accounts as accounts
    result, sessions, parents = [], {}, {}
    for row in accounts.active():
        held = accounts.held(row["name"])
        number = sessions[row["_session"]] = int(row[".id"][1:], 16)
        result.append({"number": number, "parent": None, "type": "api-login" if "api" in row["via"] else "login", "script": None,
                       "owner": row["name"], "policy": ",".join(name for name in accounts.POLICIES if name in held),
                       "started": row["when"], "trace": accounts.trace(row), "session": row})
    for row in jobs(["print"]):
        number, depth = int(str(row[".id"])[1:], 16) & 0x3FFFFFFF, row.get("depth", 0)
        parents[depth] = number
        result.append({"number": number, "parent": parents.get(depth - 1) if depth else sessions.get(row.get("session")),
                       "type": "command", "script": row["script"] if row.get("stored") else None, "owner": row.get("owner", accounts.ADMIN),
                       "policy": row["all"] if row.get("event") else row["policy"], "started": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row["started"])),
                       "trace": row.get("trace") or "", "job": str(row[".id"])})
    return result


def stop(row):
    """End one of them. A session ends with everything in it."""
    if "session" in row:
        import openros_system_accounts as accounts
        return accounts.end_session("remove", {}, row["session"])
    return jobs(["remove", row["job"]])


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


def packed(values):
    """Values with their types, for another process."""
    def pack(v):
        if isinstance(v, dict):
            plain, keyed = [], {}
            for key, item in language.items(v):
                if isinstance(key, int):
                    plain.append(pack(item))
                else:
                    keyed[key] = pack(item)
            return ["mixed", [plain, keyed]] if plain else ["map", keyed]
        if isinstance(v, list):
            return ["list", [pack(item) for item in v]]
        if isinstance(v, language.Octets):
            return ["octets", str(v)]
        if isinstance(v, language.Function):
            return ["code", {"source": v.source, "whole": v.whole, "seen": v.seen, "place": v.place}]
        if isinstance(v, (language.Address, language.Duration, language.ItemId)):
            return [language.kind(v), str(v)]
        return v
    return pack(values)


def save_globals(path, values):
    """Keep IP, time and internal ID types across CLI processes in tmpfs."""
    atomic(path, json.dumps({"format": "openros-globals-v1", "data": packed(values)}, allow_nan=False))


def unpacked(values):
    def unpack(v):
        if not isinstance(v, list):
            return v
        kind, value = v
        if kind == "map":
            return {k: unpack(item) for k, item in value.items()}
        if kind == "mixed":
            return {**dict(enumerate(unpack(item) for item in value[0])), **{k: unpack(item) for k, item in value[1].items()}}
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
        if kind == "code":
            # Older releases kept the text only.
            code = {"source": value} if isinstance(value, str) else value
            if len(code["source"].encode()) <= MAX_SOURCE:
                return language.Function(**code)
        raise ValueError("invalid global value type")
    return unpack(values)


def load_globals(path):
    raw = state(path, {})
    values = unpacked(raw["data"]) if raw.get("format") == "openros-globals-v1" else raw
    if not isinstance(values, dict):
        raise ValueError("invalid global environment")
    language.bounded(values)
    return values


def check_source(source):
    """Refuse a text that is no script, before anything runs it."""
    stored_source(source)
    language.validate(source, command)


def stored_source(source):
    """A script is kept as it was written. Whether it can run shows when it does."""
    if len(source.encode()) > MAX_SOURCE or "\x00" in source:
        raise ValueError(f"expected script source of up to {MAX_SOURCE} bytes")


def _owner(name):
    from openros_system_accounts import users
    if not any(row["name"] == name for row in users()):
        raise ValueError("no such user")
    return name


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
    if stack and not _may(stack):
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
             "type": language.kind(v), "user": _account()}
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


def _account():
    from openros_system_accounts import acting
    return acting()


def variables_file(name=""):
    """Where the global variables of an account are kept from one line to the next. Without a name, of the one that asks."""
    from openros_system_accounts import ADMIN, NAME
    name = name or _account()
    if name == ADMIN:
        return RUNTIME / "globals.json"
    if not re.fullmatch(NAME, name):
        raise ValueError("invalid account")
    return RUNTIME / f"globals-{name}.json"


def environment(args):
    with locked("execution"):
        path = variables_file()
        values = load_globals(path)
        action = args[0] if args else "print"
        if action in ("print", "get", "find"):
            return environment_query(args, values)
        if action == "remove" and len(args) == 2:
            result = environment_query(args, values)
            save_globals(path, values)
            return result
        if action == "set" and len(args) == 3:
            if args[1] not in values:
                raise ValueError("No such global variable")
            # The new value has the type that it would have in a script.
            values[args[1]] = language.literal(args[2])
            language.bounded(values)
            save_globals(path, values)
            return {"name": args[1]}
        raise ValueError("expected environment print, get, find or remove")


def _granted(*policies, unbound=False, run=False):
    """Refuse a script that may do more than the account or the script of an event that writes it, or than the account
    that starts it."""
    from openros_rights import REFUSED, beyond
    stack = CURRENT.get()
    free = stack and stack[-1].get("free") and (run or not stack[-1]["event"])
    if not free and beyond(",".join(policies), unbound, None if run or not stack else stack[-1]):
        raise ValueError(REFUSED)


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
            public = [{"policy": DEFAULT_POLICY, "dont-require-permissions": False, **{k: v for k, v in r.items() if k != "modified"},
                       "run-count": 0, **stats.get(r[".id"], {}), "invalid": not r.get("source")} for r in rows]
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
                if not source.unbound:
                    _granted(row.get("policy", DEFAULT_POLICY), run=True)
                source.exact = explicit_policy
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
                _granted(row.get("policy", DEFAULT_POLICY), unbound=row.get("dont-require-permissions", False))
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
                    for key in ("source", "comment", "policy", "dont-require-permissions"):
                        if key in original:
                            kv.setdefault(key, original[key])
                current = {".id": f"*{data['next_id']:X}", "comment": "", "owner": _account()}
                data["next_id"] += 1
                rows.append(current)
            else:
                current = select(rows, ref)
                _granted(current.get("policy", DEFAULT_POLICY), unbound=current.get("dont-require-permissions", False))
            if pos and "source" not in kv:
                kv["source"] = pos.pop(0)
            if "dont-require-permissions" in kv:
                unbound = {"yes": True, "true": True, True: True, "no": False, "false": False, False: False}.get(
                    kv.pop("dont-require-permissions"))
                if unbound is None:
                    raise ValueError("expected dont-require-permissions=yes or no")
                current["dont-require-permissions"] = unbound
            if pos or kv.keys() - {"name", "source", "comment", "policy", "owner"}:
                raise ValueError("supported script properties are name, source, comment, policy, owner and dont-require-permissions")
            if "owner" in kv:
                _owner(kv["owner"])
            if action == "add" or kv.get("source", current.get("source")) != current.get("source"):
                current["modified"] = int(time.time())
            if "name" in kv:
                from openros_presentation import tidy
                kv["name"] = tidy(kv["name"])
            current.update(kv)
            if action == "add":
                # A script that names no policy gets what its writer has.
                from openros_rights import grantable
                mine = grantable((CURRENT.get() or (None,))[-1])
                current.setdefault("policy", ",".join(name for name in POLICY.split(",") if name in mine))
            current["policy"] = policy(current.get("policy", DEFAULT_POLICY))
            _granted(current["policy"], unbound=current.get("dont-require-permissions", False))
            name = current.setdefault("name", next(f"script{n}" for n in range(1, len(rows) + 2)
                                                   if all(item.get("name") != f"script{n}" for item in rows)))
            # A number, an ID and a comma mean something else where a script is chosen.
            if (not re.fullmatch(r"(?![0-9]*$)[^\W*][^,\"\\]{0,62}", name) or not name.isprintable()
                    or any(item is not current and item["name"] == name for item in rows)):
                raise ValueError("invalid or duplicate script name")
            if len(current["comment"]) > 512:
                raise ValueError("comment too long")
            stored_source(current.setdefault("source", ""))
            result = {".id": current[".id"], "name": name}
        else:
            raise ValueError("expected script print, find, get, add, set, remove, run or environment")
        encoded = json.dumps(data, ensure_ascii=False)
        if len(encoded.encode()) > 2 << 20:
            raise ValueError("script repository exceeds 2 MiB")
        atomic(STORE, encoded + "\n")
        return result


def modified():
    """When the text of each script last changed. Scripts from before this was kept have no entry."""
    with locked("repository"):
        return {row[".id"]: row["modified"] for row in state(STORE, {"scripts": []})["scripts"] if "modified" in row}


def _resolve(host, family, server="", port="53", *, network):
    """The address of a name, or the name of an IPv4 address. Records of this router come first. Everything else needs the
    right to test, and a server that is named is asked itself."""
    from openros_network import load
    families = {"ipv4": (4,), "ipv6": (6,), "any": (4, 6), "any6": (6, 4)}
    if family not in families:
        raise ValueError("expected any, any6, ipv4 or ipv6")
    target, number = host.lower().removesuffix("."), None
    try:
        number = ipaddress.ip_address(host)
    except ValueError:
        if len(target) > 253 or not all(re.fullmatch(r"[a-z0-9_][a-z0-9_-]{0,62}", label) for label in target.split(".")):
            raise ValueError("invalid DNS name") from None
    if number and number.version == 6:
        raise ValueError("failure: no address")
    if not port.isdecimal() or not 0 < int(port) < 65536:
        raise ValueError("server-port can be 1 to 65535")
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
    upstream, candidates = ["127.0.0.1"], [target]
    if server:
        try:
            asked = ipaddress.ip_address(server)
        except ValueError:
            raise ValueError("server is an address") from None
        if asked.is_multicast or asked.is_unspecified or str(asked) == "255.255.255.255":
            raise ValueError("server is the address of one host")
        upstream = [str(asked)]
    else:
        # Follow the router's cache, block lists, VPN policy and split DNS.
        # Search only when an administrator has opted into trusted RA suffixes.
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
    if server:
        resolver.port = int(port)
    resolver.timeout = 0.6
    deadline = time.monotonic() + 1.5
    known = False
    if number:
        try:
            return str(resolver.resolve(number.reverse_pointer + ".", "PTR", search=False, lifetime=1.5)[0].target)
        except (dns.exception.DNSException, OSError):
            raise ValueError("failure: dns server failure") from None
    for candidate in candidates:
        for version in families[family]:
            kind = "A" if version == 4 else "AAAA"
            if time.monotonic()>=deadline:
                raise ValueError("failure: dns server failure")
            try:
                response = resolver.resolve(candidate + ".", kind, search=False,
                                            lifetime=max(0.01, deadline - time.monotonic()))
                return language.Address(str(ipaddress.ip_address(response[0].address)))
            except dns.resolver.NoAnswer:
                known = True
                continue
            except dns.resolver.NXDOMAIN:
                break
            except (dns.exception.DNSException, OSError):
                raise ValueError("failure: dns server failure") from None
    raise ValueError("failure: dns name exists, but no appropriate record" if known else "failure: dns name does not exist")


def _file_menu(verb, args, *context):
    """Serve a command on files from the command engine. NotImplemented for a caller with limits."""
    import openros_engine_extra as extra
    with extra.placed(verb, args) as rest:
        return _engine(["file", verb, *rest], *context)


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
    from openros_files import load, read
    if not any(row["name"] == filename and row["type"] == "text" for row in read("file")):
        raise ValueError("Cannot open import file, file does not exist")
    try:
        source = load(filename).decode().removeprefix("\ufeff")
    except UnicodeDecodeError:
        raise ValueError("The file is not text") from None
    if verify:
        check_source(source)
    return source


def import_options(args):
    """Parse file controls separately from the imported code and its menu."""
    pos, kv = options([w + "=yes" if w in ("verbose", "dry-run") else w for w in args])
    for key in ("file-name", "file"):
        if key in kv:
            pos.append(kv.pop(key))
    if not pos or not pos[0]:
        raise ValueError("missing value(s) of argument(s) file-name")
    unknown = [*pos[1:], *(key for key in kv if key not in ("verbose", "dry-run", "from-line", "policy"))]
    if unknown:
        raise ValueError(f"bad parameter {unknown[0]}")
    dry, verbose = kv.get("dry-run", "no"), kv.get("verbose", "no")
    start = kv.get("from-line", "1")
    if dry not in ("yes", "no", "true", "false") or verbose not in ("yes", "no", "true", "false", "progress"):
        raise ValueError("expected dry-run=yes|no and verbose=yes|no|progress")
    if not re.fullmatch("[0-9]{1,9}", start):
        raise ValueError("invalid value for argument from-line")
    verbose = {"true": "yes", "false": "no"}.get(verbose, verbose)
    return pos[0], {"dry": dry in ("yes", "true"), "verbose": verbose,
                    "start": int(start), "permissions": policy(kv["policy"]) if "policy" in kv else None}


def file_job(filename, controls, source=None):
    """Bind the exact file contents to a policy before entering the interpreter."""
    if source is None:
        source = _file_source(filename, verify=False)
    source = source.removeprefix("\ufeff")
    if len(source.encode()) > MAX_IMPORT or "\0" in source:
        raise ValueError(f"expected a text file of at most {MAX_IMPORT >> 10} KiB")
    job_source = Source({"name": filename, "source": source,
                         "policy": POLICY if controls["permissions"] is None else controls["permissions"]})
    job_source.exact = controls["permissions"] is not None
    job_source.file_import = language.ImportMode(controls["dry"], controls["verbose"], controls["start"])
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


def _may(stack, *wanted):
    """Whether the script that runs may do what is not for every script. One of an event needs these policies for it, and
    any other one all that there are."""
    row = stack[-1]
    return row["allow_edits"] and (set(wanted) <= set(row["all"].split(",")) if row["event"] else row["policy"] == DEFAULT_POLICY)


def _editable(stack, *wanted):
    if not stack or not _may(stack, *wanted):
        if stack and stack[-1]["event"]:
            from openros_rights import REFUSED
            raise ValueError(REFUSED)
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
    lines, remaining = [], MAX_WRITTEN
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
            raise ValueError("export exceeds 2 MiB, narrow the where condition")
        lines.append(line)
    return _save_export("\r\n".join(lines), options_map)


def _save_export(source, options_map):
    if len(source.encode()) + 2 > MAX_WRITTEN:
        raise ValueError("Export exceeds 2 MiB")
    if "file" not in options_map:
        return source
    filename = options_map["file"]
    if not filename.lower().endswith(".rsc"):
        filename += ".rsc"
    _written(filename, (source or "# No matching entries") + "\r\n")
    return None


def _written(name, contents):
    """Write the file a print or an export names. One that is there is replaced, as on the reference, so that
    a scheduled export works every night. Any other way of making a file still refuses a name that is taken."""
    from openros_files import save
    data = contents.encode()
    if len(data) > MAX_WRITTEN:
        raise ValueError("The file would exceed 2 MiB")
    save(name, data)


def _background(words, stack):
    if len(words) != 3:
        raise ValueError("expected a script and optional output filename")
    source, destination = words[1:]
    _editable(stack, *["ftp"] * bool(destination))
    if destination:
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_. -]{0,118}", destination) or ".." in destination:
            raise ValueError("failure: invalid file name")
        destination += "" if destination.lower().endswith(".txt") else ".txt"
    caller = stack[-1]
    if any(row["name"] == source for row in repository(["print"])):
        # As on the reference, the name of a script runs that script.
        found = repository(["run", source])
        caller = {**caller, "script": found.name, "named": True, "owner": "", "session": None, "policy": effective(found),
                  "all": everything(found), "reboot": reboots(found)}
        source = str(found)
    check_source(source)
    return language.ItemId(execution.launch(RUNTIME, __file__, source, destination, caller))


def _password(given):
    """/password of whoever is signed in."""
    from openros_accounts import change
    from openros_management import verify_password
    from openros_system_accounts import ADMIN, matches
    user = _account()
    old, new, again = (given[key] for key in ("old-password", "new-password", "confirm-new-password"))
    if not (verify_password("root", old) if user == ADMIN else matches(user, old)):
        time.sleep(2)
        raise ValueError("the old password is wrong")
    if new != again:
        raise ValueError("passwords do not match")
    change("root" if user == ADMIN else user, new)


def _beep(words, stack):
    """Use the virtual console's kernel-timed tone on a local PC speaker."""
    _editable(stack, "test")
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
    if words[0] == "/environment" and words[1:2] in (["get"], ["find"]):
        words = ["/system", "script", "environment", *words[1:]]
    # The one place that every command of a console, an interface and a script comes by.
    from openros_rights import check_words
    check_words(words, stack[-1] if stack else None)
    if (waits := WAITS.get()) and not WAITING.isdisjoint(words[:4]):
        waits()
    if words[0] == ":beep":
        return _beep(words, stack)
    if words[0] == ":jobname":
        return stack[-1]["script"] if stack else ""
    if words[0] == ":resolve":
        if len(words) not in (3, 4, 5):
            raise ValueError("expected a DNS name and address family")
        return _resolve(*words[1:], network="test" in permissions.split(","))
    if words[0] in ("file", "/file") and words[1:2] and words[1] not in ("cloud-backup", "rsync", "rsync-daemon", "sync"):
        _editable(stack, *["write"] * (words[1] not in ("print", "get", "find", "read")))
        served = _file_menu(words[1], words[2:], stack, permissions)
        return _file_command(words[1:]) if served is NotImplemented else served
    if words[0] == ":execute":
        return _background(words, stack)
    if words[0] == "/password":
        _editable(stack, "password")
        return _password(dict(word.split("=", 1) for word in words[1:]))
    if words[0] == ":output-file":
        _editable(stack, "ftp")
        if len(words) not in (3, 4) or not words[1].lower().endswith((".txt", ".log", ".json", ".csv", ".dsv")):
            raise ValueError("use a new private .txt, .log, .json, .csv or .dsv file")
        from openros_files import load, read
        contents = words[2]
        if len(words) == 4:
            # A listing starts with the lines an export starts with. One that is appended follows what the file holds.
            import openros_engine
            contents = "".join(line + "\n" for line in openros_engine.live().heading() + ([contents] if contents else []))
            if words[3] == "listing-append" and any(item["name"] == words[1] for item in read("file")):
                contents = load(words[1]).decode(errors="replace") + contents
        _written(words[1], contents)
        return None
    if words[0] in ("/import", "import"):
        return _import_file(words[1:], stack)
    if words[0] in ("/log", "log") and words[1:2] and words[1] in ("info", "warning", "error", "debug"):
        if len(words) != 3:
            raise ValueError("missing value(s) of argument(s) message" if len(words) == 2 else "expected one message")
        words = [":log", words[1], words[2].removeprefix("message=")]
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
        if not args:
            raise ValueError("expected a script or schedule operation")
        if args[0] == "export":
            _editable(stack)
            return _engine(words, stack, permissions)
        if args[0] == "run" and stack and not stack[-1]["allow_edits"]:
            raise ValueError("script policy denies running jobs in this session")
        if (args[0] not in ("get", "find", "print", "run", "environment", "job")
                and not (_may(stack, "write") if stack else permissions == DEFAULT_POLICY)):
            raise ValueError("script policy denies script or scheduler changes")
        if words[1] == "script":
            if args[0] == "environment":
                if stack and _may(stack, "write"):
                    return _variables(words)
                if args[1:2] == ["remove"]:
                    _editable(stack, "write")
                return language.EnvironmentQuery(lambda values: environment_query(args[1:], values))
            if args[0] == "run-file":
                return _import_file(args[1:], stack)
            if args[0] == "import":
                _editable(stack, "write")
                args = _import_args(args[1:])
            elif args[0] != "run":
                served = _engine(words, stack, permissions)
                if served is not NotImplemented:
                    return served
            result = repository(args)
            if args[0] == "run":
                return language.StoredScript(result, job(result), effective(result) != permissions)
            if args[0] == "add":
                return language.ItemId(result[".id"])
            return result
        if args[0] == "run":
            raise ValueError("nested scheduler execution is unavailable")
        served = _engine(words, stack, permissions)
        if served is not NotImplemented:
            return served
        from openros_scheduler import command as scheduler
        result = scheduler(args)
        return language.ItemId(result[".id"]) if args[0] == "add" else result
    selection = routing_export.selection(words)
    if selection:
        _editable(stack)
        return export_menu(*selection)
    served = _engine(words, stack, permissions)
    if served is not NotImplemented:
        return served
    if "read" not in permissions.split(","):
        raise ValueError("script policy denies reading the configuration")
    from openros_script_commands import command as device
    return device(words, write="write" in permissions.split(","))


def several(lines):
    """New items of one menu that a file lists one after the other. Returns how many were made at once. The one after them
    has to go by itself, as command() does it."""
    stack = CURRENT.get()
    permissions = stack[-1]["policy"] if stack else DEFAULT_POLICY
    if "write" not in permissions.split(",") or not (_may(stack, "write") if stack else permissions == DEFAULT_POLICY):
        return 0
    from openros_rights import check_words
    import openros_engine as engine
    try:
        for words in lines:
            check_words(words, stack[-1] if stack else None)
        return engine.live().several(lines)
    except (OSError, ValueError):
        return 0


def _variables(words):
    """A command on the global variables. The menu shows and changes those of the script that runs."""
    import openros_engine_shell as shell
    return language.EnvironmentQuery(lambda values: shell.variables(words, values))


def _engine(words, stack, permissions):
    """Run a command on a menu of the command engine. NotImplemented when the engine has no such menu."""
    import openros_engine as engine
    target = engine.split(words)
    if not target:
        return NotImplemented
    menu, verb, args = target
    full = _may(stack, "write") if stack else permissions == DEFAULT_POLICY
    if menu == "environment" and full:
        return _variables(words)
    # A menu without rows has commands only. As on the reference, the tools need the right to test.
    if engine.menus().get(menu, {}).get("loose") and not full:
        # A caller with limits keeps to the menus and values openros_script_commands allows it.
        return NotImplemented
    if verb in engine.READS:
        if "read" not in permissions.split(","):
            raise ValueError("script policy denies reading the configuration")
    elif menu in ("", "tool") and verb not in ("fetch", "undo", "redo"):
        if "test" not in permissions.split(","):
            raise ValueError("script policy denies testing the network")
    else:
        if "write" not in permissions.split(","):
            raise ValueError("script policy denies configuration changes")
    if verb != "export":
        return engine.live().command(words)
    names = [word for word in args if word.startswith("file=")]
    if len(names) > 1 or names and not names[0][5:]:
        raise ValueError("expected export [compact|terse|verbose] [file=name]")
    if names:
        _editable(stack, "ftp")
    source = engine.live().command([word for word in words if not word.startswith("file=")])
    return _save_export(source.replace("\n", "\r\n"), {"file": names[0][5:]} if names else {})


# What a menu of the engine takes besides, by the name of the menu.
OWN = {"system/script": ("import", "run-file"), "environment": ("get", "find")}


def look(path, word, after, root):
    """What a word of a script is in a menu: ("menu" | "command" | "root" | "bad", its whole name). after: the word
    behind it. root: the commands of the console itself."""
    import openros_engine as engine
    menu = "/".join(path)
    spec = engine.menus().get(menu)
    node = spec or engine.above().get(menu) or {"menus": (), "verbs": ()}
    # The one name that the reference lists and does not know.
    name = engine.named(word, [name for name in (*node["menus"], *node["verbs"]) if name != "recursive-print"])
    if name is None:
        if word in OWN.get(menu, ()):
            return "command", word
        inside = f"{menu}/{word}" if menu else word
        if engine.foreign(menu, word):
            from openros_sections import registry
            return ("menu" if any(at == inside or at.startswith(inside + "/") for at in registry()) else "command"), word
        import openros_script_commands as device
        if any(at == inside or at.startswith(inside + "/") for at in (*device.LINKS, *device.EXTRA)):
            return "menu", word
        # A menu that only OpenROS has takes the usual commands.
        if not spec and menu not in engine.above() and word in device.READ | device.WRITE | device.SAMPLE:
            return "command", word
        return "bad", word
    if not menu and name in root:
        return "root", name
    if name not in node["verbs"]:
        return "menu", name
    if spec is None and after and (after in engine.VERBS or engine.foreign(f"{menu}/{name}" if menu else name, after)):
        # OpenROS has a menu by the name of this command.
        return "menu", name
    return "command", name


def properties(path):
    """The names a condition on a menu can use."""
    import openros_engine as engine
    spec = engine.menus().get("/".join(path))
    if spec:
        return {*spec["props"], ".id"}
    from openros_sections import registry
    return {".id", *(field["name"] for field in registry().get("/".join(path), {}).get("fields", ()))}


command.look = look
command.several = several
command.properties = properties


def _same(a, b):
    if a is b:
        return True
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    if isinstance(a, language.Function):
        return (a.source, a.whole, a.seen) == (b.source, b.whole, b.seen)
    return a == b


class Globals:
    """The saved global variables while a script runs. Other scripts see within a moment what it changes, and it sees what
    they change. A variable has the value that somebody gave it last."""
    # How often to look, in seconds, and the least pause after it as a multiple of what it took.
    PAUSE, REST = .05, 10

    def __init__(self, path):
        self.path, self.stamp, self.known, self.frame, self.due = path, None, {}, {}, 0

    def join(self, frame):
        self.frame = frame
        self.sync()

    def _look(self):
        try:
            found = self.path.stat()
            return found.st_ino, found.st_mtime_ns
        except FileNotFoundError:
            return 0, 0

    def sync(self):
        began, frame, nothing = time.monotonic(), self.frame, language.NOTHING
        changed = [name for name in self.known.keys() | frame.keys()
                   if not _same(frame.get(name, nothing), self.known.get(name, nothing))]
        if changed or self._look() != self.stamp:
            with locked("execution"):
                values = load_globals(self.path)
                if changed:
                    values.update((name, frame.get(name, nothing)) for name in changed)
                    values = {name: value for name, value in values.items() if value is not nothing}
                    language.bounded(values)
                    save_globals(self.path, values)
                self.stamp = self._look()
            for name in frame.keys() | values.keys():
                if not _same(frame.get(name, nothing), values.get(name, nothing)):
                    frame[name] = values.get(name, nothing)
        self.known, now = dict(frame), time.monotonic()
        self.due = now + max(self.PAUSE, (now - began) * self.REST)


def _failed(source, error):
    """Write a failure that no console shows to the log."""
    import openros_script_hooks as hooks
    name = getattr(source, "name", "")
    if os.environ.get("OPENROS_SCHEDULER_JOB"):
        hooks.failed("schedule", os.environ.get("OPENROS_SCHEDULER_NAME", ""), name if getattr(source, "stored", False) else "", error)
    else:
        hooks.logged((("script", "error", f"{name or 'script'} failed: {error}"),))


def _evaluate(slot, source, output, allow_job_edits, console=False, lasting=False, declared=None, menu=(), stopped=None, event=""):
    with job(source, allow_job_edits, event=event):
        mode = getattr(source, "file_import", None)
        # The saved variables can hold values and code of the account, so as on the reference they are only for a script with
        # all of read, write, policy and test. Another one has some of its own while it runs.
        trusted = CURRENT.get()[-1]["policy"] == DEFAULT_POLICY and allow_job_edits and not (mode and mode.dry)
        result = language.run(source, command, output=output,
                              cancel=(lambda: stopped() or slot.cancelled()) if stopped else slot.cancelled,
                              console=console or slot.background, lasting=lasting,
                              plain=console and not os.environ.get("OPENROS_SCHEDULER_JOB"), declared=declared, menu=menu,
                              release=HELD.get(), share=Globals(variables_file()) if trusted else None)
        if slot.cancelled(True):
            raise language.LimitError("script job cancelled")
        return result


# The commands that wait for somebody else. Meanwhile the next event of the same hook has its turn.
WAITING = frozenset(":resolve fetch ping traceroute bandwidth-test speed-test send send-email monitor torch quick dns-update snmp-get"
                    " snmp-walk ip-scan mac-scan".split())
# The commands that go on for a while.
SLOW = frozenset("delay execute grep import resolve".split())
# What gives no value says nothing about it, and these do so too when they fail.
QUIET = frozenset("delay export global local password set toid toip toip6 tonum totime undo redo cuu el style".split())


def call(path, given, stopped=None, lasting=False):
    """Run a command of the console's root, or an export, for an interface: /put, /execute, /ip/address/export. Return
    the rows and the value it answers with, which is None for a command that gives none. stopped: tells whether the
    client wants it to end. lasting: nothing else ends it."""
    source = language.Call(path)
    source.given = dict(given)
    verb = path.rpartition("/")[2]
    if verb == "export" and "file" not in given:
        # The reference writes an export to a terminal or a file, and an interface is neither.
        return [], None
    with held(["script-eval"]):
        try:
            value = evaluate(source, output=lambda line: None, console=False, stopped=stopped, lasting=lasting)
        except language.ScriptError as exc:
            raise ValueError(getattr(exc, "first", exc.message)) from None
    if verb == "beep":
        return [{}], None
    if value is None or value is language.NOTHING:
        return [], None if verb in QUIET else ""
    return [], None if verb in ("delay", "export", "global", "local", "set") else language.text(value)


def evaluate(source, output=print, *, allow_job_edits=True, console=None, declared=None, menu=(), stopped=None, lasting=None):
    """Run a script for the one who is signed in. declared: a set with the global variables that earlier lines of a
    console declared. This line sees them, and adds its own. menu: the menu the console is in. lasting: whether it may go
    on until somebody stops it, as in a process of its own, where Ctrl-C or the removal of the job does that."""
    if lasting is None:
        lasting = output is print
    if not isinstance(getattr(source, "file_import", None), language.ImportMode):
        stored_source(source)
        if declared is None and (output is print if console is None else console) and re.search(r"[$:]|\bgl", source) \
                and not os.environ.get("OPENROS_SCHEDULER_JOB"):
            # A line of a console. The lines before it were processes of their own.
            from openros_tasks import declared as kept
            with kept() as names:
                return evaluate(source, output, allow_job_edits=allow_job_edits, console=console, declared=names, menu=menu,
                                lasting=lasting)
    with execution.foreground(RUNTIME) as slot:
        if console is None:
            console = output is print
        try:
            return _evaluate(slot, source, output, allow_job_edits, console, lasting, declared, menu, stopped)
        except ValueError as exc:
            if os.environ.get("OPENROS_SCHEDULER_JOB"):
                _failed(source, exc)
            raise


@contextmanager
def _reset(variable, token):
    try:
        yield
    finally:
        variable.reset(token)


def prepared(data):
    """The script of another process, with the permissions that it found out."""
    source = Source({"source": data["source"], "name": data["name"], **({".id": ""} if data.get("stored") else {})})
    source.all, source.policy = data["all"], rights(data["all"])
    return source


def event(kind, name, source, fields, slot, waits=None):
    """Run the script of an event, which openros_script_hooks chose. It has variables of its own, and no lock is held
    meanwhile: each of its changes asks Safe Mode by itself."""
    import openros_script_hooks as hooks
    with slot.active(), _reset(ORIGIN, ORIGIN.set({"owner": source.owner, "trace": source.trace, "session": None})), \
            _reset(WAITS, WAITS.set(waits)):
        try:
            stored_source(source)
            share = None
            if source.policy == DEFAULT_POLICY:
                share = Globals(variables_file(source.owner))
            elif "policy" in hooks.HOOKS[kind].policies:
                # On the reference it has that right, and the variables of the administrator. Here such scripts share some
                # among themselves, so they can keep a value until their next event.
                share = Globals(RUNTIME / "event-globals.json")
            with job(source, event=kind):
                language.run(source, command, output=lambda _: None, cancel=slot.cancelled, lasting=True, event_fields=fields,
                             waits=waits, share=share)
        except (ValueError, MemoryError) as exc:
            if not slot.cancelled(True):
                hooks.failed(kind, name, source.name, exc)


def event_worker():
    """The process of one event. Its input is the event, its output closes when others need not wait for it any more, and
    in the place of the errors is the lock of the job, which no command line can give."""
    from openros_tasks import MEMORY
    ready, fd = os.dup(1), os.dup(2)
    data = json.loads(sys.stdin.buffer.read())
    slot = execution.inherited(RUNTIME, data["number"], fd, data["ident"])
    null = os.open("/dev/null", os.O_RDWR)
    for number in range(3):
        os.dup2(null, number)
    resource.setrlimit(resource.RLIMIT_DATA, (MEMORY, MEMORY))
    source = prepared(data)
    source.owner, source.trace = data["owner"], data["trace"]
    if data["kind"] == "log":
        import openros_logging
        openros_logging.own()

    def waits():
        nonlocal ready
        if ready is not None:
            os.close(ready)
            ready = None
    event(data["kind"], data["event"], source, unpacked(data["fields"]), slot, waits)


def _worker(number, fd):
    from openros_tasks import MEMORY
    data = json.loads(sys.stdin.buffer.read(512 * 1024))
    slot = execution.inherited(RUNTIME, number, fd, data["ident"])
    ORIGIN.set(data["origin"])
    resource.setrlimit(resource.RLIMIT_DATA, (MEMORY, MEMORY))
    os.nice(5)
    with slot.active(), held(["system", "script", "run"]):
        source = prepared(data)
        check_source(source)
        lines, size, kept, saved = [], 0, 0, time.monotonic()

        def keep():
            nonlocal kept, saved
            if data["output"]:
                _written(data["output"], "".join(lines))
            kept, saved = size, time.monotonic()

        def capture(line):
            nonlocal size
            if not data["output"]:
                return
            line = str(line).replace("\n", "\r\n") if isinstance(line, language.Rendered) else line
            size += len(line.encode()) + 2
            if size > MAX_WRITTEN:
                raise language.LimitError("background output exceeds 2 MiB")
            lines.append(line + "\r\n")
            # What a script that lasts has to say is in the file while it runs.
            if time.monotonic() - saved > 5:
                keep()

        try:
            keep()
            _evaluate(slot, source, capture, True, lasting=True, event=data["event"])
        except (ValueError, MemoryError) as exc:
            # As on the reference, the file ends with what went wrong.
            if data["output"]:
                lines.append(f"{str(exc) or 'not enough memory'}\r\n")
            _failed(source, exc)
            raise SystemExit("Background job failed") from None
        finally:
            keep()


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
