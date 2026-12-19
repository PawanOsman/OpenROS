# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Private PPP and RADIUS configuration with explicit User Manager activation."""
from __future__ import annotations

from contextlib import contextmanager
import fcntl
import grp
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

import openros_packages as packages
import openros_subscriber as subscriber
import openros_radius as radius
import openros_storage as storage

PROFILE, SECRET, AAA = "ppp/profile", "ppp/secret", "ppp/aaa"
RADIUS, CLIENT, USER = "radius", "user-manager/router", "user-manager/user"
EDIT = "add set remove enable disable"
SCHEMAS = {
    PROFILE: ("add set remove", "*name local-address remote-address dns-server session-timeout idle-timeout ~on-up ~on-down comment"),
    SECRET: (EDIT, "*name *password service profile local-address remote-address ?disabled comment !password-set"),
    AAA: ("set", "?use-radius !available !provider"),
    RADIUS: (EDIT, "*address *secret service protocol #authentication-port #accounting-port #timeout ?disabled comment !secret-set"),
    CLIENT: (EDIT + " reset-counters", "*name *address *secret protocol ?disabled comment !secret-set "
             "?close-on-nas #coa-port !active-sessions !accounting-requests !last-accounting-packet "
             "!disconnect-ack !disconnect-nak !disconnect-timeouts !accounting-failures !sent-from-cache"),
    USER: (EDIT, "*name *password address session-timeout group caller-id #shared-users attributes ?disabled comment "
           "!password-set !total-uptime !total-download !total-upload !active-sessions !active-sub-sessions "
           "!actual-profile !attributes-details !effective-shared-users !quota-reset-time !quota-usage "
           "!quota-remaining !active-limitations !admission"),
    **subscriber.SCHEMAS,
}
SINGLE = {AAA}
SECRET_FIELDS = {SECRET: {"password"}, CLIENT: {"secret"}, USER: {"password"}, RADIUS: {"secret"}}
HINTS = {
    **subscriber.HINTS,
    PROFILE: "Static PPP peer addressing, up to two DNS servers and session limits. Durations accept seconds or s/m/h/d.",
    SECRET: "Use a unique static remote IPv4 address or an addressing profile. Applies at the next PPP authentication.",
    AAA: "Controls the pppd RADIUS plug-in for OpenROS authenticator options. Does not affect administrator login.",
    RADIUS: "UDP PPP services use the pppd plug-in. Service incoming reserves a separate secret for authenticated HotSpot disconnects.",
    CLIENT: "Single-host FreeRADIUS clients. Opt in to close-on-nas for authenticated Disconnect-Requests to the configured router's CoA port, default 3799. A missing acknowledgement leaves the session open.",
    USER: "Subscriber totals in seconds and bytes. Optional caller-id requires an exact Calling-Station-Id. Set shared-users to a maximum concurrent session count or zero for unlimited. Admission limits depend on timely NAS accounting.",
}
STATE = Path("/etc/openros/access.json")
PPP = Path("/etc/ppp")
FREERADIUS = Path("/etc/freeradius/3.0")
SERVICES = ("ppp", "pppoe", "l2tp", "pptp", "sstp")
START, END = b"# BEGIN OpenROS subscriber records\n", b"# END OpenROS subscriber records\n"
DEFAULT = {
    **subscriber.DEFAULTS,
    PROFILE: {}, SECRET: {"service": "any", "profile": "default", "disabled": False},
    AAA: {"use-radius": False},
    RADIUS: {"service": "ppp", "protocol": "udp", "authentication-port": 1812,
             "accounting-port": 1813, "timeout": 3, "disabled": False},
    CLIENT: {"protocol": "udp", "disabled": False}, USER: {"disabled": False},
}


@contextmanager
def _locked():
    fd = os.open("/run/openros-access.lock", os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _initial():
    tables = {path: [] for path in SCHEMAS}
    tables[PROFILE] = [{".id": "*1", "name": "default"}]
    tables[AAA] = [{".id": "*2", **DEFAULT[AAA]}]
    return {"schema": 1, "next": 3, "tables": tables, "outbound": {}}


def _ip(value):
    try:
        addr = ipaddress.IPv4Address(value)
    except (ValueError, TypeError):
        raise ValueError("Use one IPv4 host address") from None
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local or addr.is_reserved:
        raise ValueError("Use a unicast IPv4 address")
    return str(addr)


def _duration(value):
    match = re.fullmatch(r"([0-9]{1,7})([smhd]?)", str(value))
    if not match:
        raise ValueError("Expected seconds or an s/m/h/d duration")
    seconds = int(match[1]) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[match[2]]
    if seconds > 604800:
        raise ValueError("Duration exceeds one week")
    return seconds


def _label(value):
    if (not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,62}", value)
            or value.upper() == "DEFAULT"):
        raise ValueError("Use a simple account or profile name")
    return value


def _credential(value, minimum):
    # These files have their own quoting, wildcard and @file semantics. Only
    # accept literal tokens representable identically by all the consumers.
    if (not isinstance(value, str) or not minimum <= len(value) <= 128 or value.startswith("@")
            or not re.fullmatch(r"[A-Za-z0-9!+_,./=@:-]+", value)):
        raise ValueError(f"Use {minimum} to 128 literal characters (letters, digits or !+_,./=@:-). Do not start with @")
    return value


def _normalize(path, values):
    fields = {s.lstrip("*#?~") for s in SCHEMAS[path][1].split() if not s.startswith("!")}
    if values.keys() - fields:
        raise ValueError("Unsupported subscriber attribute")
    clean = {}
    for key, value in values.items():
        if key == "group":
            value = _label(value) if value else ""
        elif key in ("user", "limitation"):
            value = _label(value)
        elif key == "rate-limit-priority":
            if not re.fullmatch("[0-8]", str(value)):
                raise ValueError("Use rate priority 1 through 8 or zero to remove it")
            value = int(value)
        elif key in ("vendor-id", "type-id"):
            if not re.fullmatch(r"[1-9][0-9]{0,7}", str(value)):
                raise ValueError("Expected a positive RADIUS dictionary identifier")
            value = int(value)
        elif key == "shared-users":
            if not re.fullmatch("[0-9]{1,3}", str(value)) or int(value) > 512:
                raise ValueError("Use 0..512 simultaneous subscriber sessions")
            value = int(value)
        elif key == "override-shared-users":
            value = str(value)
        elif key in ("attributes", "name-for-users", "outer-auths", "inner-auths", "caller-id", "from-time", "till-time",
                     "weekdays", "download-upload-limit", "transfer-limit", "rx-tx-min-rate-limit", "starts-when",
                     "reset-counters-start-time", "reset-counters-interval", *subscriber.RATES):
            if not isinstance(value, str) or len(value) > 255 or value and not value.isprintable():
                raise ValueError("Expected one short line of subscriber settings")
        elif key == "validity":
            value = subscriber.duration(value)
        elif key == "price":
            value = subscriber.price(value)
        elif key in ("name", "profile"):
            value = _label(value)
        elif key in ("on-up","on-down"):
            from openros_script_events import validate_lease_script
            value = validate_lease_script(value)
        elif key in ("password", "secret"):
            value = _credential(value, 12 if key == "password" else 16)
        elif path == RADIUS and key == "address" and ":" in value:
            value = radius.accounting.unicast(value)
        elif key in ("address", "remote-address", "local-address"):
            value = _ip(value) if value != "" else ""
        elif key == "dns-server":
            servers = str(value).split(",") if value else []
            if len(servers) > 2:
                raise ValueError("At most two DNS servers")
            value = ",".join(_ip(x) for x in servers)
        elif key in ("disabled", "use-radius", "close-on-nas"):
            if str(value).lower() not in ("true", "yes", "false", "no", "1", "0"):
                raise ValueError("Expected a boolean")
            value = str(value).lower() in ("true", "yes", "1")
        elif key in ("session-timeout", "idle-timeout", "session-limit"):
            value = _duration(value)
        elif key == "coa-port":
            if not re.fullmatch("[0-9]{4,5}", str(value)) or not 1024 <= int(value) <= 65535:
                raise ValueError("Select a nonprivileged CoA port from 1024 to 65535")
            value = int(value)
        elif key in ("authentication-port", "accounting-port", "timeout"):
            upper = 30 if key == "timeout" else 65535
            if not re.fullmatch(r"[0-9]{1,5}", str(value)) or not 1 <= int(value) <= upper:
                raise ValueError("Invalid RADIUS port or timeout")
            value = int(value)
        elif key == "service" and value not in (("ppp", "incoming") if path == RADIUS else ("any", *SERVICES)):
            raise ValueError("Unsupported service")
        elif key == "protocol" and value != "udp":
            raise ValueError("Only UDP RADIUS is supported")
        elif key == "comment" and (not isinstance(value, str) or len(value) > 255 or not value.isprintable()):
            raise ValueError("Invalid comment")
        clean[key] = value
    return clean


def _effective(secret, tables):
    profile = next((row for row in tables[PROFILE] if row["name"] == secret["profile"]), None)
    if not profile:
        raise ValueError("Unknown PPP profile or profile still in use")
    result = dict(profile)
    result.update({k: v for k, v in secret.items() if v != ""})
    if result.get("remote-address") and result["remote-address"] == result.get("local-address"):
        raise ValueError("PPP local and remote addresses must differ")
    return result


def validate_settings(data):
    # Older backups predate the policy tables. Only migrate complete legacy layouts.
    if (isinstance(data, dict) and isinstance(data.get("tables"), dict)
            and data["tables"].keys() == SCHEMAS.keys() - {subscriber.ATTRIBUTE}):
        data["tables"][subscriber.ATTRIBUTE] = []
    if (isinstance(data, dict) and isinstance(data.get("tables"), dict)
            and data["tables"].keys() == SCHEMAS.keys() - subscriber.SCHEMAS.keys()):
        data["tables"].update({path: [] for path in subscriber.SCHEMAS})
    if (not isinstance(data, dict) or data.keys() - {
            "server", "advanced", "radius-incoming", "payments", "ledger-key", "management-aaa", "subscriber-snapshot-key"
    } != {"schema", "tables", "next", "outbound"}
            or type(data["schema"]) is not int or data["schema"] != 1
            or type(data["next"]) is not int or not 3 <= data["next"] <= 0x7fffffff
            or not isinstance(data["tables"], dict) or data["tables"].keys() != SCHEMAS.keys()
            or not isinstance(data["outbound"], dict) or len(data["outbound"]) > 128
            or len(json.dumps(data).encode()) > 2 << 20):
        raise ValueError("Invalid subscriber configuration")
    for device, peer in data["outbound"].items():
        _device(device)
        if not isinstance(peer, dict) or peer.keys() != {"user", "password"}:
            raise ValueError("Invalid PPP client settings")
        _label(peer["user"])
        _credential(peer["password"], 12)
    tables = data["tables"]
    ids = set()
    for path, rows in tables.items():
        if not isinstance(rows, list) or len(rows) > (16 if path == RADIUS else 512):
            raise ValueError("Subscriber table exceeds limits")
        names = set()
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError("Invalid subscriber row")
            ident = row.get(".id", "")
            if (not isinstance(ident, str) or not re.fullmatch(r"\*[1-9A-F][0-9A-F]{0,7}", ident)
                    or ident in ids or int(ident[1:], 16) >= data["next"]):
                raise ValueError("Invalid subscriber ID")
            ids.add(ident)
            attrs = {k: v for k, v in row.items() if k != ".id"}
            if path == subscriber.ASSIGN:
                attrs.pop("_since", None)
                attrs.pop("_queue", None)
                attrs.pop("_closed", None)
            required = {s.lstrip("*#?~") for s in SCHEMAS[path][1].split() if s.startswith("*")}
            clean = _normalize(path, attrs)
            if (not DEFAULT[path].keys() <= attrs.keys() or any(not attrs.get(k) for k in required)
                    or clean != attrs or any(type(clean[k]) is not type(v) for k, v in attrs.items())):
                raise ValueError("Invalid or incomplete subscriber record")
            for k in (("name", "address") if path == CLIENT else ("name",) if path != RADIUS else ("address",)):
                if k in row:
                    key = (k, row[k], row["service"] if path == RADIUS else "")
                    if key in names:
                        raise ValueError("Duplicate subscriber name or server address")
                    names.add(key)
    if (len(tables[AAA]) != 1 or tables[AAA][0][".id"] != "*2" or not tables[PROFILE]
            or tables[PROFILE][0][".id"] != "*1" or tables[PROFILE][0]["name"] != "default"):
        raise ValueError("The default profile and PPP AAA settings are required")
    used = set()
    for secret in tables[SECRET]:
        effective = _effective(secret, tables)
        if not secret["disabled"]:
            remote = effective.get("remote-address")
            if not remote or remote in used:
                raise ValueError("Each enabled PPP account requires a unique remote-address")
            used.add(remote)
    servers = [row for row in tables[RADIUS] if not row["disabled"] and row["service"] == "ppp"]
    if any(":" in row["address"] and row["service"] != "incoming" for row in tables[RADIUS]):
        raise ValueError("IPv6 RADIUS peers require service=incoming")
    if len({r["timeout"] for r in servers}) > 1:
        raise ValueError("The PPP RADIUS client requires a shared timeout")
    if tables[AAA][0]["use-radius"] and not servers:
        raise ValueError("Configure a PPP RADIUS server before enabling RADIUS")
    subscriber.validate(tables)
    radius.validate(data)


def _load():
    data = json.loads(storage._read(STATE)) if STATE.exists() else _initial()
    validate_settings(data)
    return data


def _radius_provider():
    plugins = sorted(Path("/usr/lib/pppd").glob("*/radius.so"))
    plugins += sorted(Path("/usr/lib").glob("*-linux-gnu/pppd/*/radius.so"))
    for folder in (PPP / "radius", Path("/etc/radiusclient"), Path("/etc/radiusclient-ng")):
        if plugins and (folder / "dictionary").is_file() and (folder / "radiusclient.conf").is_file():
            return folder
    return None


def _public(path, row):
    secrets = SECRET_FIELDS.get(path, set())
    public = {key: value for key, value in row.items() if key not in secrets}
    public.update({key + "-set": bool(row.get(key)) for key in secrets})
    if path == AAA:
        public["provider"] = "pppd radius.so"
        public["available"] = _radius_provider() is not None
    return public


def _require(path):
    if path not in SCHEMAS:
        raise ValueError("Unknown access provider")
    if path.startswith("user-manager/"):
        packages.require("user-manager")


def read(path):
    _require(path)
    with _locked():
        data = _load()
        tables = data["tables"]
        if path == subscriber.ASSIGN:
            return radius.accounting.assignments(data)
        if path == subscriber.BIND:
            now = int(time.time())
            return [subscriber.window_view(r, now) for r in tables[path]]
        rows = [_public(path, row) for row in tables[path]]
        if path in (CLIENT, USER):
            radius.accounting.enrich(data, rows, path == CLIENT)
        return rows


def _records(path, lines):
    # Retain pre-existing comments and records, including unrelated outbound
    # PPP credentials. Never follow a symlink, malformed or unclosed marker.
    old = storage._read(path) if path.exists() else b""
    if START in old or END in old:
        if not old.startswith(START) or old.count(START) != 1 or old.count(END) != 1:
            raise ValueError("Managed authentication file has invalid boundaries")
        old = old.partition(END)[2]
    return START + "".join(s + "\n" for s in lines).encode() + END + old if lines else old


def _secret_lines(tables, tunnel_config=None):
    from openros_ppp_tunnels import pppd_bindings
    bindings = pppd_bindings(tunnel_config)
    result = []
    for secret in tables[SECRET]:
        # SSTP is authenticated by the private per-service concentrator
        # database. Never duplicate that password into general pppd files.
        if secret["disabled"] or secret["service"] in ("sstp", "pptp"):
            continue
        row = _effective(secret, tables)
        remote = row["remote-address"]
        options = []
        if row.get("local-address"):
            options.append(row["local-address"] + ":" + remote)
        for field, option in (("session-timeout", "maxconnect"), ("idle-timeout", "idle")):
            if row.get(field):
                options.extend((option, str(row[field])))
        if row.get("dns-server"):
            for ip in row["dns-server"].split(","):
                options.extend(("ms-dns", ip))
        services = ("ppp", "pppoe", "l2tp") if row["service"] == "any" else (row["service"],)
        for service in services:
            binding = bindings.get((service, row["name"]), {})
            if binding.get("disabled"):
                continue
            settings = options.copy()
            for field, option in (("session-timeout", "maxconnect"), ("idle-timeout", "idle")):
                seconds = binding.get(field)
                if seconds:
                    if option in settings:
                        i = settings.index(option) + 1
                        settings[i] = str(min(seconds, int(settings[i])))
                    else:
                        settings.extend((option, str(seconds)))
            suffix = " -- " + " ".join(settings) if settings else ""
            result.append(f'"{row["name"]}" "openros-{service}" "{row["password"]}" {remote}{suffix}')
    return result


def _client_files(tables):
    config = PPP / "openros-radius.conf"
    servers = PPP / "openros-radius.servers"
    active = [row for row in tables[RADIUS] if not row["disabled"] and row["service"] == "ppp"]
    if not active:
        return {config: b"", servers: b""}
    provider = _radius_provider()
    if provider is None:
        raise ValueError("This image has no configured pppd RADIUS plugin and dictionary")
    # Keep distribution-specific support paths while replacing all endpoints,
    # keys and retry policy. Only the generated peer options select this file.
    lines = []
    for line in storage._read(provider / "radiusclient.conf").decode().splitlines():
        tokens = line.split()
        if tokens and tokens[0] in ("issue", "login_radius", "login_local", "mapfile", "nologin", "seqfile"):
            lines.append(line)
    hosts = ",".join(f"{s['address']}:{s['authentication-port']}" for s in active)
    accounting = ",".join(f"{s['address']}:{s['accounting-port']}" for s in active)
    lines.extend(("auth_order radius", "login_tries 3", "login_timeout 60", f"authserver {hosts}",
                  f"acctserver {accounting}", f"servers {servers}", f"dictionary {provider / 'dictionary'}",
                  f"radius_timeout {active[0]['timeout']}", "radius_retries 3"))
    secrets = "".join(f"{s['address']}\t{s['secret']}\n" for s in active)
    return {config: ("\n".join(lines) + "\n").encode(), servers: secrets.encode()}


def _ppp_files(tables, tunnel_config=None):
    records = _secret_lines(tables, tunnel_config)
    files = {PPP / name: _records(PPP / name, records) for name in ("chap-secrets", "pap-secrets")}
    files.update(_client_files(tables))
    for service in SERVICES:
        if service == "sstp":
            continue
        path = PPP / "peers" / ("openros-" + service)
        options = ["auth", "refuse-eap", "name openros-" + service]
        if tables[AAA][0]["use-radius"]:
            options.extend(("plugin radius.so", f"radius-config-file {PPP / 'openros-radius.conf'}"))
        files[path] = ("\n".join(options) + "\n").encode()
    return files


def _server_files(tables, interim=0, *, require_profiles=False):
    clients = FREERADIUS / "clients.conf"
    users = FREERADIUS / "mods-config/files/authorize"
    if not clients.is_file() or not users.is_file():
        raise ValueError("FreeRADIUS configuration files are unavailable")
    entries = []
    for row in tables[CLIENT]:
        if row["disabled"]:
            continue
        entries.extend((f"client openros_{row['.id'][1:]} {{", f"    ipaddr = {row['address']}",
                        f"    shortname = \"{row['name']}\"", "    proto = udp",
                        f"    secret = \"{row['secret']}\"", "    require_message_authenticator = yes", "}", ""))
    # Do not leak private dictionary fields into distribution-wide config.
    accounts = [] if tables[subscriber.ATTRIBUTE] else _subscriber_records(tables, interim, require_profiles)
    return {clients: _records(clients, entries), users: _records(users, accounts)}


def _subscriber_records(tables, interim, require_profiles, *, inner=False, class_key=None):
    accounts = []
    from openros_subscriber_limits import Policies
    constraints = Policies(tables)
    for row in tables[USER]:
        if row["disabled"] or require_profiles and row["name"] not in constraints.assignments:
            continue
        compiled = subscriber.compile_user(row, tables, inner=inner)
        if not compiled:
            continue
        checks, replies = compiled
        if class_key:
            replies.append("Class := 0x" + subscriber.accounting_class(row, tables, class_key).hex())
        if interim:
            replies.append(f"Acct-Interim-Interval := {interim}")
        if constraints.guarded(row):
            checks += ", Tmp-Integer-0 := " + str(int(row[".id"][1:], 16))
        accounts.append(checks)
        if replies:
            accounts.append("\t" + ",\n\t".join(replies))
        accounts.append("")
    return accounts


def _server_group():
    for name in ("freerad", "freeradius"):
        try:
            return grp.getgrnam(name).gr_gid
        except KeyError:
            continue
    raise ValueError("FreeRADIUS service group unavailable")


def _commit(files):
    """Publish only validated files. Undo partial writes on an ordinary I/O error."""
    previous = {}
    for path in files:
        if path.is_symlink() or any(parent.is_symlink() for parent in path.parents):
            raise ValueError("Unexpected authentication file link")
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.exists():
            info = path.stat()
            previous[path] = (storage._read(path), info.st_uid, info.st_gid, info.st_mode & 0o777)
        else:
            previous[path] = None
    group = _server_group() if any(FREERADIUS in path.parents for path in files) else None
    changed = []
    try:
        for path, contents in files.items():
            changed.append(path)
            if contents is None:
                path.unlink(missing_ok=True)
                storage._flush(path.parent)
                continue
            storage._write(path, contents)
            if FREERADIUS in path.parents:
                os.chown(path, 0, group)
                os.chmod(path, 0o640)
    except OSError:
        failed = False
        for path in reversed(changed):
            try:
                old = previous[path]
                if old is None:
                    path.unlink(missing_ok=True)
                else:
                    contents, uid, gid, mode = old
                    storage._write(path, contents)
                    os.chown(path, uid, gid)
                    os.chmod(path, mode)
            except OSError:
                failed = True
        if failed:
            raise ValueError("Authentication file rollback incomplete. Inspect storage before reloading services") from None
        raise ValueError("Could not save authentication settings") from None


def _save(data, files):
    from openros_pppoe import guard_access
    from openros_ppp_tunnels import guard_access as guard_tunnel_access
    guard_tunnel_access(_load()["tables"], data["tables"])
    guard_access(data)
    radius.accounting.start(data)
    # The only persistent source of truth is access.json. Never import a
    # distribution's PPP or FreeRADIUS files from the backup volume.
    files[STATE] = (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()
    _commit(files)


def change(path, verb, attrs):
    _require(path)
    if verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported subscriber operation")
    values = dict(attrs)
    ref = values.pop(".id", None)
    if verb in ("enable", "disable", "remove", "activate", "reset-counters") and values:
        raise ValueError("Expected only a subscriber ID")
    with _locked():
        data = _load()
        rows = data["tables"][path]
        previous_profiles = [dict(r) for r in rows] if path == PROFILE else None
        if verb == "add":
            if ref is not None:
                raise ValueError("Subscriber IDs are assigned automatically")
            row = {".id": f"*{data['next']:X}", **DEFAULT[path], **_normalize(path, values)}
            if path == subscriber.ASSIGN:
                if not row.get("user") or not row.get("profile"):
                    raise ValueError("Choose a subscriber and profile")
                subscriber.enqueue(data["tables"], row, int(time.time()))
            data["next"] += 1
            rows.append(row)
        else:
            if path == AAA and ref is None:
                ref = "*2"
            row = next((r for r in rows if r[".id"] == ref), None)
            if not row:
                raise ValueError("No such subscriber record")
            if verb == "reset-counters" and path == CLIENT:
                radius.accounting.reset_router(data, row)
                return {".id": ref, "accounting-requests": 0}
            if path in (USER, CLIENT) and (verb == "remove" or
                    any(k in values and values[k] != row.get(k, "") for k in ("name", "address"))):
                radius.accounting.guard_identity(data, row, path == CLIENT)
            if path == subscriber.ASSIGN and (verb == "activate" or not row.get("_queue")):
                user = next(r for r in data["tables"][USER] if r["name"] == row["user"])
                radius.accounting.guard_identity(data, user, False)
            if verb == "remove":
                rows.remove(row)
            elif verb == "activate" and path == subscriber.ASSIGN:
                subscriber.activate(data["tables"], row, int(time.time()), manual=True)
            elif verb in ("enable", "disable"):
                row["disabled"] = verb == "disable"
            else:
                if not values:
                    raise ValueError("Missing subscriber settings")
                previous_policy = row.get("profile"), row.get("user")
                row.update(_normalize(path, values))
                if path == subscriber.ASSIGN and previous_policy != (row.get("profile"), row.get("user")):
                    if row["user"] != previous_policy[1] or row.get("_queue") == "used":
                        raise ValueError("A subscription cannot change owner or rewrite a used profile")
                    if not row.get("_queue"):
                        row["_since"] = subscriber.start_time(data["tables"], row.get("profile"), int(time.time()))
        validate_settings(data)
        if path == PROFILE:
            from openros_ovpn import guard_profiles
            from openros_ppp_options import guard_profiles as guard_line_profiles
            guard_profiles(previous_profiles, rows)
            guard_line_profiles(previous_profiles, rows)
        if path.startswith("user-manager/"):
            radius.commit(data, _load(), _server_files(data["tables"]))
        else:
            _save(data, _ppp_files(data["tables"]))
        if verb == "remove":
            return {"removed": True, ".id": ref}
        if path == subscriber.ASSIGN:
            return subscriber.public(row, data["tables"])
        return _public(path, row)


def _device(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}", value):
        raise ValueError("Invalid PPP client link")
    return value


def _outbound_file(device):
    return PPP / "peers" / ("openros-client-" + _device(device))


def _outbound_options(device, peer):
    # Credentials belong in a private peer options file. The global
    # pap-secrets and chap-secrets remain scoped to incoming subscribers.
    return (f'plugin rp-pppoe.so\nnic-{device}\nuser "{peer["user"]}"\n'
            f'password "{peer["password"]}"\nhide-password\nnoauth\n').encode()


def configure_client(device, user, password):
    from openros_pppoe import guard_interface
    guard_interface(device)
    with _locked():
        data = _load()
        peer = {"user": _label(user), "password": _credential(password, 12)}
        data["outbound"][_device(device)] = peer
        validate_settings(data)
        path = _outbound_file(device)
        _save(data, {path: _outbound_options(device, peer)})
        return {"interface": device, "peer": path.name, "activation": "manual"}


def remove_client(device):
    with _locked():
        data = _load()
        if data["outbound"].pop(_device(device), None) is None:
            raise ValueError("No such PPP client link")
        _save(data, {_outbound_file(device): None})
        return {"interface": device, "removed": True}


def clients():
    with _locked():
        return [{"interface": dev, "user": peer["user"], "peer": _outbound_file(dev).name,
                 "activation": "manual"} for dev, peer in _load()["outbound"].items()]


def configure_server():
    with _locked():
        tables = _load()["tables"]
        if not (tables[AAA][0]["use-radius"] or any(
                not row["disabled"] and row["service"] in ("pppoe", "any") for row in tables[SECRET])):
            raise ValueError("Configure PPPoE subscriber authentication via ppp/secret or ppp/aaa first")
        _commit(_ppp_files(tables))
        return {"peer": "openros-pppoe", "authentication": "configured", "activation": "manual"}


def boot():
    if not STATE.exists():
        return
    with _locked():
        data = _load()
        tables = data["tables"]
        files = {_outbound_file(dev): _outbound_options(dev, peer)
                 for dev, peer in data["outbound"].items()}
        if tables[SECRET] or tables[RADIUS] or tables[AAA][0]["use-radius"]:
            files.update(_ppp_files(tables))
        if (tables[CLIENT] or tables[USER]) and packages.enabled("user-manager"):
            files.update(_server_files(tables))
        _commit(files)
        radius.accounting.start(data)
        if packages.enabled("user-manager") and data.get("server", {}).get("enabled"):
            radius.apply(data)


def pppd_owner(device):
    if not re.fullmatch(r"ppp[0-9]{1,8}", device):
        return None
    pid = storage._read(Path("/run") / (device + ".pid"), 128).splitlines()[0].decode().strip()
    if not re.fullmatch(r"[1-9][0-9]{0,8}", pid):
        return None
    proc = Path("/proc") / pid
    if (proc.stat().st_uid != 0 or not (proc / "exe").samefile("/usr/sbin/pppd")):
        return None
    # Inspect only the selected peer. Process arguments are never returned.
    tokens = storage._read(proc / "cmdline", 16384).decode().split("\0")
    peers = {value for option, value in zip(tokens, tokens[1:]) if option in ("call", "name")}
    files = {value for option, value in zip(tokens, tokens[1:]) if option == "file"}
    matches = {service for service in ("ppp", "pppoe", "l2tp") if "openros-" + service in peers}
    if "/run/openros-pppoe/options" in files:
        matches.add("pppoe")
    if "/run/openros-l2tpv2/ppp.options" in files:
        matches.add("l2tp")
    if len(matches) != 1:
        return None
    birth = int((proc / "stat").read_text().rsplit(")", 1)[1].split()[19])
    return matches.pop(), int(pid), birth


def _session(device):
    owner = pppd_owner(device)
    if not owner:
        return None
    start = owner[2] / os.sysconf("SC_CLK_TCK")
    uptime = max(0, int(float(Path("/proc/uptime").read_text().split()[0]) - start))
    return owner[0], uptime


def enrich_active(rows):
    """Enrich local managed pppd links only when the peer address is unambiguous."""
    if not rows or not STATE.exists():
        return rows
    from openros_network import command
    with _locked():
        tables = _load()["tables"]
    if tables[AAA][0]["use-radius"]:
        return rows  # A RADIUS-assigned address does not identify a local account.
    accounts = [_effective(s, tables) for s in tables[SECRET] if not s["disabled"]]
    if not accounts:
        return rows
    try:
        links = json.loads(command("ip", "-j", "-4", "address", "show"))
        peers = {link["ifname"]: {peer.split("/")[0] for addr in link.get("addr_info", [])
                                  if (peer := addr.get("peer") or addr.get("address"))
                                  and peer.split("/")[0] != addr.get("local")} for link in links}
    except (OSError, ValueError, subprocess.SubprocessError):
        return rows
    result = []
    tunnels = {}
    if any(re.fullmatch(r"or(?:pptp|sstp)\d+", row["interface"]) for row in rows):
        from openros_ppp_tunnels import active_sessions
        tunnels = active_sessions()
    for row in rows:
        device = row["interface"]
        addresses = peers.get(device, set())
        link = tunnels.get(device)
        if link and link["address"] in addresses:
            account = next((a for a in accounts if a["service"] == link["service"]
                            and a["name"] == link["user"] and a["remote-address"] == link["address"]), None)
            if account:
                result.append({**row, **link, "profile": account["profile"]})
                continue
        if len(addresses) == 1:
            try:
                session = _session(device)
            except (OSError, ValueError, IndexError):
                session = None
            if session:
                service, uptime = session
                account = next((s for s in accounts if s["service"] in ("any", service)
                                and s["remote-address"] in addresses), None)
                if account:
                    row = {**row, "name": account["name"], "service": service,
                           "profile":account["profile"], "local-address":account.get("local-address",""),
                           "address": account["remote-address"], "uptime": f"{uptime}s"}
        result.append(row)
    return result


if __name__ == "__main__":
    if sys.argv[1:] != ["replay"]:
        raise SystemExit("Expected replay")
    try:
        boot()
    except (ValueError, OSError):
        raise SystemExit("Unable to prepare subscriber files. Check storage and local AAA providers.") from None
