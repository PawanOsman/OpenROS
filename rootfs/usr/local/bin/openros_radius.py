# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Explicit, independent FreeRADIUS files server for local subscriber authentication."""
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import select
import shutil
import signal
import subprocess
import time

from openros_network import atomic, command
import openros_accounting as accounting
import openros_aaa as aaa
import openros_packages as packages
import openros_storage as storage
import openros_subscriber_limits as limits
import openros_subscriber_ttls as ttls
import openros_subscriber as subscriber

SERVER = "user-manager"
DB = SERVER + "/database"
ATTRIBUTES = SERVER + "/attribute"
SCHEMAS = {
    SERVER: ("set", "?enabled src-address #authentication-port ?accounting-enabled #accounting-port ?use-profiles "
             "ttls-certificate ?require-class !ttls-users !require-message-auth !running !provider !status !accounting !clients !users !active-sessions"),
    DB: ("cleanup save load", "name ?overwrite !db-path !routers !users !active-users !size !db-size !free-disk-space !sessions !active-sessions !session-bytes !receipts !provider !snapshots !snapshot-storage"),
    ATTRIBUTES: subscriber.SCHEMAS[ATTRIBUTES],
    **accounting.SCHEMAS,
    **aaa.SCHEMAS,
}
SINGLE = {SERVER, DB, *accounting.SINGLE, aaa.BASE}
HINTS = {
    **accounting.HINTS,
    **aaa.HINTS,
    SERVER: "Bind one local IPv4 address. EAP-TTLS uses a dedicated TLS server certificate with DNS SAN, matching inner and outer usernames, and group-approved inner PAP or CHAP. Require Class binds signed NAS accounting to the admitted subscriber and profile. The NAS must echo Class on every session report.",
    DB: "Save and load encrypted local subscriber policy snapshots by name. Load requires overwrite=yes, the service stopped and all sessions closed. Receipts and accounting history stay current. Cleanup compacts old closed records.",
    ATTRIBUTES: subscriber.HINTS[ATTRIBUTES],
}
DEFAULT = {"enabled": False, "src-address": "", "authentication-port": 1812,
           "accounting-enabled": False, "accounting-port": 1813, "use-profiles": False,
           "ttls-certificate": "", "require-class": False}
RUN = Path("/run/openros-radius")
OWNER = RUN / "owner"
PROGRAM = Path("/usr/sbin/freeradius")


def validate(data):
    if "subscriber-snapshot-key" in data and (not isinstance(data["subscriber-snapshot-key"], str)
            or not re.fullmatch("[0-9a-f]{64}", data["subscriber-snapshot-key"])):
        raise ValueError("Invalid local subscriber snapshot key")
    row = data.get("server", DEFAULT)
    if isinstance(row, dict) and row.keys() == {"enabled", "src-address", "authentication-port"}:
        row.update({"accounting-enabled": False, "accounting-port": 1813})
    if isinstance(row, dict):
        row.setdefault("ttls-certificate", "")
        row.setdefault("require-class", False)
    if isinstance(row, dict) and row.keys() == DEFAULT.keys() - {"use-profiles"}:
        row["use-profiles"] = False
    if (not isinstance(row, dict) or row.keys() != DEFAULT.keys() or type(row["enabled"]) is not bool
            or type(row["authentication-port"]) is not int or not 1024 <= row["authentication-port"] <= 65535
            or type(row["accounting-enabled"]) is not bool or type(row["use-profiles"]) is not bool
            or type(row["require-class"]) is not bool or not isinstance(row["ttls-certificate"], str)
            or row["ttls-certificate"] and not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", row["ttls-certificate"])
            or type(row["accounting-port"]) is not int or not 1024 <= row["accounting-port"] <= 65535
            or row["accounting-enabled"] and row["authentication-port"] == row["accounting-port"]
            or not isinstance(row["src-address"], str)):
        raise ValueError("Invalid User Manager service settings")
    if row["src-address"] or row["enabled"]:
        address = ipaddress.IPv4Address(row["src-address"])
        if address.is_multicast or address.is_unspecified or address.is_reserved or str(address) != row["src-address"]:
            raise ValueError("Choose a local unicast IPv4 address")
    accounting.validate(data)
    if row["require-class"] and (not row["accounting-enabled"] or
            not data.get("advanced", accounting.ADV_DEFAULT)["require-message-authenticator"]):
        raise ValueError("Class binding requires signed NAS accounting")
    if row["enabled"]:
        if _tunneled(data) and not row["ttls-certificate"]:
            raise ValueError("Select the EAP-TTLS server credential before enabling these subscribers")
        for name in ("user-manager/router", "user-manager/user"):
            if not any(not r["disabled"] for r in data["tables"][name]):
                raise ValueError("Enable a router and a subscriber before starting User Manager")
        if limits.Policies(data["tables"]).required(data["tables"]) and (
                not row["accounting-enabled"] or not data.get("advanced", accounting.ADV_DEFAULT)["require-message-authenticator"]):
            raise ValueError("Profile queues, shared users, multiple limitations, timed quotas and first-accounting activation require signed accounting")
    aaa.validate(data)


def _tunneled(data):
    groups = {r["name"] for r in data["tables"]["user-manager/user/group"]
              if "eap-ttls" in r.get("outer-auths", "").split(",")}
    return sum(1 for row in data["tables"]["user-manager/user"] if not row["disabled"] and row.get("group") in groups)


def check_certificate(name):
    import openros_access as access
    if access.STATE.exists() and access._load().get("server", {}).get("ttls-certificate") == name:
        raise ValueError("Remove the User Manager TTLS certificate reference first")


def _owned():
    try:
        row = json.loads(storage._read(OWNER))
        pid = row["pid"]
        proc = Path("/proc") / str(pid)
        if (proc / "stat").read_text().split()[21] == row["birth"] and (proc / "exe").samefile(PROGRAM):
            return pid
    except (FileNotFoundError, ProcessLookupError):
        pass
    return None


def _view(data):
    cfg = data.get("server", DEFAULT)
    running = bool(_owned())
    try:
        sessions = sum(not r["ended"] for r in accounting._read(data, accounting.SESSION))
    except (OSError, ValueError, KeyError):
        sessions = "ledger unavailable"
    return {".id": "*1", **cfg, "provider": "FreeRADIUS", "running": running, "require-message-auth": True,
            "ttls-users": _tunneled(data),
            "status": "running" if running else "inactive" if cfg["enabled"] else "disabled",
            "accounting": accounting.status(data, accounting.SESSION), "active-sessions": sessions,
            "clients": sum(not r["disabled"] for r in data["tables"]["user-manager/router"]),
            "users": sum(not r["disabled"] for r in data["tables"]["user-manager/user"])}


def _attributes():
    from openros_extras import _attributes as standard, _row
    from openros_subscriber import REPLIES
    rows = standard()
    for label, code in (("mikrotik", 14988), ("microsoft", 311), ("cisco", 9)):
        dictionary = Path("/usr/share/freeradius/dictionary." + label)
        if not dictionary.is_file():
            continue
        vendor = None
        for line in storage._read(dictionary).decode("utf-8").splitlines():
            tokens = line.split()
            if len(tokens) >= 3 and tokens[0] == "VENDOR":
                vendor = code if tokens[2] == str(code) else None
            if vendor and len(tokens) >= 4 and tokens[0] == "ATTRIBUTE" and tokens[2].isdecimal() and 1 <= int(tokens[2]) <= 255:
                _, name, number, typ = tokens[:4]
                rows.append(_row(ATTRIBUTES, (dictionary.name, name), name=name,
                                 **{"standard-name": name, "vendor-id": vendor, "type-id": int(number), "value-type": typ}))
    usage = {
        "Access-Request": {"User-Name", "User-Password", "CHAP-Password", "CHAP-Challenge", "EAP-Message", "State",
                           "Calling-Station-Id", "Message-Authenticator"},
        "Access-Accept": REPLIES | {"Class", "EAP-Message", "Framed-IP-Address", "Idle-Timeout", "Session-Timeout", "Mikrotik-Rate-Limit", "Acct-Interim-Interval"}
                         | {"Mikrotik-" + d + "-Limit" + high for d in ("Recv", "Xmit", "Total")
                            for high in ("", "-Gigawords")},
        "Accounting-Request": {"User-Name", "Class", "NAS-IP-Address", "NAS-Identifier", "NAS-Port-Type", "NAS-Port-Id",
                               "Calling-Station-Id", "Framed-IP-Address", "Event-Timestamp", "Message-Authenticator",
                               "Acct-Status-Type", "Acct-Session-Id", "Acct-Multi-Session-Id", "Acct-Session-Time",
                               "Acct-Terminate-Cause", "Acct-Input-Octets", "Acct-Output-Octets",
                               "Acct-Input-Gigawords", "Acct-Output-Gigawords"},
        "Disconnect-Request": {"User-Name", "NAS-IP-Address", "NAS-Identifier", "Calling-Station-Id",
                               "Framed-IP-Address", "Acct-Session-Id", "Event-Timestamp", "Message-Authenticator"},
    }
    usage["CoA-Request"] = usage["Disconnect-Request"] | {"Session-Timeout"}
    for row in rows:
        row.setdefault("vendor-id", 0)
        row["custom"] = False
        row["packet-types"] = ",".join(packet for packet, fields in usage.items() if row["name"] in fields)
        row["subscriber-reply"] = row["name"] in REPLIES
    return rows


def _directory(create=False):
    root = storage.RW if storage.status()["persistent"] else Path("/run")
    directory = root / ".openros-subscriber-snapshots"
    if create:
        directory.mkdir(mode=0o700, exist_ok=True)
    if directory.is_symlink() or directory.exists() and (
            not directory.is_dir() or directory.stat().st_uid != 0 or directory.stat().st_mode & 0o077):
        raise ValueError("Unsafe local subscriber snapshot directory")
    return directory


def _names():
    directory = _directory()
    if not directory.exists():
        return []
    return sorted(path.stem for path in directory.glob("*.ums") if not path.is_symlink()
                  and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}", path.stem))


def _snapshot(data, verb, attrs):
    """Only the subscriber tables can cross this boundary. Do not rewind accounting."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import openros_access as access
    values = dict(attrs)
    if values.pop(".id", "*1") != "*1" or values.keys() - {"name", "overwrite"}:
        raise ValueError("Choose a local subscriber snapshot by name")
    name, overwrite = values.get("name"), values.get("overwrite", False)
    if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}", name) or type(overwrite) is not bool:
        raise ValueError("Use a short snapshot name containing letters, digits, underscores or hyphens")
    target = _directory(verb == "save") / (name + ".ums")
    if target.is_symlink():
        raise ValueError("Unexpected subscriber snapshot link")
    tables = {k: v for k, v in data["tables"].items() if k.startswith("user-manager/")}
    label = b"OpenROS subscriber policy v1\0" + name.encode("ascii")
    if verb == "save":
        if target.exists() and not overwrite:
            raise ValueError("This snapshot already exists. Specify overwrite=yes to replace it")
        if not target.exists() and len(_names()) >= 16:
            raise ValueError("All 16 local snapshot slots are in use")
        if "subscriber-snapshot-key" not in data:
            data["subscriber-snapshot-key"] = secrets.token_hex(32)
            access.validate_settings(data)
            access._save(data, {})
        nonce = secrets.token_bytes(12)
        body = json.dumps(tables, separators=(",", ":"), sort_keys=True).encode()
        encrypted = AESGCM(bytes.fromhex(data["subscriber-snapshot-key"])).encrypt(nonce, body, label)
        storage._write(target, nonce + encrypted)
        return {".id": "*1", "name": name, "saved": True, "size": len(encrypted) + 12}
    if not overwrite or data.get("server", DEFAULT)["enabled"] or _owned():
        raise ValueError("Stop User Manager and specify overwrite=yes before replacing subscriber policy")
    if any(not row["ended"] for row in accounting._read(data, accounting.SESSION)):
        raise ValueError("Close active subscriber accounting sessions before loading a snapshot")
    if "subscriber-snapshot-key" not in data or not target.is_file():
        raise ValueError("No local subscriber snapshot with that name")
    raw = storage._read(target)
    try:
        body = AESGCM(bytes.fromhex(data["subscriber-snapshot-key"])).decrypt(raw[:12], raw[12:], label)
        restored = json.loads(body)
    except (InvalidTag, ValueError, TypeError):
        raise ValueError("Subscriber snapshot integrity check failed") from None
    if isinstance(restored, dict) and restored.keys() == tables.keys() - {ATTRIBUTES}:
        restored[ATTRIBUTES] = []
    if not isinstance(restored, dict) or restored.keys() != tables.keys():
        raise ValueError("Incompatible subscriber snapshot")
    replacement = {**data, "tables": {**data["tables"], **restored}}
    access.validate_settings(replacement)
    access._save(replacement, access._server_files(replacement["tables"]))
    return {".id": "*1", "name": name, "loaded": True, "users": len(restored[access.USER])}


def read(path):
    import openros_access as access
    if path == aaa.BASE:
        return aaa.read()
    if path in accounting.SCHEMAS:
        return accounting.read(path)
    packages.require("user-manager")
    if path == ATTRIBUTES:
        return _attributes() + [{**r, "custom": True, "subscriber-reply": True, "standard-name": r["name"]}
                                for r in access.read(ATTRIBUTES)]
    with access._locked():
        data = access._load()
        if path == SERVER:
            return [_view(data)]
        tables = data["tables"]
        size = access.STATE.stat().st_size if access.STATE.exists() else 0
        directory = storage.RW if storage.status()["persistent"] else Path("/run")
        ledger = accounting._ledger(data)[0] if "ledger-key" in data else None
        usage = ledger.stat().st_size if ledger and ledger.exists() else 0
        sessions = accounting._read(data, accounting.SESSION)
        return [{".id": "*1", "db-path": str(access.STATE), "provider": "OpenROS", "size": size,
                 "snapshots": ",".join(_names()), "snapshot-storage": "data disk" if directory == storage.RW else "memory",
                 "db-size": size + usage, "free-disk-space": shutil.disk_usage(directory).free,
                 "session-bytes": usage, "sessions": len(sessions), "receipts": len(data.get("payments", [])),
                 "active-sessions": sum(not r["ended"] for r in sessions),
                 "routers": len(tables[access.CLIENT]), "users": len(tables[access.USER]),
                 "active-users": sum(not r["disabled"] for r in tables[access.USER])}]


def _stop():
    pid = _owned()
    if pid:
        fd = os.pidfd_open(pid)
        try:
            if pid != _owned():
                raise ValueError("RADIUS process ownership changed")
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            poller = select.poll()
            poller.register(fd, select.POLLIN)
            if not poller.poll(5000):
                raise ValueError("The managed RADIUS server is still stopping")
        finally:
            os.close(fd)
    for name in ("owner", "authorize", "authorize-inner", "dictionary", "ttls.crt", "ttls.key", "radiusd.conf",
                 "admission.sqlite3", "admission.sqlite3-journal"):
        (RUN / name).unlink(missing_ok=True)


def _config(row, clients, guarded=False):
    # Exclude the distribution's sample clients, default virtual servers,
    # password logging, dynamic clients and external authentication modules.
    tunnel = bool(row.get("ttls-certificate"))
    guard = limits.authorize() if guarded else ""
    return f"""name = openros
prefix = /usr
libdir = /usr/lib/freeradius
raddbdir = {RUN}
run_dir = {RUN}
logdir = {RUN}
hostname_lookups = no
max_request_time = 10
max_requests = 512
log {{
    destination = null
    auth = no
    auth_badpass = no
    auth_goodpass = no
}}
security {{
    allow_core_dumps = no
    require_message_authenticator = yes
}}
{clients}
modules {{
{limits.sql() if guarded else ""}
{ttls.modules(RUN) if tunnel else ""}
    files {{
        filename = {RUN}/authorize
    }}
    pap {{
        normalise = yes
    }}
    chap {{
    }}
    expiration {{
    }}
    logintime {{
        minimum_timeout = 60
    }}
}}
server openros {{
    listen {{
        type = auth
        ipaddr = {row['src-address']}
        port = {row['authentication-port']}
    }}
    authorize {{
{ttls.DISPATCH if tunnel else ""}
        if (&EAP-Message || (&User-Password && &CHAP-Password)) {{
            reject
        }}
        chap
        files
        if (!&control:Cleartext-Password) {{
            reject
        }}
{guard}
        expiration
        logintime
        pap
    }}
    authenticate {{
{ttls.AUTH if tunnel else ""}
        Auth-Type PAP {{
            pap
        }}
        Auth-Type CHAP {{
            chap
        }}
    }}
{ttls.REJECT if tunnel else ""}
}}
{ttls.inner(guard) if tunnel else ""}
"""


def _private_dictionary(tables):
    private = {r["vendor-id"] for r in tables[ATTRIBUTES]}
    if private:
        root = Path("/usr/share/freeradius")
        for file in root.glob("dictionary.*"):
            if not file.is_file() or file.is_symlink():
                continue
            for line in storage._read(file, 2 << 20).splitlines():
                fields = line.split()
                if (len(fields) >= 3 and fields[0] == b"VENDOR" and fields[2].isdigit()
                        and int(fields[2]) in private):
                    raise ValueError("A local reply definition conflicts with an installed RADIUS vendor")
    return subscriber.dictionary(tables).encode("ascii")


def apply(data):
    from openros_access import _server_files, _server_group, _subscriber_records, START, END, FREERADIUS
    row = data.get("server", DEFAULT)
    if not row["enabled"]:
        _stop()
        return
    packages.require("user-manager")
    validate(data)
    local = json.loads(command("ip", "-j", "-4", "addr", "show"))
    if not any(a["local"] == row["src-address"] for d in local for a in d.get("addr_info", [])):
        raise ValueError("User Manager needs an assigned local IPv4 address")
    group = _server_group()
    user = next((u for u in pwd.getpwall() if u.pw_name in ("freerad", "freeradius") and u.pw_gid == group), None)
    if user is None or not user.pw_uid or not group:
        raise ValueError("Missing unprivileged FreeRADIUS service account")
    interim = data.get("advanced", accounting.ADV_DEFAULT)["interim-update"] if row["accounting-enabled"] else 0
    files = _server_files(data["tables"], interim, require_profiles=row["use-profiles"])
    def managed(path):
        body = files[FREERADIUS/path]
        if not body.startswith(START) or END not in body:
            raise ValueError("No active RADIUS records")
        return body[len(START):].partition(END)[0]
    guarded = limits.Policies(data["tables"]).required(data["tables"])
    conf = _config(row, managed("clients.conf").decode("ascii"), guarded)
    def authorized(inner):
        lines = _subscriber_records(data["tables"], interim, row["use-profiles"], inner=inner,
                                    class_key=data["ledger-key"] if row["require-class"] else None)
        return ("\n".join(lines) + "\nDEFAULT Auth-Type := Reject\n").encode("ascii")
    material = {"authorize": authorized(False), "radiusd.conf": conf.encode(),
                "dictionary": _private_dictionary(data["tables"])}
    if row["ttls-certificate"]:
        material.update(ttls.credential(row["ttls-certificate"]))
        material["authorize-inner"] = authorized(True)
    RUN.mkdir(mode=0o750, exist_ok=True)
    os.chown(RUN, 0, group)
    os.chmod(RUN, 0o750)
    _stop()
    if guarded:
        # A grant appears only after the accounting listener reports readiness.
        limits.publish(data, accounting._rows(data), group, ready=False)
    for name, contents in material.items():
        path = RUN / name
        storage._write(path, contents)
        os.chown(path, 0, group)
        os.chmod(path, 0o640)
    proc = subprocess.Popen([str(PROGRAM), "-f", "-s", "-d", str(RUN)], start_new_session=True,
                            user=user.pw_uid, group=group, extra_groups=[], umask=0o077,
                            cwd=RUN, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "TZ": "UTC"},
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        birth = Path(f"/proc/{proc.pid}/stat").read_text().split()[21]
        atomic(OWNER, json.dumps({"pid": proc.pid, "birth": birth}))
        try:
            proc.wait(timeout=.5)
        except subprocess.TimeoutExpired:
            return
        raise ValueError("The local RADIUS server could not start")
    except BaseException:
        if proc.poll() is None:
            proc.terminate()
        raise


def commit(data, previous, files):
    import openros_access as access
    if not (previous.get("server", DEFAULT)["enabled"] or data.get("server", DEFAULT)["enabled"]):
        access._save(data, files)
        return
    try:
        apply(data)
        access._save(data, files)
    except Exception:
        apply(previous)
        raise


def change(path, verb, attrs):
    import openros_access as access
    if path == aaa.BASE:
        return aaa.change(verb, attrs)
    if path in accounting.SCHEMAS:
        return accounting.change(path, verb, attrs)
    if path == ATTRIBUTES:
        return access.change(path, verb, attrs)
    packages.require("user-manager")
    if path == DB:
        if verb in ("save", "load"):
            with access._locked():
                return _snapshot(access._load(), verb, attrs)
        if verb != "cleanup" or attrs not in ({}, {".id": "*1"}):
            raise ValueError("Choose the local subscriber database")
        with access._locked():
            return accounting.compact(access._load())
    attrs = attrs.copy()
    if (path != SERVER or verb != "set" or attrs.pop(".id", "*1") != "*1"
            or not attrs or attrs.keys() - DEFAULT.keys()):
        raise ValueError("Invalid User Manager action")
    with access._locked():
        previous = access._load()
        if ("require-class" in attrs and attrs["require-class"] != previous.get("server", DEFAULT)["require-class"]
                and any(not s["ended"] for s in accounting._rows(previous))):
            raise ValueError("Close all subscriber sessions before changing Class enforcement")
        data = {**previous, "server": {**previous.get("server", DEFAULT), **attrs}}
        if data["server"]["accounting-enabled"] and "ledger-key" not in data:
            data["ledger-key"] = secrets.token_hex(32)
        access.validate_settings(data)
        commit(data, previous, {})
        return _view(data)
