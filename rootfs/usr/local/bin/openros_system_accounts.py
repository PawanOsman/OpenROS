# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The accounts of /user, their groups and what each group may do.

Accounts live beside their password verifiers. A record has a group, an address list, a comment and a state, all of
them optional. One without a group was made before groups existed, when every account was an administrator, and stays
one. The admin account is also root on the console and in the files of the system, so its group is fixed.

The WinBox server asks admitted() when a client connects. It and the web interface ask refusal() before each request.
The clients that send the words of a command have openros_rights.py for that, and openros_sign_in.py checks who they are.
"""
import base64
from contextlib import contextmanager
import contextvars
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import sys
import threading
import time
import weakref

from openros_accounts import USERS, change as change_password, records, verifier
from openros_network import atomic

ADMIN = "admin"
SERVER = Path("/usr/local/bin/openros-winbox")
KEYS = Path("/etc/openros/authorized_keys")
LOGINS = Path("/run/openros-logins.json")
# One file for each session. A session whose file is gone has been ended.
PRESENT = Path("/run/openros-sessions")
GROUPS = "@groups"
NOTE = "system default user"
# The policies of a group with their bit numbers, in the order a listing has them.
POLICIES = {"local": (1, "Sign in at the console"), "telnet": (2, "Sign in with Telnet"), "ssh": (3, "Sign in with SSH"),
            "ftp": (4, "Copy files over FTP"), "reboot": (5, "Reboot or shut down the router"),
            "read": (6, "See the settings"), "write": (7, "Change the settings"),
            "policy": (8, "Manage users, keys, scripts, certificates and backups"),
            "test": (9, "Run tools such as ping"), "winbox": (10, "Sign in with WinBox"),
            "password": (11, "Change the own password"), "web": (12, "Sign in to the web interface"),
            "sniff": (13, "Capture packets"), "sensitive": (14, "See passwords and keys"),
            "api": (15, "Sign in with the API"), "romon": (16, "Reach other routers with RoMON"),
            "rest-api": (19, "Use the REST interface")}
EVERY = frozenset(POLICIES)
# What an account needs to do everything in WinBox. The other policies name the services an account signs in to. Two allow
# nothing: "romon" and "sensitive". The secrets OpenROS shows at all, such as the name of an SNMP community, take "policy".
ALL = frozenset({"reboot", "read", "write", "policy", "test", "winbox", "password", "sniff"})
SCRIPTS = {"ftp", "reboot", "read", "write", "policy", "test", "password", "sniff", "sensitive", "romon"}
BUILT_IN = {"read": (1, EVERY - {"ftp", "write", "policy"}), "write": (2, EVERY - {"ftp", "policy"}), "full": (3, EVERY)}
# Tables whose changes reach further than settings: users, keys, scripts, certificates and backups, the copies of the
# configuration on other partitions and on paired routers with them.
SENSITIVE = {(8,), (13,), (19,), (48,), (67,), (92,), (123,), (153,)}
# A client configuration has the private keys of the tunnel in it.
SECRET_COMMANDS = {(27, 53)}
# The account a request is served for, and the same for a process of its own. A process without one is the administrator's,
# but in a server every request has one. Work that lost its account there runs for NOBODY, who has no rights.
ACTING = contextvars.ContextVar("openros_winbox_user", default=None)
ACCOUNT_ENV = "OPENROS_ACCOUNT"
NOBODY, SERVER_PID = "-", [0]
# A user of a RADIUS server, who reads a few values over REST. No account can have this name either.
MONITOR = "-radius"
SESSIONS = weakref.WeakKeyDictionary()
# The file of the session a request belongs to, where its thread has none of its own.
SESSION = contextvars.ContextVar("openros_session", default=None)
SESSION_ENV = "OPENROS_SESSION"
# Sessions without a connection of their own, as those of the web interface: their file and when they end.
VISITS, VISIT_LOCK = {}, threading.Lock()
IDLE_POLICIES = ("none", "logout", "lockscreen")
FIELDS = {"group", "address", "comment", "disabled", "expired", "id", "inactivity-timeout", "inactivity-policy"}
NAME = r"[A-Za-z_][A-Za-z0-9_-]{0,30}"


def bits(policies):
    return sum(1 << POLICIES[name][0] for name in policies)


def policies(number):
    """Names behind a bit set. One bit that OpenROS does not know refuses the whole set."""
    names = {name for name, (bit, _) in POLICIES.items() if number >> bit & 1}
    if bits(names) != number:
        raise ValueError("OpenROS has no such policy. Choose from " + ", ".join(sorted(POLICIES)))
    return names


class _Locked:
    """Exclusive access to the account file, shared with password changes."""

    def __enter__(self):
        self.lock = Path("/run/openros-password.lock").open("a")
        fcntl.flock(self.lock, fcntl.LOCK_EX)
        try:
            # A file that cannot be read must not be written back without the accounts in it.
            return records(strict=True)
        except (OSError, ValueError):
            self.lock.close()
            raise ValueError("The account file cannot be read") from None

    def __exit__(self, *_):
        self.lock.close()


def _save(data):
    atomic(USERS, json.dumps(data, indent=2))
    os.sync()


# ---- groups ----
def groups(data=None):
    data = records() if data is None else data
    result = [{".id": f"*{number}", "name": name, "policy": set(names), "system": True, "comment": ""}
              for name, (number, names) in BUILT_IN.items()]
    return result + [{".id": f"*{row['id']:X}", "name": row["name"], "policy": set(row["policy"]) & EVERY, "system": False,
                      "comment": row.get("comment", "")} for row in data.get(GROUPS, [])]


def _group(record):
    return record.get("group", "full")


def held(name, data=None):
    """Every policy of the group of an account, with those that allow nothing here. An unknown group has none."""
    if name == ADMIN:
        return EVERY  # Its group is fixed, and it needs no record before it has a password for WinBox.
    if name == MONITOR:
        return frozenset({"read"})
    data = records() if data is None else data
    record = data.get(name)
    if not isinstance(record, dict):
        return frozenset()
    return frozenset(next((row["policy"] for row in groups(data) if row["name"] == _group(record)), ()))


def granted(name, data=None):
    """The policies of an account. A group that does not exist grants nothing."""
    return ALL & held(name, data)


def acting():
    """The account that asks for what runs now."""
    return ACTING.get() or os.environ.get(ACCOUNT_ENV) or (NOBODY if SERVER_PID[0] == os.getpid() else ADMIN)


@contextmanager
def router_work():
    """The router works for itself in this block, whoever is the reason. Nothing in it may come from a request."""
    token = ACTING.set(ADMIN)
    try:
        yield
    finally:
        ACTING.reset(token)


def serving():
    """This process serves requests of accounts from now on. Whoever started it may have had one of its own."""
    os.environ.pop(ACCOUNT_ENV, None)
    os.environ.pop(SESSION_ENV, None)
    SERVER_PID[0] = os.getpid()  # The helper that starts commands is a copy of this process and serves nobody.


def trusted():
    """Whether who asks may see private keys and names that work as passwords. A script needs the right too."""
    scripts = sys.modules.get("openros_scripts")
    stack = scripts.CURRENT.get() if scripts else ()
    return "policy" in granted(acting()) and (not stack or "policy" in stack[-1]["policy"].split(","))


def enforced():
    """Whether the installed WinBox server asks this module before each request."""
    try:
        return b"openros_system_accounts" in SERVER.read_bytes()
    except OSError:
        return False


def _comment(value):
    if len(value) > 256 or not value.isprintable():
        raise ValueError("Use a one-line comment of up to 256 characters")
    return value


def change_group(verb, attrs, row):
    with _Locked() as data:
        own = data.setdefault(GROUPS, [])
        if verb == "add":
            taken = {3, *(item["id"] for item in own)}
            item = {"id": max(taken) + 1, "name": "", "policy": []}
            own.append(item)
        else:
            item = next((item for item in own if f"*{item['id']:X}" == row[".id"]), None)
            if item is None:
                raise ValueError("Built-in groups cannot be changed. Add a group of your own")
        members = [name for name, record in data.items() if name != GROUPS and _group(record) == item["name"]]
        if verb == "remove":
            if members:
                raise ValueError("The group has users: " + ", ".join(sorted(members)[:5]))
            own.remove(item)
        elif verb in ("add", "set"):
            if attrs.get("skin", "default") not in ("", "default"):
                raise ValueError("OpenROS has the default skin only")
            if "name" in attrs or verb == "add":
                name = attrs.get("name", "")
                if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}", name) or any(
                        name == other["name"] for other in groups(data) if other[".id"] != f"*{item['id']:X}"):
                    raise ValueError("Give the group a new name of letters, digits, dots, dashes and underscores")
                for member in members:
                    data[member]["group"] = name
                item["name"] = name
            if "policies" in attrs:
                item["policy"] = sorted(policies(int(attrs["policies"])))
            if "comment" in attrs:
                item["comment"] = _comment(attrs["comment"])
        else:
            raise ValueError("Unsupported group operation")
        if not own:
            del data[GROUPS]
        _save(data)
        return {".id": f"*{item['id']:X}"}


# ---- users ----
def _networks(value):
    found = [str(ipaddress.ip_network(part.strip(), strict=False)) for part in value.split(",") if part.strip()]
    if len(found) > 32:
        raise ValueError("Use up to 32 networks")
    return ",".join(dict.fromkeys(found))


def _logins():
    try:
        return json.loads(LOGINS.read_text())
    except (OSError, ValueError):
        return {}


def _number(name, record):
    return record.get("id") or (1 if name == ADMIN else
                                int.from_bytes(hashlib.sha256(name.encode()).digest()[:4], "big") | 0x40000000)


def users():
    """Every account, admin first. The console knows admin before it has a password for WinBox."""
    seen, rows = _logins(), []
    for name, record in sorted({ADMIN: {}, **records()}.items(), key=lambda item: (item[0] != ADMIN, item[0])):
        if name == GROUPS or not isinstance(record, dict):
            continue
        rows.append({".id": f"*{_number(name, record):X}", "name": name, "group": _group(record),
                     "address": record.get("address", ""), "comment": record.get("comment", NOTE if name == ADMIN else ""),
                     "disabled": record.get("disabled", False), "expired": record.get("expired", False) or name != ADMIN and not record.get("salt"),
                     "inactivity-timeout": record.get("inactivity-timeout", "10m"), "inactivity-policy": record.get("inactivity-policy", "none"),
                     "last-logged-in": seen.get(name, "")})
    return rows


def _check(name, record, data):
    if _group(record) not in {row["name"] for row in groups(data)}:
        raise ValueError("Choose a group")
    if granted(name, data) != ALL and not enforced():
        raise ValueError("This WinBox server cannot limit users. Choose the full group")


def _guarded(menu, verb):
    """Safe Mode refuses a change that the history cannot take back: an old password or key is known to nobody."""
    import openros_safemode as safe
    return safe.guard([*menu.split("/"), verb])


def change_user(verb, attrs, row):
    if verb == "remove" or verb == "set" and attrs.get("password"):
        with _guarded("user", verb):
            return _change_user(verb, attrs, row)
    return _change_user(verb, attrs, row)


def _change_user(verb, attrs, row):
    if verb == "add":
        name, password = attrs.get("name", ""), attrs.get("password", "")
        if not re.fullmatch(NAME, name) or name == "root":
            raise ValueError("Use a name of up to 31 letters, digits, dashes and underscores")
        if password != attrs.get("confirm-password", password):
            raise ValueError("The passwords differ")
        with _Locked() as data:
            if name in data:
                raise ValueError("The user exists")
            if len(data) > 64:
                raise ValueError("Up to 64 users are supported")
            record = {"id": max([1, *(r.get("id", 1) for n, r in data.items() if n != GROUPS)]) + 1, "group": attrs.get("group", "")}
            data[name] = record
            _update(name, record, attrs)
            _check(name, record, data)
            if password:
                record.update(verifier(name, password))
            # Without a password the account is there and nobody can sign in with it.
            _save(data)
            return {".id": f"*{record['id']:X}"}
    with _Locked() as data:
        name = row["name"]
        record = data.get(name)
        if not isinstance(record, dict):
            raise ValueError("Set the password of the administrator first" if name == ADMIN else "The user was removed")
        if name == ADMIN and (verb in ("remove", "disable") or {"name", "group", "address"} & attrs.keys()
                              or attrs.get("disabled") == "true"):
            raise ValueError("admin is also the account of the console and the web interface. Only its password and "
                             "comment can change")
        if verb == "remove":
            del data[name]
        elif verb in ("enable", "disable"):
            record["disabled"] = verb == "disable"
        elif verb == "set":
            wanted, password = attrs.get("name", name), attrs.get("password", "")
            if wanted != name:
                if not re.fullmatch(NAME, wanted) or wanted == "root" or wanted in data:
                    raise ValueError("Use a new name of up to 31 letters, digits, dashes and underscores")
                if record.get("salt") and not password:
                    raise ValueError("A password belongs to its name. Give a new password together with the new name")
                data[wanted] = data.pop(name)
                name = wanted
            _update(name, record, attrs)
            _check(name, record, data)
            if password and wanted != row["name"]:
                record.update(verifier(name, password))
                password = ""
        else:
            raise ValueError("Unsupported user operation")
        _save(data)
    if verb == "set" and password:
        # This one also changes the password of the console where the user is admin.
        change_password(name, password)
    return {".id": row[".id"]}


def _update(name, record, attrs):
    if "address" in attrs:
        record["address"] = _networks(attrs["address"])
    if "group" in attrs:
        record["group"] = attrs["group"]
    if "comment" in attrs:
        record["comment"] = _comment(attrs["comment"])
    if "disabled" in attrs:
        record["disabled"] = attrs["disabled"] == "true"
    if "inactivity-timeout" in attrs:
        record["inactivity-timeout"] = attrs["inactivity-timeout"]
    if "inactivity-policy" in attrs:
        if attrs["inactivity-policy"] not in IDLE_POLICIES:
            raise ValueError("Choose none, logout or lockscreen for an inactive terminal")
        record["inactivity-policy"] = attrs["inactivity-policy"]


def expire(name):
    with _guarded("user", "expire-password"), _Locked() as data:
        if not isinstance(data.get(name), dict):
            raise ValueError("Set the password of the administrator first" if name == ADMIN else "The user was removed")
        data[name]["expired"] = True
        _save(data)


def set_password(name, password, confirmation, old=None):
    """Change a password. The own password needs the old one."""
    if password != confirmation:
        raise ValueError("The passwords differ")
    if old is not None and not _matches(name, old):
        raise ValueError("The old password is wrong")
    with _guarded("user", "set"):
        change_password(name, password)


def idle(name):
    """What happens to a terminal nobody types at: (the policy, after how many seconds). None when nothing does."""
    record = records().get(name) or {}
    policy = record.get("inactivity-policy", "none")
    if policy not in IDLE_POLICIES[1:] or policy == "lockscreen" and not record.get("salt"):
        # Nothing could open a locked terminal again.
        return None
    parts = re.findall(r"(\d+)([wdhms])", record.get("inactivity-timeout", "10m"))
    return policy, sum(int(count) * {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}[unit] for count, unit in parts) or 600


def matches(name, password):
    """Whether this is the password an account signs in to WinBox with."""
    return _matches(name, password)


def _matches(name, password):
    record = records().get(name, {})
    if not record.get("salt"):
        return False
    return verifier(name, password, record["salt"])["xg"] == record["xg"]


# ---- what the WinBox server asks ----
def admitted(name, record, address):
    """Whether an account may sign in from an address. The password is checked after this."""
    if not isinstance(record, dict) or not record.get("salt") or record.get("disabled") or "winbox" not in granted(name):
        return False
    networks = record.get("address")
    source = ipaddress.ip_address(address)
    return not networks or any(source in net for net in map(ipaddress.ip_network, networks.split(",")) if net.version == source.version)


def mask(name):
    """Policy bits for the client, which hides what they do not allow. Full access has them all."""
    allowed = granted(name)
    return 0x9FFFE if allowed == ALL else bits(allowed)


def expired(name):
    return bool(records().get(name, {}).get("expired"))


def _needs(path, cmd, msg):
    """The policies one request takes. What is not known to be harmless needs the right to change settings."""
    import openros_winbox_forms as forms
    from openros_terminal import HOLDER, NEXT_REDO, NEXT_UNDO
    from openros_winbox_codec import MEPTY_LOGIN, T_DWORD
    from openros_winbox_objects import STD_ID, SUBSCRIBE, UNSUBSCRIBE
    if path == (2, 2):
        # Files. The client loads its own from here too.
        from openros_winbox_shell_session import transfer_needs
        return transfer_needs(cmd, msg)
    if (path, cmd) in (((120,), 5), ((48, 5), forms.ITEM_GET), ((13, 4), 7)):
        # What a client asks while it signs in.
        return set()
    if path == (76,):
        # The commands of a terminal have the rights of its user, each on its own. A program for another router has those
        # of the system.
        return ALL if cmd == MEPTY_LOGIN and msg.one(T_DWORD, 8, 0) else set()
    if path == (24,) and cmd in (5, 6):
        return {"reboot"}
    if path == (24, 24) and cmd == 5:
        # Applying package changes restarts the router.
        return {"write", "reboot"}
    private = {"policy"} if path[:1] in SENSITIVE or path == (24,) else set()
    if forms.runs(path, cmd, msg):
        page = next(page for page in forms.tables()[path] if cmd in page.get("_live", ()))
        if page["_live"][cmd] == "start" or page["startcmd"] == forms.NONE:
            # A command can change the router or show keys, unless its page says what it takes.
            return set(page.get("_needs") or {"read", "write"} | private | ({"policy"} if path in SECRET_COMMANDS else set()))
        return {"read"}
    if path == (17,) and cmd in (HOLDER, NEXT_UNDO, NEXT_REDO):
        return {"read"}
    if cmd in (forms.GET, forms.LIST, forms.ITEM_GET, SUBSCRIBE, UNSUBSCRIBE, 0xFE0001, 0xFE0014):
        return {"read"}
    if path == (13, 1) and cmd == 3 and not msg.has(STD_ID):
        return {"password"}
    return {"write"} | private


def _captures(path):
    import openros_winbox_forms as forms
    return any((page.get("_menu") or "").startswith("tool/sniffer") for page in forms.tables().get(path, ()))


def refusal(name, address, path, cmd, msg):
    """Why an account may not make a request, or None. Also keeps the list of active users."""
    thread = threading.current_thread()
    if thread not in SESSIONS:
        SESSIONS[thread] = enter("winbox", name, address)
    elif SESSIONS[thread] is not None and not SESSIONS[thread].exists():
        _hang_up(thread)
        return "This session was ended"
    ACTING.set(name)
    return denied(name, path, cmd, msg)


def denied(name, path, cmd, msg):
    """Why the group of an account forbids a request, or None. The web interface sends the same requests."""
    allowed = granted(name) | {"winbox"}
    if allowed == ALL:
        return None
    path = tuple(path) if isinstance(path, (list, tuple)) else ()
    missing = (_needs(path, cmd, msg) | ({"sniff"} if _captures(path) else set())) - allowed
    return "Your group lacks the policy " + ", ".join(sorted(missing)) if missing else None


# ---- active users ----
def _moment(when):
    """These times travel as the clock of the router shows them."""
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(when))


def enter(via, name, address, visit="", until=None):
    """Put this thread on the list of active users. Returns the file that stands for the session, None without one.
    visit: a name for a session that belongs to no thread. It ends with this process, or at a time since the boot."""
    number, now = f"{os.getpid()}/task/{os.getpid() if visit else threading.get_native_id()}", _moment(time.time())
    try:
        PRESENT.mkdir(mode=0o700, exist_ok=True)
        file = PRESENT / (f"{os.getpid()}-{visit}" if visit else number.replace("/task/", "-"))
        atomic(file, json.dumps({"id": max([0, *(row["id"] for row in _present())]) + 1, "name": name, "when": now, "via": via,
                                 "address": address, "process": number, "started": _process(number)[2],
                                 **({"until": until} if visit else {})}))
        atomic(LOGINS, json.dumps({**_logins(), name: now}))
        return file
    except OSError:
        return None


def visit(key, via, name, address, lasts):
    """Keep a session that has requests and no connection on the list, for some seconds after each request. Returns its
    file, False once somebody ended it, and None where no list can be kept."""
    now = time.clock_gettime(time.CLOCK_BOOTTIME)
    with VISIT_LOCK:
        for old in [old for old, (_, until) in VISITS.items() if until <= now]:
            VISITS.pop(old)[0].unlink(missing_ok=True)
        file, until = VISITS.get(key, (None, 0))
        if file is None:
            file = enter(via, name, address, "v" + os.urandom(6).hex(), now + lasts)
        elif not file.exists():
            del VISITS[key]
            return False
        elif until - now > lasts - 60:
            return file
        else:
            atomic(file, json.dumps({**json.loads(file.read_text()), "until": now + lasts}))
        if file is not None:
            VISITS[key] = file, now + lasts
        return file


def leave(key):
    """The end of such a session."""
    with VISIT_LOCK:
        found = VISITS.pop(key, None)
    if found:
        found[0].unlink(missing_ok=True)


def _parents():
    """This process and those that started it, up to the first of the system."""
    number, found = os.getpid(), []
    while number > 1 and len(found) < 12:
        found.append(number)
        number = _process(number)[1]
    return found


def current():
    """The session a command runs in, as a row of active(). None when it runs in none."""
    source = os.environ.get("SSH_CONNECTION", "").split()
    if len(source) == 4:
        return {"via": "ssh", "name": ADMIN, "address": source[0], "_session": f"ssh {source[0]} {source[1]}"}
    held, name = SESSION.get(), os.environ.get(SESSION_ENV, "")
    files = [held] if held else [PRESENT / name] if re.fullmatch(r"[0-9]+-[0-9a-z]+", name) else [
        PRESENT / f"{os.getpid()}-{threading.get_native_id()}"]
    try:
        if not files[0].exists():
            files = [PRESENT / f"{number}-{number}" for number in _parents()]
        file = next(file for file in files if file.exists())
        return {**json.loads(file.read_text()), "_session": file.name}
    except (StopIteration, OSError, ValueError, IndexError):
        return None


def trace(row):
    """The way a session came in, as the job menu shows it."""
    via = "api" if row["via"] == "rest-api" else row["via"]
    return f"{via}:{row['name']}" + (f"@{row['address']}" if row["address"] else "")


def origin():
    """Who runs a command, for the list of jobs."""
    from openros_admin import ACTOR
    row = current()
    if row:
        return {"owner": row["name"], "trace": trace(row), "session": row["_session"]}
    via, by = ACTOR.get() or ("", "")
    by = ADMIN if by == "root" else by or acting()
    return {"owner": by, "trace": f"{via or 'console'}:{by}", "session": None}


def account():
    """The variable that keeps a process to the rights of the account it is started for."""
    name = acting()
    return {} if name == ADMIN and ACCOUNT_ENV not in os.environ else {ACCOUNT_ENV: name}


def environment():
    """What a command started for a request needs to know its session and its account."""
    row = current()
    return {**account(), **({SESSION_ENV: row["_session"]} if row and row["via"] != "ssh" else {})}


def _present():
    """The sessions whose thread still runs."""
    found, now = [], time.clock_gettime(time.CLOCK_BOOTTIME)
    for file in PRESENT.glob("*-*"):
        try:
            row = json.loads(file.read_text())
            if _process(row["process"])[2] == row["started"] and row.get("until", now) >= now:
                found.append({**row, "_file": file, "_session": file.name})
                continue
        except (OSError, ValueError, LookupError, TypeError):
            pass
        try:
            file.unlink()
        except OSError:
            pass
    return found


def _hang_up(thread):
    try:
        thread.conn.shutdown(socket.SHUT_RDWR)
    except (AttributeError, OSError):
        pass


def _process(number):
    """Name, parent and start (in clock ticks after the boot) of a process."""
    head, _, rest = (Path("/proc") / str(number) / "stat").read_text().rpartition(")")
    fields = rest.split()
    return head.partition("(")[2], int(fields[1]), int(fields[19])


def _shells():
    """SSH sessions: the processes that sshd started, by the connection in their environment."""
    found = {}
    boot = time.time() - time.clock_gettime(time.CLOCK_BOOTTIME)
    for entry in Path("/proc").glob("[0-9]*"):
        try:
            name, parent, started = _process(entry.name)
            if name.startswith("sshd") or not _process(parent)[0].startswith("sshd"):
                continue
            variables = dict(part.split(b"=", 1) for part in (entry / "environ").read_bytes().split(b"\0") if b"=" in part)
            source = variables.get(b"SSH_CONNECTION")
            if not source:
                continue
            started /= os.sysconf("SC_CLK_TCK")
        except (OSError, ValueError, IndexError):
            continue
        address, port = source.decode().split()[:2]
        row = found.get((address, port))
        if row is None or started < row["_started"]:
            found[address, port] = {"_started": started, "_server": parent, "name": ADMIN, "address": address,
                                    "_session": f"ssh {address} {port}", "when": _moment(boot + started)}
    return found.values()


def active():
    rows = [{**row, ".id": f"*{row['id']:X}", "group": _group(records().get(row["name"], {}))}
            for row in sorted(_present(), key=lambda row: row["id"])]
    for row in _shells():
        rows.append({".id": f"*{0x10000 + row['_server']:X}", "via": "ssh", "group": "full", **row})
    return rows


def end_session(verb, attrs, row):
    if verb != "remove":
        raise ValueError("A session can only be ended")
    if "_file" in row:
        # The server of the session looks for the file before it answers again.
        row["_file"].unlink(missing_ok=True)
        thread = next((thread for thread, file in list(SESSIONS.items()) if file == row["_file"]), None)
        if thread is not None:
            _hang_up(thread)
        elif row["via"] == "console":
            os.kill(int(row["process"].partition("/")[0]), signal.SIGHUP)
        return
    if _process(row["_server"])[0].startswith("sshd"):
        os.kill(row["_server"], signal.SIGTERM)


# ---- SSH keys of the administrator ----
TYPES = {"ssh-rsa": "rsa", "ssh-ed25519": "ed25519", "sk-ssh-ed25519@openssh.com": "ed25519-sk"}


def _key(line):
    """One public key without options, as (type, data, comment, bits)."""
    from cryptography.hazmat.primitives.serialization import load_ssh_public_key
    kind, _, rest = line.strip().partition(" ")
    body, _, comment = rest.strip().partition(" ")
    if kind not in TYPES or len(line) > 8192 or not line.strip().isprintable():
        raise ValueError("Use an RSA or Ed25519 public key in the OpenSSH form")
    try:
        raw = base64.b64decode(body, validate=True)
        if raw[4:4 + len(kind)] != kind.encode():
            raise ValueError
        size = 256 if kind != "ssh-rsa" else load_ssh_public_key(f"{kind} {body}".encode()).key_size
        if kind == "ssh-ed25519":
            load_ssh_public_key(f"{kind} {body}".encode())
    except ValueError:
        raise ValueError("The public key is damaged") from None
    if size < 256 or kind == "ssh-rsa" and size < 2048:
        raise ValueError("Use an RSA key of at least 2048 bits")
    return kind, raw, comment.strip()[:128], size


def ssh_keys():
    rows = []
    for line in KEYS.read_text().splitlines() if KEYS.exists() else ():
        try:
            kind, raw, comment, size = _key(line)
        except ValueError:
            continue
        digest = hashlib.sha256(raw).digest()
        rows.append({".id": f"*{int.from_bytes(digest[:4], 'big') & 0x7FFFFFFF:X}", "user": ADMIN, "info": comment,
                     "key-type": TYPES[kind], "bits": size, "_line": line,
                     "fingerprint": "SHA256:" + base64.b64encode(digest).decode().rstrip("=")})
    return rows


def change_ssh_key(verb, attrs, row):
    if verb == "remove":
        with _guarded("user/ssh-keys", verb):
            return _change_ssh_key(verb, attrs, row)
    return _change_ssh_key(verb, attrs, row)


def _change_ssh_key(verb, attrs, row):
    with _Locked():
        lines = KEYS.read_text().splitlines() if KEYS.exists() else []
        if verb == "add":
            if attrs.get("user", ADMIN) != ADMIN:
                raise ValueError("SSH signs in as admin only")
            kind, raw, comment, _ = _key(attrs.get("key", ""))
            if "info" in attrs:
                comment = _comment(attrs["info"]) or comment
            line = " ".join(part for part in (kind, base64.b64encode(raw).decode(), comment) if part)
            if any(kept.split()[1:2] == line.split()[1:2] for kept in lines):
                raise ValueError("The key is installed already")
            if len(lines) >= 64:
                raise ValueError("Up to 64 keys are supported")
            lines.append(line)
        elif verb == "remove":
            lines.remove(row["_line"])
        else:
            raise ValueError("Remove the key and add another one")
        atomic(KEYS, "".join(line + "\n" for line in lines))
        os.sync()
    import openros_listeners
    openros_listeners.refresh_ssh()
    if verb == "add":
        return {".id": next(item[".id"] for item in ssh_keys() if item["_line"] == line)}


def _file(name):
    from openros_files import change
    return change("file", "get", {"name": name})["contents"]


def import_key(user, name, passphrase, info):
    if passphrase:
        raise ValueError("A public key has no passphrase")
    with _guarded("user/ssh-keys", "import"):
        return change_ssh_key("add", {"user": user or ADMIN, "key": _file(name).strip(), **({"info": info} if info else {})}, None)


def import_private_key(user, name, passphrase, info):
    """Keep a client identity encrypted under its passphrase, which is not stored."""
    from cryptography.hazmat.primitives import serialization
    from openros_client_keys import BASE, change
    if user not in ("", ADMIN, "root"):
        raise ValueError("Only admin has SSH client keys")
    if not passphrase:
        raise ValueError("Give a passphrase. OpenROS keeps private keys encrypted")
    data = _file(name).encode()
    try:
        try:
            key = serialization.load_ssh_private_key(data, passphrase.encode())
        except TypeError:
            # The file is not encrypted yet.
            key = serialization.load_ssh_private_key(data, None)
    except (ValueError, TypeError):
        raise ValueError("The private key is damaged or its passphrase is wrong") from None
    locked = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                               serialization.BestAvailableEncryption(passphrase.encode())).decode()
    label = re.sub(r"[^A-Za-z0-9_.-]", "-", info or name.rpartition(".")[0] or name)[:63]
    with _guarded("user/ssh-keys/private", "import"):
        return change(BASE, "import-key", {"name": label, "encrypted-key": locked})
