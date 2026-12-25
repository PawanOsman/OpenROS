# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The web client's side of the WinBox windows: sessions, descriptions, objects and terminals over HTTP.

The page sends the messages WinBox sends, written as JSON: {"u1": 5, "b2": true, "s3": "x", "m4": {...}}, the
letter for the wire type and the hexadecimal number of the field. The object service that answers WinBox answers
them too, so a window has one implementation, one validation and one set of rules.
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import re
import secrets
import socket
import struct
import subprocess
import threading
import time
from contextlib import nullcontext
from pathlib import Path

import openros_management as management
import openros_safemode as safe
import openros_system_accounts as accounts
import openros_winbox_forms as forms
import openros_winbox_objects as objects
import openros_winbox_sections as generic
from openros_management import ApiError
from openros_journal import following
from openros_terminal import LOGOUT, REDO, RESIZE, TAKE, UNDO, Channels
from openros_winbox_codec import (
    M2, MEPTY_DATA, MEPTY_LOGIN, STD_ID, SYS_CMD, SYS_ERRNO, SYS_ERRSTR, SYS_FROM, SYS_STATUS, SYS_TO,
    T_DWORD as U, T_DWORD_ARRAY as UINTS, T_RAW as RAW, T_STRING as S,
)

WWW = Path("/www")
ENDPOINTS = tuple("/webfig/" + name for name in ("session", "menu", "state", "objects", "terminal", "files", "safe-mode", "history"))
LETTERS = {kind: letter for letter, kind in forms.WIRE.items()}
SIZES = {"u": 1 << 32, "q": 1 << 64}
EXACT = 1 << 53  # Larger integers lose digits in JavaScript, so they travel as text.
READING = {forms.GET, forms.LIST, forms.ITEM_GET, forms.POLL, forms.CANCEL}
MAX_ROWS = 10000
MAX_CALLS = 24
NEEDS_TLS = "This window needs an encrypted connection. Open the page over HTTPS."


# ---- messages ----
def _value(letter, value):
    """One JSON value as the wire type its letter names. Nothing is converted silently."""
    if letter.isupper() and letter != "M":
        if not isinstance(value, list) or len(value) > 4096:
            raise ValueError("Expected a list")
        return [_value(letter.lower(), item) for item in value]
    if letter == "b" and isinstance(value, bool):
        return value
    if letter in SIZES:
        if letter == "q" and isinstance(value, str) and re.fullmatch(r"\d{1,20}", value):
            value = int(value)
        if type(value) is int and 0 <= value < SIZES[letter]:
            return value
    if letter == "s" and isinstance(value, str) and len(value.encode()) < 65536:
        return value
    if letter in "ra" and isinstance(value, str):
        raw = bytes.fromhex(value)
        if letter == "r" or len(raw) == 16:
            return raw
    if letter == "m" and isinstance(value, dict):
        return message(value)
    if letter == "M" and isinstance(value, list) and len(value) <= 4096:
        return [message(item) for item in value]
    raise ValueError("A field has the wrong type")


def message(fields, extra=()):
    if not isinstance(fields, dict):
        raise ValueError("Expected an object with fields")
    result = M2()
    for code, value in fields.items():
        if not re.fullmatch(r"[busqramBUSQRAM][0-9a-f]{1,6}", code):
            raise ValueError("Unknown field name")
        number = int(code[1:], 16)
        # The transport's own fields are the server's to write. Only the list of cleared fields comes from a page.
        if number >= 0xFF0000 and number not in extra:
            raise ValueError("Reserved field")
        result.add(forms.WIRE[code[0]], number, _value(code[0], value))
    return result


def received(fields):
    """The message as it looks after a trip over the wire, so that a page and WinBox are read alike."""
    try:
        return M2.parse(message(fields, {forms.CLEARED}).serialize())
    except struct.error:
        raise ValueError("The request is too large") from None


def plain(value):
    if isinstance(value, M2):
        return {LETTERS[kind] + format(number, "x"): _shown(LETTERS[kind], item)
                for kind, number, item in value.items if kind in LETTERS and number < 0xFF0000}
    return value


def _shown(letter, value):
    if letter == "M" or letter.isupper():
        return [_shown(letter.lower(), item) for item in value]
    if letter == "m":
        return plain(value)
    if letter == "q" and value >= EXACT:
        return str(value)
    if letter in "ra":
        return bytes(value).hex()
    if letter == "s" and isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value


# ---- what an unencrypted connection may use ----
def _menus(path):
    """Console menus behind a table. None stands for a window that names no menu."""
    if path in forms.tables():
        registry = {(p["group"], p["menu"], p["tab"]): key for key, p in generic.sections.registry().items()}
        found = []
        for window in forms.windows():
            for page in window["c"]:
                if tuple(page.get("path") or ()) == path and "_menu" in page:
                    names = window.get("group", ""), window["name"]
                    found.append(page["_menu"] or registry.get((*names, page.get("title", names[1]))))
        return found or [None]
    base = objects.TABLES.get(path)
    return [base.removeprefix(generic.PREFIX) if base else None]


def _properties(path, msg):
    """Console names of the fields a request holds. Some menus refuse single properties in the clear."""
    base = objects.TABLES.get(path) or ""
    if path in forms.tables():
        for page in forms.tables()[path]:
            for node in (*forms.bindings(page), *forms.bindings({"c": page.get("request") or ()})):
                if "_key" in node and any(msg.has(mark & 0xFFFFFF) for mark in forms.marks(node)):
                    yield node["_key"]
    elif base.startswith(generic.PREFIX):
        for _, number, field in generic.layout(base.removeprefix(generic.PREFIX)):
            if msg.has(number):
                yield field["key"]


def require_encryption(path, cmd, msg):
    """Refuse, without TLS, what the management interface refuses without TLS.

    WinBox frames are always encrypted, so the object service does not ask. execute() checks the connection before
    it looks at attribute names, and it never accepts an empty name. Asking it for a change with one therefore gives
    its answer about the connection and can change nothing. It tells reads from all other verbs, so "set" stands for
    every change. A window without a console menu has no such answer and is refused."""
    for menu in _menus(path):
        if menu is None:
            raise ApiError(NEEDS_TLS, 403)
        attrs = {**dict.fromkeys(_properties(path, msg), ""), "": ""}
        try:
            management.execute(menu + ("/print" if cmd in READING else "/set"), attrs, encrypted=False)
        except ApiError as exc:
            if exc.status == 400:
                continue
            raise
        raise ApiError(NEEDS_TLS, 403)


# ---- descriptions ----
def descriptions():
    """The windows WinBox gets, without the menus a skin hides from the web client."""
    import openros_winbox_gui as gui
    hidden = {page["path"] for page in generic.sections.sections("webfig") if page.get("hiddenInMenu")}
    known = {}
    for path, base in objects.TABLES.items():
        known[path] = {base.removeprefix(generic.PREFIX)}
    for path, pages in forms.tables().items():
        known[path] = {page["_menu"] for page in pages if page["_menu"]}
    result = []
    for window in gui.menus():
        pages = []
        for page in window["c"]:
            menus = known.get(tuple(page.get("path") or ()), set())
            if menus and menus <= hidden:
                continue
            pages.append({**page, "console": sorted(menus)[0]} if menus else page)
        if pages or not window["c"]:
            result.append({**window, "c": pages})
    return result


def system():
    """What the conditions in the descriptions ask about: the facts WinBox gets at its login."""
    import openros_winbox_shell_session as facts
    from openros_packages import rows
    from openros_winbox_wireless_windows import quick_set_modes
    active = [row["source-package"] for row in rows() if row.get("installed") and not row.get("disabled")]
    machine = os.uname().machine
    return {"identity": socket.gethostname(), "version": _read("/etc/openros/version"), "board": facts.board(),
            "arch": facts.PROCESSORS.get(machine, machine), "packages": active, "features": sorted(facts.capabilities()),
            "quickset": [bit for bit in range(32) if quick_set_modes() >> bit & 1]}


def _read(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return ""


def page(name, nonce):
    """One document with its styles and scripts inside, so the policy needs no other source."""
    text = (WWW / name).read_text()
    text = re.sub(r"__FILE:([a-z][a-z-]*\.(?:js|css))__", lambda hit: (WWW / hit[1]).read_text(), text)
    return text.replace("__NONCE__", nonce).encode()


# ---- sessions ----
class Session:
    """What one signed-in page keeps on the router: its commands, its terminals and Safe Mode."""

    def __init__(self, seat):
        self.seat = seat
        self.tasks, self.channels, self.transfers = forms.Tasks(), Channels(("web", seat.name)), None
        self.lock, self.running, self.typing = threading.Lock(), threading.Lock(), {}
        self.seen, self.active, self.closed = time.monotonic(), 0, False
        self.way = (float("-inf"), None)  # The interface of this page, and when that was looked up.

    def close(self):
        from openros_winbox_shell_session import hang_up
        self.closed = True
        # The end can come from a thread that serves nobody.
        accounts.ACTING.set(self.seat.name)
        with self.running:
            self.tasks.close()
        hang_up(self.channels)
        # Undoes the changes of a Safe Mode that nobody ended, as a lost WinBox connection does.
        self.channels.disconnect()

    def sweep(self):
        """Stop the commands of a page that is gone. They have the time that forms.Tasks gives them."""
        with self.running:
            for ident, task in list(self.tasks.active.items()):
                if time.monotonic() - task.seen > 60:
                    task.stop()
                    self.tasks.active.pop(ident, None)

    def allow(self, path, cmd, msg):
        """Refuse what WinBox would refuse this user."""
        reason = accounts.denied(self.seat.name, path, cmd, msg)
        if reason:
            raise ApiError(reason, 403)

    # -- objects --
    def service(self):
        # Pages of a long table belong to one request here. Only running commands outlive it.
        service = objects.ObjectService()
        service.tasks = self.tasks
        return service

    def call(self, request, secure):
        try:
            if not isinstance(request, dict):
                raise ValueError("Expected an object with fields")
            path = request.get("path")
            if not isinstance(path, list) or not 1 <= len(path) <= 8 or any(type(n) is not int for n in path):
                raise ValueError("Expected a data path")
            path, cmd = tuple(path), request.get("cmd", forms.LIST)
            if type(cmd) is not int or not 0 <= cmd < 1 << 24:
                raise ValueError("Unknown command")
            msg = received(request.get("data", {}))
            if not secure:
                require_encryption(path, cmd, msg)
            self.allow(path, forms.LIST if request.get("names") else cmd, msg)
            if request.get("names"):
                return self.names(path)
            if cmd == forms.LIST and not (path in forms.tables() and forms.runs(path, cmd, msg)):
                return self.list(path, msg)
            return self.answer(path, cmd, msg)
        except ApiError as exc:
            return {"error": str(exc), "status": exc.status}
        except (ValueError, TypeError, OverflowError) as exc:
            return {"error": str(exc)[:240] if type(exc) is ValueError else "Invalid request", "status": 400}
        except objects.ObjectError as exc:
            return {"error": str(exc)[:240]}
        except Exception:  # Its neighbours in the same request still get their answers.
            return {"error": "Management operation failed", "status": 500}

    def answer(self, path, cmd, msg):
        starts = any(page.get("_live", {}).get(cmd) == "start" for page in forms.tables().get(path, ()))
        # Requests of one page can overlap, and a table of running commands takes one at a time. A command that
        # answers without a start may take seconds and is not in that table.
        with self.running if starts or forms.runs(path, cmd, msg) and msg.has(STD_ID) else nullcontext():
            reply = self.reply(path, cmd, msg)
        if reply.get(SYS_STATUS) == 2:
            return {"error": reply.get(SYS_ERRSTR), "code": reply.get(SYS_ERRNO)}
        return {"data": plain(reply)}

    def reply(self, path, cmd, msg):
        """What WinBox gets. Two windows are answered outside the object service there, so they are here too."""
        from openros_winbox_shell_session import note_reply, remembered
        if cmd == forms.ITEM_GET and path in ((24, 2), (48, 5)):
            return objects.resource_data(M2()) if path == (24, 2) else note_reply(M2())
        with remembered(path, cmd, self.seat.name, "web") as done:
            reply = self.service().handle(path, cmd, msg, M2())
            if not reply.has(SYS_ERRNO):
                done()
        return reply

    def list(self, path, msg):
        """A whole table. The pages exist for the size of a WinBox frame."""
        service, rows, cursor, more = self.service(), [], None, {}
        while True:
            ask = objects.copy_fields(msg)
            if cursor is not None:
                ask.add(U, objects.CURSOR, cursor)
            reply = service.handle(path, forms.LIST, ask, M2())
            if reply.get(SYS_STATUS) == 2:
                return {"error": reply.get(SYS_ERRSTR), "code": reply.get(SYS_ERRNO)}
            rows += [plain(row) for row in reply.get(objects.OBJECTS) or ()]
            if reply.has(objects.FRESH):
                more["fresh"] = plain(reply.get(objects.FRESH))
            cursor = reply.get(objects.CURSOR)
            if cursor is None or len(rows) >= MAX_ROWS:
                return {"rows": rows, "count": reply.get(objects.COUNT, len(rows)), **more}

    def names(self, path):
        """What a list of choices needs from the table it refers to: each number, its name and its fields."""
        # Conditions on a choice look at the row, so a typed table is read with its fields, as WinBox does.
        rows = forms.records(path) if path in forms.tables() else forms.lookup(path)
        named = {row.id: forms.text(row.data["name"]) for row in rows if row.data.get("name")}
        if path == (20, 0):
            named = forms.Names().table(path)[0]
        found = {row.id: plain(row.fields) for row in rows}
        return {"names": [[number, named.get(number), found.get(number, {})] for number in {**found, **named}]}

    def files(self, body, secure):
        """Uploads and downloads, in blocks, as WinBox makes them."""
        from openros_winbox_shell_session import Transfers
        if not secure:
            # Backups and exported configurations hold credentials.
            raise ApiError("File transfers need an encrypted connection. Open the page over HTTPS.", 403)
        cmd, reply = body.get("cmd"), M2()
        if type(cmd) is not int:
            raise ValueError("Unknown file operation")
        msg = received(body.get("data", {}))
        self.allow((2, 2), cmd, msg)
        with self.lock:
            self.transfers = self.transfers or Transfers()
            if not self.transfers.handle(cmd, msg, reply):
                raise ValueError("The file is not open")
        if reply.get(SYS_STATUS) == 2:
            raise ApiError(reply.get(SYS_ERRSTR))
        return plain(reply)

    # -- terminal and Safe Mode --
    def _tell(self, to, cmd, source, reply, *fields):
        msg = M2().add(UINTS, SYS_TO, to).add(UINTS, SYS_FROM, source).add(U, SYS_CMD, cmd)
        for field in fields:
            msg.add(*field)
        self.allow(tuple(to), cmd, msg)
        from openros_winbox_shell_session import connect
        if to != [76] or not connect(self.channels, msg, reply):
            reply = self.channels.handle(to, cmd, msg, reply) or reply
        if reply.get(SYS_STATUS) == 2:
            raise ApiError(reply.get(SYS_ERRSTR))
        return reply

    def terminal(self, body, secure):
        if not secure:
            # The console reaches every menu, including those that ask for encryption.
            raise ApiError("The terminal needs an encrypted connection. Open the page over HTTPS.", 403)
        verb, handle = body.get("do"), body.get("id")
        size = [(U, 5, body.get("width", 80)), (U, 6, body.get("height", 24))]
        if any(type(value) is not int or not 0 < value < 1024 for _, _, value in size):
            raise ValueError("Invalid terminal size")
        if verb == "open":
            from openros_winbox_shell_session import HOST, SSH_USER, VRF
            fields = [(U, 8, body.get("kind", 0)), (S, HOST, body.get("host", "")), (S, SSH_USER, body.get("user", "")),
                      (U, VRF, body.get("vrf", 0))]
            if any(type(value) is not (int if kind == U else str) or kind == U and value < 0 for kind, _, value in fields):
                raise ValueError("Invalid terminal options")
            if not fields[0][2]:
                fields = []  # A terminal of this router.
            with self.lock:
                source = [0, 1 + max((window.target[1] for window in self.channels.windows.values()), default=0)]
                handle = self._tell([76], MEPTY_LOGIN, source, M2(), *size, *fields).get(STD_ID)
                self.typing[handle] = threading.Lock()
            return self.output(handle)
        window = self.channels.windows.get(handle)
        if window is None:
            return {"id": handle, "closed": True, "data": ""}
        ident = (U, STD_ID, handle)
        if verb == "write":
            data = str(body.get("data", "")).encode("utf-8", "replace")
            # One line runs at a time. Another request may read what it has printed so far.
            with self.typing[handle]:
                if not window.closed:
                    self._tell([76], MEPTY_DATA, window.target, M2(), ident, (RAW, 2, data))
        elif verb == "resize":
            self._tell([76], RESIZE, window.target, M2(), ident, *size)
        elif verb == "close":
            self._tell([76], LOGOUT, window.target, M2(), ident)
            return {"id": handle, "closed": True, "data": ""}
        elif verb != "read":
            raise ValueError("Unknown terminal operation")
        return self.output(handle)

    def output(self, handle):
        window = self.channels.windows[handle]
        if hasattr(window, "pump") and not window.closed:
            window.pump()  # A session on another router. Nobody else reads its descriptor here.
        # A command may still be printing, so take only what was read.
        block = bytes(window.out)
        del window.out[:len(block)]
        if window.closed:
            self.channels.windows.pop(handle, None)
            self.typing.pop(handle, None)
        return {"id": handle, "closed": window.closed, "data": base64.b64encode(block).decode()}

    def safe_mode(self, verb):
        self.allow((17,), TAKE, M2())
        with self.lock:
            holder = safe.holder()
            if verb in ("take", "release", "unroll"):
                # The last two are for a Safe Mode of another session, whose changes stay or are undone first.
                self.channels.transition("button", "take", verb)
            elif verb in ("commit", "rollback") and holder:
                self.channels.transition("button", verb, lease=holder["id"])
            else:
                raise ValueError("Safe Mode is off already")
        return self.state()

    def history(self, verb):
        if verb not in ("undo", "redo"):
            raise ValueError("Expected undo or redo")
        with self.lock:
            self._tell([17], UNDO if verb == "undo" else REDO, [0, 1], M2())
        return self.state()

    def traffic(self):
        """Bytes sent and received so far by the interface this page comes through, None when that is unknown."""
        now = time.monotonic()
        if now - self.way[0] > 60:
            try:
                found = subprocess.run(["ip", "-j", "route", "get", str(self.seat.address).split("%")[0]], capture_output=True, text=True, timeout=3)
                name = json.loads(found.stdout or "[{}]")[0].get("dev") if found.returncode == 0 else None
            except (OSError, ValueError, IndexError, subprocess.SubprocessError):
                name = None
            self.way = (now, name)
        try:
            return [int(Path("/sys/class/net", self.way[1], "statistics", kind).read_text()) for kind in ("tx_bytes", "rx_bytes")]
        except (OSError, TypeError, ValueError):
            return None

    def state(self):
        status = safe.status(self.channels.token)
        memory = {line.split(":")[0]: int(line.split()[1]) for line in _read("/proc/meminfo").splitlines()
                  if line.startswith(("MemTotal:", "MemAvailable:"))}
        steps = {word: (following(word) or {}).get("action", "") if "read" in accounts.granted(self.seat.name) else ""
                 for word in ("undo", "redo")}
        return {**clock(), **steps, "identity": socket.gethostname(), "cpu": objects.cpu_percent(), "memory": memory,
                "traffic": self.traffic(),
                "safe": "mine" if status["owned"] else "other" if status["active"] else "off",
                **({"holder": safe.holder()} if status["active"] and not status["owned"] else {})}


def clock():
    """Times that a page counts from. Ages and link times travel as uptimes."""
    now = time.time()
    return {"uptime": forms.uptime(), "time": int(now), "offset": time.localtime(now).tm_gmtoff}


class Sessions:
    """Signed-in pages by the digest of their token. The token itself is only in the browser's cookie."""

    LIMIT, IDLE = 16, 900
    # A page that holds Safe Mode reports at least once a minute, even from a tab in the background.
    IDLE_SAFE = 150

    def __init__(self):
        self.items, self.lock, self.watcher = {}, threading.Lock(), None

    @staticmethod
    def digest(token):
        return hashlib.sha256(token.encode("utf-8", "replace")).digest()

    def open(self, seat):
        token, ended = secrets.token_urlsafe(32), None
        with self.lock:
            if len(self.items) >= self.LIMIT:
                idle = [key for key, item in self.items.items() if item.channels.mode is None and not item.active]
                if not idle:
                    raise ApiError("Too many web sessions are open", 503)
                ended = self.items.pop(min(idle, key=lambda key: self.items[key].seen))
            self.items[self.digest(token)] = Session(seat)
            if self.watcher is None:
                self.watcher = threading.Thread(target=self._watch, daemon=True)
                self.watcher.start()
        if ended:
            ended.close()
        return token

    def find(self, token, address):
        """The session of a token, or None once the password, the account or its rights have changed."""
        if not token or len(token) > 128:
            return None
        key = self.digest(token)
        with self.lock:
            item = self.items.get(key)
        if item and (item.closed or not item.seat.lasts(address)):
            self.end(key)
            return None
        if item:
            item.seen = time.monotonic()
        return item

    def end(self, key):
        with self.lock:
            item = self.items.pop(key, None)
        accounts.leave(key)
        if item:
            item.close()

    def close(self, token):
        self.end(self.digest(token))

    def expire(self):
        now = time.monotonic()
        with self.lock:
            old = [key for key, item in self.items.items() if not item.active
                   and now - item.seen > (self.IDLE_SAFE if item.channels.mode is not None else self.IDLE)]
            items = list(self.items.values())
        for key in old:
            self.end(key)
        for item in items:
            item.sweep()

    def _watch(self):
        while True:
            time.sleep(5)
            try:
                self.expire()
            except Exception:  # A failed rollback must not stop the others. The recovery status keeps it.
                continue


SESSIONS = Sessions()


def cookie(host):
    """Browsers share cookies between the ports of one host, so the name keeps two routers behind one apart."""
    port = host.rpartition(":")[2]
    return "openros-web" + ("-" + port if port.isdecimal() else "")


def token(headers):
    name = cookie(headers.get("Host", ""))
    values = [part.partition("=")[2] for line in headers.get_all("Cookie", []) for part in line.split("; ")
              if part.partition("=")[0] == name]
    return values[0] if len(values) == 1 else None


def compressed(headers, data):
    """Only for descriptions and programs. A body that mixes secrets with a request's own text stays as it is."""
    accepts = [part.partition(";")[0].strip() for part in headers.get("Accept-Encoding", "").split(",")]
    return gzip.compress(data, 6, mtime=0) if "gzip" in accepts else None


def grant(headers, value, secure):
    age = "" if value else "; Max-Age=0"
    return f"{cookie(headers.get('Host', ''))}={value}; Path=/; HttpOnly; SameSite=Strict{'; Secure' if secure else ''}{age}"


def handle(session, method, path, body, secure):
    """Answer one request of a signed-in page."""
    session.active += 1
    try:
        with safe.session(session.channels.token):
            if (method, path) == ("GET", "/webfig/menu"):
                return {"system": {**system(), "user": session.seat.name}, "windows": descriptions()}
            if (method, path) == ("GET", "/webfig/state"):
                return session.state()
            if (method, path) == ("POST", "/webfig/objects"):
                calls = body.get("calls")
                if not isinstance(calls, list) or not 1 <= len(calls) <= MAX_CALLS:
                    raise ValueError("Expected a list of calls")
                return {**clock(), "replies": [session.call(call, secure) for call in calls]}
            if (method, path) == ("POST", "/webfig/terminal"):
                return session.terminal(body, secure)
            if (method, path) == ("POST", "/webfig/files"):
                return session.files(body, secure)
            if (method, path) == ("POST", "/webfig/safe-mode"):
                return session.safe_mode(body.get("do"))
            if (method, path) == ("POST", "/webfig/history"):
                return session.history(body.get("do"))
        raise ApiError("Unknown endpoint", 404)
    finally:
        session.seen, session.active = time.monotonic(), session.active - 1
