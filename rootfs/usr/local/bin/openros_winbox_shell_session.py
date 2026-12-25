# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What a WinBox session needs besides tables: the login reply, router facts, file transfers and remote terminals."""
from contextlib import contextmanager
import fcntl
import ipaddress
import os
from pathlib import Path
import pty
import re
import secrets
import select
import struct
import subprocess
import termios
import time

from openros_facts import PROCESSORS, board
from openros_winbox_codec import (
    M2, MEPTY_LOGIN, STD_ID, SYS_CMD, SYS_ERRNO, SYS_ERRSTR, SYS_FROM, SYS_STATUS, T_BOOL as B, T_DWORD as U,
    T_DWORD_ARRAY as UINTS, T_MESSAGE as MSG, T_MESSAGE_ARRAY as ARRAY, T_QWORD as Q, T_RAW as RAW, T_STRING as S,
)

# ---- login ----
# Features that every OpenROS image has, by their number in the client: system, tools, DHCP, hotspot, IPv6, PPP,
# security, WiFi, not a CHR, switch tables, mirroring, storage, health, power supplies and apps.
ALWAYS = (0, 1, 7, 10, 12, 19, 22, 29, 46, 52, 61, 65, 74, 75, 108, 112)
PACKAGES = {"container": 2, "calea": 3, "dude": 8, "gps": 9, "iot": 11, "openflow": 17, "rose-storage": 21,
            "tr069-client": 24, "ups": 26, "user-manager": 27, "wireless": 28}
NOT_VIRTUAL, SEVERAL_CPUS, UEFI = 35, 36, 70
# What RouterOS can lock behind its device mode, in the order of its flags. OpenROS has no device mode: everything
# is allowed but the three things a PC does not have (older packages, partitions and a RouterBOARD boot loader).
MODES = ("flagged", "flagging-enabled", "scheduler", "socks", "fetch", "pptp", "l2tp", "bandwidth-test", "traffic-gen",
         "sniffer", "ipsec", "romon", "proxy", "hotspot", "smb", "email", "zerotier", "container",
         "install-any-version", "partitions", "routerboard")
DENIED_MODES = {"flagged", "flagging-enabled", "install-any-version", "partitions", "routerboard"}
FIRST_MODE_FLAG, FIRST_MODE_FEATURE = 0x0B, 78
# Client release that RouterOS 7.24.8 was made for. An older client offers to update itself.
CLIENT = "3.42rc1"
def capabilities():
    """Numbers of the features this router has now."""
    from openros_packages import enabled
    result = {*ALWAYS, *(bit for name, bit in PACKAGES.items() if enabled(name))}
    if (os.cpu_count() or 1) > 1:
        result.add(SEVERAL_CPUS)
    if not re.search(r"^flags\s*:.*\bhypervisor\b", Path("/proc/cpuinfo").read_text(), re.M):
        result.add(NOT_VIRTUAL)
    if Path("/sys/firmware/efi").exists():
        result.add(UEFI)
    result.update(FIRST_MODE_FEATURE + at for at, name in enumerate(MODES) if name not in DENIED_MODES)
    return result


def login(reply, user):
    """The facts a client asks for right after the login. It builds its menu and hides fields by them."""
    from openros_system_accounts import expired, mask
    bits = capabilities()
    # b26 asks for a new password at once, b1c tells that there is one, b13 offers the default configuration.
    reply.add(B, 0x26, expired(user)).add(B, 0x1C, True).add(B, 0x13, False)
    reply.add(U, 0x0F, 0).add(U, 0x10, 0).add(U, 0x0B, mask(user))
    facts = M2().add(UINTS, 0x6D, [sum(1 << at for at in range(32) if word * 32 + at in bits) for word in range(4)])
    for at, name in enumerate(MODES):
        facts.add(B, FIRST_MODE_FLAG + at, name not in DENIED_MODES)
    facts.add(B, 0x65, True).add(B, 0x66, False).add(U, 0x64, 255)
    for number in (0x69, 0x6A, 0x6B, 0x6C, 0x6E):
        facts.add(U, number, 0)
    # The first number is the software ID that a RouterOS licence belongs to. OpenROS needs no licence.
    facts.add(Q, 0x68, 0).add(Q, 0x66, 2)
    reply.add(MSG, 0x28, facts)
    return (reply.add(S, 0x18, "default").add(S, 0x16, CLIENT).add(S, 0x17, board()).add(S, 0x15, board())
            .add(S, 0x11, PROCESSORS.get(os.uname().machine, os.uname().machine)))


# ---- router facts ----
def resources(message, facts):
    """The part of the resource reply that is about sizes and the board. facts: openros_facts.resource()."""
    from openros_system_resources import processors
    total, free, size, left = (facts[key] for key in ("memory", "free-memory", "disk", "free-disk"))
    message.add(U, 0x1C, min(facts["used-disk"] // 1024, 0xFFFFFFFF)).add(U, 0x1D, round(100 * left / size) if size else 0)
    # Megabytes, and the free part in tenths of one.
    message.add(U, 0x23, total // 1024).add(U, 0x24, free * 10 // 1024)
    message.add(U, 0x25, min(size >> 20, 0xFFFFFFFF)).add(U, 0x26, min(left * 10 >> 20, 0xFFFFFFFF))
    message.add(Q, 0x28, total * 1024).add(Q, 0x29, free * 1024).add(Q, 0x2A, size).add(Q, 0x2B, left)
    message.add(UINTS, 0x22, [int(float(str(row.get("load", 0)).rstrip("%"))) for row in processors()])
    message.add(U, 0x2E, int(facts["uptime"] * 100) & 0xFFFFFFFF)
    # Sectors since the start, and in all.
    return message.add(S, 0x2C, facts["board"]).add(Q, 0x13, facts["sectors"]).add(Q, 0x14, facts["sectors"]).add(S, 0x27, facts["build-time"])


# ---- history ----
CHANGES = {0xFE0003: "set", 0xFE0005: "add", 0xFE0006: "remove", 0xFE0007: "move", 0xFE000E: "set"}


# Console menus of tables that do not go through one.
MENUS = {(13, 1): "user", (13, 2): "user/group", (8, 1): "user/ssh-keys", (8, 2): "user/ssh-keys/private",
         (72,): "file", (72, 5): "file", (24, 33): "system/note", (48, 101): "system/script", (48, 3): "system/scheduler",
         (3, 1): "system/logging/action", (3, 2): "system/logging"}


def place(path):
    """What the history calls a table: its menu, or else the window that shows it."""
    import openros_winbox_forms as forms
    pages = forms.tables().get(path, ())
    menu = next((page["_menu"] for page in pages if page["_menu"]), None) or MENUS.get(path)
    if menu or not pages:
        return menu
    window = next((window for window in forms.windows() if any(tab in pages for tab in window["c"])), {})
    return "/".join(part for part in (window.get("group"), window.get("name"), pages[0].get("title")) if part) or None


@contextmanager
def remembered(path, cmd, user, via="winbox"):
    """Around a request of a window. A change goes into the history, with the way back where the menu's rows tell it.
    The block calls what this gives when the request was served."""
    from openros_admin import ACTOR
    from openros_journal import changing, watching
    ACTOR.set((via, user))
    verb = CHANGES.get(cmd)
    menu = verb and place(tuple(path))
    if not menu:
        yield lambda: None
        return
    import openros_engine
    engine = openros_engine.live()
    with watching(engine, menu, verb) if menu in openros_engine.menus() and menu in engine.stores else changing() as scope:
        scope.refused = True

        def done():
            scope.noted, scope.refused = scope.noted or (menu, verb, via), False
        yield done


# ---- system note ----
def note_reply(reply):
    """What a client reads at its start, to show the note."""
    import openros_note
    held = openros_note.read()
    return (reply.add(B, 0x1F6, held["show-at-login"]).add(B, 0x1F7, held["show-at-cli-login"])
            .add(RAW, 0x1F5, held["note"].encode()))


# ---- files ----
OLD_FILES, FILES = [72], [72, 5]
ADD, OBJECTS, FILE_NAME, FILE_ID, CONTAINER = 0xFE0005, 0xFE0002, 0xFE0010, 0xFE0026, 0x33
DIRECTORY = 0x35


class FileNames:
    """Newer clients name the rows of the file table by the path of the file. All other tables use numbers, so the
    names are put in at the border: for the tables [72] and [72,5] every row also gets its name as an object name."""

    def __init__(self):
        self.names, self.added = {}, None

    def incoming(self, message):
        """Put the number of the row in the place of its name."""
        from openros_files import _id
        from openros_winbox_objects import number
        self.added = message.get(1) if message.get(SYS_CMD) == ADD else None
        if self.added and message.get(DIRECTORY):
            self.added = b"/".join(part.encode() if isinstance(part, str) else part for part in (message.get(DIRECTORY), self.added))
        named = message.get(FILE_ID)
        if isinstance(named, M2) and not message.has(STD_ID):
            name = named.get(FILE_NAME)
            name = name.decode("utf-8", "replace") if isinstance(name, bytes) else name
            message.items = [item for item in message.items if item[1] != FILE_ID]
            if name:
                message.add(U, STD_ID, number(_id("file", name)))
        return message

    def outgoing(self, message, path):
        """Name the rows of a reply or an announcement."""
        if message is None:
            return None
        rows = message.get(OBJECTS)
        if rows is not None:
            message.items = [(kind, key, [self.named(row, path) for row in value] if key == OBJECTS else value)
                             for kind, key, value in message.items]
        elif self.added and message.has(STD_ID):
            return self.named(message.add(S, 1, self.added), path)
        elif message.has(1):
            return self.named(message, path)
        elif path == FILES:
            message.items = [item for item in message.items if item[1] != STD_ID]
        return message

    def named(self, row, path):
        number, name = row.get(STD_ID), row.get(1)
        items = list(row.items)
        if name is not None:
            self.names[number] = name
            items.append((S, FILE_NAME, name))
        if path == FILES and (name is not None or number in self.names):
            # Numbers do not appear in the newer table. The container is the directory a file is in, empty at the top.
            items = [item for item in items if item[1] != STD_ID]
            items.append((MSG, FILE_ID, M2().add(S, FILE_NAME, self.names[number])))
            if name is not None:
                above = name.rpartition(b"/" if isinstance(name, bytes) else "/")[0]
                items.append((MSG, CONTAINER, M2().add(S, FILE_NAME, above) if above else b""))
        result = M2()
        result.items = items
        return result


OPEN_WRITE, WRITE, OPEN_READ, READ, CLOSE, MAKE_DIRECTORY = range(1, 7)
MISSING, FAILED = 0xFE0004, 0xFE0006


# Handles of user files start here. The files of the client itself have small ones, see openros_winbox_gui.
FIRST_HANDLE = 0x40000000


def transfer_needs(cmd, message):
    """The policies a request to [2,2] takes. Every user may load the files of the client itself."""
    if cmd in (OPEN_WRITE, OPEN_READ, MAKE_DIRECTORY):
        name = message.get(1) or b""
        name = name.decode("utf-8", "replace") if isinstance(name, bytes) else str(name)
        from openros_winbox_shell_files import private
        return {"read" if cmd == OPEN_READ else "write"} | ({"policy"} if private(name) else set())
    if cmd == WRITE:
        return {"write"}
    handle = message.get(STD_ID)
    return {"read"} if cmd in (READ, CLOSE) and type(handle) is int and handle >= FIRST_HANDLE else set()


class Transfers:
    """Files a client uploads and downloads."""

    LIMIT = 16  # open at a time

    def __init__(self):
        self.open, self.next = {}, FIRST_HANDLE

    def handle(self, cmd, message, reply):
        """True when the request was for a file of the user."""
        if cmd in (READ, CLOSE) and message.get(STD_ID) not in self.open:
            return False
        try:
            self.serve(cmd, message, reply)
        except KeyError:
            reply.add(U, SYS_ERRNO, MISSING).add(U, SYS_STATUS, 2).add(S, SYS_ERRSTR, "unknown session id")
        except (ValueError, OSError) as exc:
            text = str(exc) if isinstance(exc, ValueError) else "The file cannot be read or written"
            reply.add(U, SYS_ERRNO, FAILED).add(U, SYS_STATUS, 2).add(S, SYS_ERRSTR, text)
        return True

    def serve(self, cmd, message, reply):
        import openros_winbox_shell_files as files
        if cmd in (OPEN_WRITE, OPEN_READ, MAKE_DIRECTORY):
            name = message.one(S, 1, b"")
            name = (name.decode("utf-8") if isinstance(name, bytes) else name).removeprefix("/")
            if cmd == MAKE_DIRECTORY:
                files.make(name)
                return
            if len(self.open) >= self.LIMIT:
                raise ValueError("Too many files are open")
            entry = {"name": name, "data": bytearray(), "write": cmd == OPEN_WRITE, "at": 0}
            if cmd == OPEN_READ:
                entry["data"] = files.load(name)
                reply.add(U, 2, len(entry["data"]))
            else:
                files.check(name)
            handle, self.next = self.next, self.next + 1
            self.open[handle] = entry
            reply.add(U, STD_ID, handle)
            return
        handle = message.get(STD_ID)
        entry = self.open[handle]
        if cmd == READ:
            block = bytes(entry["data"][entry["at"]:entry["at"] + max(1, min(message.one(U, 2, 32768), 32768))])
            entry["at"] += len(block)
            if entry["at"] >= len(entry["data"]):
                del self.open[handle]
            reply.add(B, 4, handle not in self.open).add(RAW, 3, block)
        elif cmd == WRITE and entry["write"]:
            entry["data"] += message.one(RAW, 3, b"")
            if len(entry["data"]) > files.limit(entry["name"]):
                del self.open[handle]
                raise ValueError("The file is too large")
            if message.one(B, 4, False):
                del self.open[handle]
                files.save(entry["name"], bytes(entry["data"]))
        elif cmd == CLOSE:
            del self.open[handle]
            if entry["write"]:
                files.save(entry["name"], bytes(entry["data"]))
        else:
            raise ValueError("The file is not open for that")


# ---- remote terminals ----
LOCAL, TELNET, SSH, MAC_TELNET = range(4)
HOST, SSH_USER, VRF = 9, 0x0A, 0x1A
KNOWN_HOSTS = "/run/openros-known-hosts"


def client_command(kind, host, user=""):
    """The command line of a terminal client. Everything in it is checked, nothing goes through a shell."""
    if kind == MAC_TELNET:
        raise ValueError("MAC Telnet is not available: OpenROS has no client for it")
    if kind not in (TELNET, SSH):
        raise ValueError("Unknown terminal type")
    # A port follows the address, as on the command line of the client.
    parts = re.fullmatch(r"\s*(\S+)(?:\s+(?:-p\s*)?([0-9]{1,5}))?\s*", host)
    address, _, scope = (parts[1] if parts else "").partition("%")
    port = int(parts[2] or 0) if parts else 0
    try:
        address = ipaddress.ip_address(address)
    except ValueError:
        raise ValueError("Enter the address of the router to connect to") from None
    if address.is_unspecified or address.is_multicast:
        raise ValueError("Enter the address of the router to connect to")
    if scope and (address.version != 6 or not re.fullmatch(r"[\w.-]{1,15}", scope)):
        raise ValueError("Invalid interface after the address")
    target = str(address) + ("%" + scope if scope else "")
    if port > 65535:
        raise ValueError("Invalid port")
    if kind == TELNET:
        return ["busybox", "telnet", target, str(port or 23)]
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}", user or "admin"):
        raise ValueError("Invalid user name")
    # No escape character: it would open a command line on this router.
    options = ("EscapeChar=none", "PermitLocalCommand=no", "ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes",
               "UserKnownHostsFile=" + KNOWN_HOSTS, "StrictHostKeyChecking=ask", "ConnectTimeout=20",
               "PubkeyAuthentication=no")
    return ["ssh", "-tt", "-F", "none", *(part for option in options for part in ("-o", option)),
            "-l", user or "admin", "-p", str(port or 22), "--", target]


class Remote:
    """A window of the client that shows a session on another router."""

    def __init__(self, target, command, width, height):
        self.target, self.out, self.offset, self.closed = target, bytearray(), 0, False
        self.master, slave = pty.openpty()
        try:
            self.resize(width, height)
            self.process = subprocess.Popen(["setsid", "--ctty", *command], stdin=slave, stdout=slave, stderr=slave,
                                            env={"TERM": "vt102", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/run"})
        except OSError:
            os.close(self.master)
            raise ValueError("The terminal client could not be started") from None
        finally:
            os.close(slave)
        os.set_blocking(self.master, False)

    def resize(self, width, height):
        size = struct.pack("HHHH", max(5, min(height, 256)), max(20, min(width, 512)), 0, 0)
        fcntl.ioctl(self.master, termios.TIOCSWINSZ, size)

    def feed(self, data):
        try:
            while data and select.select([], [self.master], [], 2)[1]:
                data = data[os.write(self.master, data[:1024]):]
        except OSError:
            pass  # The session ended. pump() closes the window.

    def pump(self):
        """Take what the session printed. The window closes with the program."""
        try:
            data = os.read(self.master, 65536)
        except BlockingIOError:
            return
        except OSError:
            data = b""
        self.out += data
        if not data:
            self.close()

    def repaint(self):
        """A local terminal repeats its prompt when Safe Mode changes. This one shows no Safe Mode."""

    def close(self, commit=False):
        if self.closed:
            return
        self.closed = True
        os.close(self.master)
        self.process.terminate()
        try:
            self.process.wait(1)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()


def routing_table(number):
    from openros_winbox_objects import TABLES, records
    rows = records(TABLES[20, 101]) if number and (20, 101) in TABLES else ()
    return next((row.fields.get(FILE_NAME) or row.fields.get(1) for row in rows if row.id == number), None) or "main"


def connect(channels, message, reply):
    """Open a window on another router. False when the client asks for a terminal of this one."""
    kind = message.get(8) if message.get(SYS_CMD) == MEPTY_LOGIN else LOCAL
    if kind in (None, LOCAL):
        return False
    try:
        target = message.one(UINTS, SYS_FROM, [])
        if len(target) != 2 or target[0] != 0 or any(window.target == target for window in channels.windows.values()):
            raise ValueError("Missing terminal channel")
        if len(channels.windows) >= 8:
            raise ValueError("Eight terminals are open already")
        host, user = (value.decode("utf-8", "replace") if isinstance(value, bytes) else value
                      for value in (message.one(S, HOST, ""), message.one(S, SSH_USER, "")))
        if routing_table(message.one(U, VRF, 0)) != "main":
            raise ValueError("Sessions to other routers use the main routing table only")
        window = Remote(target, client_command(kind, host, user),
                        message.one(U, 5, 80), message.one(U, 6, 24))
        handle = secrets.randbelow(0x7FFFFFFE) + 1
        while handle in channels.windows:
            handle = secrets.randbelow(0x7FFFFFFE) + 1
        channels.windows[handle] = window
        reply.add(U, STD_ID, handle)
    except ValueError as exc:
        reply.add(U, SYS_STATUS, 2).add(U, SYS_ERRNO, FAILED).add(S, SYS_ERRSTR, str(exc))
    return True


def listening(channels):
    """Remote sessions by the descriptor their output comes from."""
    return {window.master: window for window in channels.windows.values() if isinstance(window, Remote) and not window.closed}


def hang_up(channels):
    for window in listening(channels).values():
        window.close()
