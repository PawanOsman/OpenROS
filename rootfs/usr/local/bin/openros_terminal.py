# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Authenticated management terminal with typed menu commands and script evaluation."""
import codecs
import os
import re
import secrets
import shlex
import socket
import threading
import time

import openros_editor as editing
import openros_engine as engine
import openros_inspect as inspection
import openros_lineedit as lineedit
import openros_management as management
import openros_note
import openros_presentation as presentation
import openros_rights as rights
import openros_safemode as safe
import openros_script_commands as device
import openros_scripts as scripts
import openros_system_accounts as accounts
import openros_tasks as tasks
from openros_dialogue import ASKS, alone, asked, confirm, take_over
from openros_engine_shell import RECALLED
from openros_winbox_codec import (
    M2, SYS_CMD, SYS_TO, SYS_FROM, SYS_STATUS, SYS_ERRNO, SYS_ERRSTR, STD_ID,
    T_DWORD as U, T_DWORD_ARRAY as UA, T_RAW as RAW, T_STRING as S, MEPTY_DATA, MEPTY_LOGIN,
)

LOGOUT, RESIZE = 0xA0066, 0xA0068
# The buttons for the history and for Safe Mode, and what tells a client about them.
UNDO, REDO, TAKE, UNROLL, RELEASE, HOLDER, NEXT_UNDO, NEXT_REDO = range(0x80001, 0x80009)
MAX_LINE = lineedit.MAX_LINE
MAX_OUTPUT = 128 * 1024
HELP = (
    "Enter / for the root, .. for the parent, Tab for completion, F1 or ? for help.\n"
    "Ctrl-R or F3 looks for a line that was typed. F7 completes names while they are typed.\n"
    "Try /interface print, /ip address print, /system identity print or :put (2+3).\n"
    "Ctrl-X or F4 takes/releases Safe Mode. Ctrl-D on an empty line cancels changes.\n"
    "/quit ends this terminal. Use safe-mode status, take, release or unroll."
)
EXTRA_READS = {"log", "ip/neighbor", "ip/service", "system/routerboard", "system/health",
               "system/license", "routing", "user", "storage", "system/sections", "system/package",
               *management.sections.PACKAGE_VIEWS, "disk", "system/resource/cpu", "system/resource/irq",
               "system/resource/hardware", "system/ntp/client", "tool/profile", "tool/torch",
               "ppp/active", "ppp/interface", "interface/wifi", "interface/wifi/radio",
               "interface/wifi/registration-table", "system/history", "system/ntp/client/servers",
               "system/ntp/client/peers", "system/ntp/server", "user/group", "user/active",
               "user/ssh-keys", "certificate", "ip/ipsec/active-peers", "ip/ipsec/statistics"}
# Only the interactive session gets these extra menu permissions. Script
# substitution and pasted multi-command programs still use device.command.
PAGES = {path: page for path, page in management.sections.registry().items()
         if page["status"] in ("managed", "read-only") and "print" in page["actions"]
         and path not in management.sections.FILES and path not in management.sections.JOBS
         and path not in management.sections.NATIVE
         and (path not in device.REGISTERED or path.startswith("interface/ethernet/switch")
              or path in ("mpls/mangle","mpls/traffic-eng/tunnel","routing/bgp/session"))
         and path not in ("system/sections/drafts", "iot/mqtt/subscriptions/data")}
INTERACTIVE = ("tool/graphing", "tool/netwatch", "ip/kid-control", "ip/dns/", "ip/service/web-server",
               "tool/bandwidth-", "tool/ping-speed", "tool/speed-test",
               "tool/traffic-generator", "tool/sniffer", "tool/ip-scan", "tool/flood-ping",
               "tool/mac-server", "tool/romon", "ip/packing",
               "interface/sstp-client", "interface/sstp-server", "interface/pptp-", "tool/sms", "routing/bgp/session",
               "user/ssh-keys/private", "special-login", "system/keymat-provider", "ppp/pppoe-scan", "ppp/ppp-scanner",
               "system/health/settings", "system/swos", "user/aaa", "ip/proxy", "ip/firewall/layer7-protocol",
               "partition", "system/reset-configuration/settings", "user/skin", "system/console/screen",
               "ip/cloud", "system/figman/", "system/cmr-client", "file/cloud-backup", "interface/bridge/mvrp",
               "interface/l2tp-server", "interface/l2tp-client", "iot/lora/", "iot/wiliot", "tool/apptraffic/",
               "system/ntp/server/key", "system/ntp/client/servers", "interface/pppoe-client",
               "interface/ppp-client", "interface/ppp-server", "interface/macsec", "interface/lte",
               "quick-set/", "ip/traffic-flow", "app", "routing/rip/key", "lcd", "ip/socks",
               "ip/reverse-proxy", "interface/ovpn-", "certificate/", "tool/e-mail", "ip/upnp", "ip/nat-pmp", "ip/media",
               "ip/tftp", "ip/smb", "file/rsync", "file/sync", "interface/bridge/msti", "interface/bridge/port/mst-override", "interface/mesh",
               "user/settings", "ip/firewall/service-port", "ip/port-mapping", "ip/route/routes", "tool/wol",
               "container", "iot/mqtt/", "iot/bluetooth/", "iot/modbus", "ip/hotspot", "ip/ipsec/", "system/gps", "system/ups",
               "user-manager", "system/logging", "dude/", "tr069-client", "interface/pppoe-server",
               "interface/wifi", "interface/wireless", "interface/dot1x/", "snmp", "ppp/profile", "ppp/secret", "ppp/aaa", "radius",
               "caps-man/", "interface/ethernet", "system/leds", "system/resource/irq", "system/ptp",
               "system/routerboard/", "port", "disk", "mpls/mangle", "mpls/traffic-eng/tunnel", "tool/traffic-monitor")
WRITABLE = {"add", "set", "remove", "move", "enable", "disable", "start", "stop", "restart", "connect", "disconnect",
            "provision", "blink", "reset", "reset-mac-address", "reset-counters", "refresh", "reoptimize",
            "commit", "discard", "stage", "enroll", "withdraw", "lock-manager", "unlock-manager",
            "onboard", "resume", "cancel", "pause", "reload", "activate", "deactivate", "flush-cache", "wake-on-lan",
            "setup", "cleanup", "update", "display", "backlight", "send-email", "clear", "generate", "generate-id",
            "pair", "forget", "upload", "download", "close-session", "reset-status", "force-update",
            "save-config-to", "restore-config-from", "generate-key", "import-key", "export-public-key", "copy-to", "restore-previous", "verify", "clear-cache", "reset-html", "save", "load", "reset-all-counters", "grant", "recalibrate", "flush", "accept-upload", "discard-upload", "revoke", "preview", "beep"}
MENUS = {s.replace("/", " ") for s in (
    device.COMMON | set(device.LINKS) | set(device.EXTRA) | EXTRA_READS |
    set(PAGES) |
    {"system/script", "system/script/environment", "system/script/job", "system/scheduler", "file"}
)}
PATHS = {p for s in MENUS for p in [" ".join(s.split()[:i]) for i in range(1, len(s.split())+1)]}
OPS = device.READ | device.WRITE | WRITABLE | {"run", "run-file", "import", "read", "export"}


def menu_command(path, verb, args):
    page = PAGES[path]
    if verb in device.READ:
        rows = management.rows_for(path)
        return device.project(rows, verb, args, single=page["single"])
    if not path.startswith(INTERACTIVE) or verb not in WRITABLE or verb not in page["actions"]:
        raise ValueError("Operation unavailable from this terminal")
    # A terminal echoes input. Credential entry belongs in protected forms
    # or a local prompt, never an echoed command, variable or history entry.
    private = {f["key"] for f in page["fields"] if f.get("secret")}
    if verb == "add" and any(f.get("secret") and f.get("required") for f in page["fields"]):
        raise ValueError("Use a protected form to create a record with credentials")
    attrs = {}
    for arg in args:
        key, eq, value = arg.partition("=")
        if not eq:
            key, value = ".id", arg
        if key == "numbers":
            key = ".id"
        if key in attrs or key in private:
            raise ValueError("Duplicated property or credential entry requires a protected form")
        attrs[key] = value
    if path == "interface/ethernet" and "name" in attrs and ".id" not in attrs:
        attrs[".id"] = attrs.pop("name")
    if ".id" in attrs:
        if verb in ("add", "generate-key", "import-key") or page["single"]:
            raise ValueError("Unexpected selector")
        items = device._select(management.rows_for(path), attrs[".id"])
        if len(items) != 1:
            raise ValueError("Select a single record")
        attrs[".id"] = items[0][".id"]
    elif not page["single"] and verb not in ("add", "generate-key", "import-key") and (path, verb) not in management.sections.GLOBAL_ACTIONS:
        raise ValueError("Select an existing item")
    return management.change(path, verb, attrs)


def clean(value):
    """Only this module may emit cursor-control sequences."""
    return "".join(c for c in str(value) if c.isprintable() or c == "\n")


def display(value, width=80):
    if value is None:
        return ""
    if isinstance(value, dict):
        value = [value]
    if not isinstance(value, list) or any(not isinstance(row, dict) for row in value):
        return clean(management.scalar(value))
    lines = []
    size = 0
    for i, row in enumerate(value):
        line = f"{i:3}  "
        column = len(line)
        for k, v in row.items():
            if k in device.SECRET or k == ".id":
                continue
            field = f"{clean(k)}={clean(management.scalar(v))}"
            if column > 5 and column + len(field) >= width:
                line += "\n     "
                column = 5
            line += field + " "
            column += len(field) + 1
        lines.append(line.rstrip())
        size += len(line)
        if size > MAX_OUTPUT:
            lines.append("[output truncated]")
            break
    return "\n".join(lines)


class Terminal(lineedit.Typed):
    """Per-window line editor and menu state, bounded even for large pastes."""

    def __init__(self, owner, handle, target, width=80, height=24, colours=False):
        super().__init__()
        self.colours = colours
        self.owner, self.handle, self.target = owner, handle, target
        self.resize(width, height)
        self.offset = 0
        self.menu = self.escape = self.partial = ""
        # The global variables a line of this terminal declared. The lines after it know them.
        self.declared = set()
        self.closed = self.after_cr = self.skipping = False
        # The editor of the edit command while it is open, and (menu, item, property, text) of what it edits.
        self.editor = self.edited = None
        # A setup command that asks questions, and the question that waits for its answer.
        self.dialogue = self.question = None
        # The screen of a task while it is open, and what is typed as the password while the terminal is locked.
        self.view = self.locked = None
        self.user, self.touched, self.looked, self.wait = accounts.acting(), time.monotonic(), 0, 0
        # In the web interface every request has a thread of its own, so the terminal lives as long as the server or
        # until its session closes it.
        self.place = tasks.Place(os.getpid(), secrets.token_hex(8), self.say, number=threading.get_native_id())
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.out = bytearray()

    def resize(self, width, height):
        self.width, self.height = max(20, min(width, 512)), max(5, min(height, 256))
        for screen in (getattr(self, "editor", None), getattr(self, "view", None)):
            if screen is not None:
                screen.resize(self.width, self.height)

    def emit(self, message):
        size = MAX_OUTPUT - len(self.out)
        if size > 0:
            data = message.encode("utf-8", "replace")
            self.out.extend(data[:size])
            if len(data) > size:
                self.out.extend(b"\r\n[output truncated]\r\n")

    def say(self, message):
        self.emit(clean(message).replace("\n", "\r\n") + "\r\n")

    def lead(self):
        if self.question:
            return self.question.label + ": "
        if self.partial:
            return lineedit.unfinished(self.partial) + "... "
        marker = "<SAFE>" if self.owner.mode == self.handle else ">"
        place = "/" + self.menu.replace(" ", "/") if self.menu else ""
        return f"[{self.user}@{clean(socket.gethostname())}]{tasks.mark(self.place)} {place}{marker} "

    def tinted(self, front):
        if self.question or self.partial:
            return front
        head, _, rest = front.partition("] ")
        user, _, host = head[1:].rpartition("@")
        host, bracket, count = host.partition("]")
        rest = re.sub(r"<SAFE>", "\x1b[32m<SAFE>\x1b[m", re.sub(r"(?<=/)[\w.-]+", "\x1b[36m\\g<0>\x1b[m", rest))
        return f"[\x1b[36m{user}\x1b[m@\x1b[32m{host}\x1b[m{bracket}{count}] {rest}"

    def prompt(self):
        """The prompt on a line of its own."""
        self.on_screen = []
        return self.shown_front()

    def words(self, text):
        rows, takes = inspection.ask(self.partial + text, self.menu.replace(" ", "/"), self.declared)
        for row in rows:
            row["offset"] -= len(self.partial)
        return rows, takes

    def styles(self):
        if not self.colours or self.question:
            return None
        if len(self.partial) > 8192:
            return ["none"] * len(self.line)
        return inspection.styles(self.partial + self.line, self.menu.replace(" ", "/"), self.declared)[len(self.partial):]

    def visible(self):
        return "*" * len(self.line) if self.question and self.question.secret else self.line

    def greeting(self):
        self.say("OpenROS management terminal  |  ? for help")
        note = openros_note.greeting()
        if note:
            self.say(note)
        self.emit(self.prompt())

    def repaint(self):
        self.paint()

    def answer(self, text=None):
        """Go on with the questions of a setup command until it waits for an answer again."""
        self.question = None
        try:
            while self.question is None:
                said = self.dialogue.send(text)
                text = None
                if isinstance(said, str):
                    self.say(said)
                else:
                    self.question = said
        except BaseException as exc:
            self.dialogue = None
            if not isinstance(exc, StopIteration):
                raise
            return
        if self.question.title:
            self.say("\n" + self.question.title)
        self.line = self.question.text
        self.cursor = len(self.line)

    def complete(self, listing=False):
        if self.question:
            return
        if listing:
            if not self.line[:self.cursor].strip() and not self.partial:
                self.tell(HELP)
            self.explain()
        else:
            self.tab()
        self.repaint()

    def mode(self, op):
        mine, holder = self.owner.mode == self.handle, safe.holder()
        if op == "status":
            self.say("Safe Mode " + ("active in this session" if mine else "active in another session" if holder else "off"))
            return
        if op == "toggle":
            op = "commit" if mine else "take"
        if not mine:
            rights.check("safe-mode", "take")
        if op == "take" and holder and not mine:
            self.dialogue = take_over(holder, lambda otherwise: self.owner.transition(self.handle, "take", otherwise))
            self.answer()
            return
        if op != "take" and not holder:
            raise ValueError("Safe Mode is off")
        if mine or op == "take":
            self.owner.transition(self.handle, op)
        else:
            self.owner.transition(self.handle, op, lease=holder["id"])
        self.say({"take": "Safe Mode taken", "commit": "Safe Mode released, changes saved",
                  "rollback": "Safe Mode cancelled, changes undone"}[op])

    def close(self, commit=False):
        if self.owner.mode == self.handle:
            self.mode("commit" if commit else "rollback")
        self.closed = True
        tasks.hang_up(self.place)

    def execute(self, source):
        if source in ("quit", "/quit", "exit", "logout"):
            self.close(commit=True)
            return
        if source in ("help", "?"):
            self.say(HELP)
            return
        if source.strip("/: ") == "lock":
            if not accounts.records().get(self.user, {}).get("salt"):
                raise ValueError("this account has no password that could open the terminal again")
            self.lock("This terminal is locked.")
            return
        typed, place = source, tuple(self.menu.split())
        parts = source.lstrip("/").replace("/", " ").split()
        if parts[:1] == ["safe-mode"] and parts[1:2] not in (["print"], ["get"], ["export"]):
            op = " ".join(parts[1:]) or "status"
            op = {"release": "commit", "unroll": "rollback"}.get(op, op)
            if op not in ("status", "take", "commit", "rollback", "toggle"):
                raise ValueError("expected safe-mode take, release, unroll, toggle or status")
            self.mode(op)
            return
        if source == "..":
            self.menu = self.menu.rpartition(" ")[0]
            return
        if not source.startswith(("/", ":", "{", "[", "#")):
            source = "/" + (self.menu + " " if self.menu else "") + source
        mine = False
        if source.startswith("/") and not any(c in source for c in '[]{};$\n'):
            # Names cut short are written out, in front of the first word that holds a value.
            cut = re.search(r'\S*[="]', source)
            head, rest = (source[:cut.start()], source[cut.start():]) if cut else (source, "")
            source = " ".join(engine.written(head.split()) + ([rest] if rest else []))
            try:
                words = shlex.split(source)
            except ValueError:
                # A text that is still open: the interpreter says so.
                words = []
            self.dialogue = asked(words)
            if self.dialogue:
                self.answer()
                return
            target = engine.editing(words) if words else None
            if target:
                menu, selector, key = target
                rights.check(menu, "edit")
                ident, text = engine.live().value(menu, selector, key)
                self.editor = editing.Editor(text, self.width, self.height, presentation.setting("tab-width"))
                self.edited = menu, ident, key, text
                self.emit(editing.ENTER + self.editor.draw())
                return
        if source.startswith("/"):
            name = " ".join(source.lstrip("/").replace("/", " ").split())
            # The settings of a reset are a menu of OpenROS under the name of the command.
            if not name or name in PATHS and name != "system reset-configuration":
                self.menu = name
                return
            # A command on a menu of the command engine goes to the interpreter, which the engine answers.
            mine = engine.routes(source)
        if source.startswith("/") and not mine:
            name = " ".join(source.lstrip("/").replace("/", " ").split())
            if name.split()[0] in PATHS and not any(c in source for c in '[]{};$\n'):
                words = shlex.split(source.lstrip("/"))
                if words:
                    words = words[0].split("/") + words[1:]
                if words[:3] == ["interface", "bonding", "monitor-slaves"]:
                    rights.check("interface/bonding", "monitor-slaves")
                    self.say(display(device.command(words, write=False), self.width))
                    return
                for i, word in enumerate(words):
                    if word in OPS:
                        menu = "/".join(words[:i])
                        rights.check(menu, word, words[i+1:])
                        if word == "export":
                            if menu not in {"system/script", "system/scheduler"} | scripts.routing_export.MENUS:
                                raise ValueError("Export is unavailable on this menu")
                            break  # The interpreter enforces script policy, Safe Mode and private file access.
                        if menu in PAGES and (word in device.READ or menu.startswith(INTERACTIVE)):
                            response = menu_command(menu, word, words[i+1:])
                            if response is not None:
                                self.say(display(response, self.width))
                            return
                        if menu in EXTRA_READS and words[i:] == ["print"]:
                            self.say(display(management.rows_for(menu), self.width))
                            return
                        if menu == "file":
                            break  # All file operations go through the script policy and private directory.
                        if word in device.READ and menu.replace("/", " ") in MENUS:
                            if menu.startswith("system/script"):
                                rows = scripts.repository(words[2:])
                            elif menu == "system/scheduler":
                                from openros_scheduler import command
                                rows = command(words[2:])
                            else:
                                rows = device.command(words)
                            self.say(display(rows, self.width))
                            return
                        break
        # An error says where in the line it is, so the line goes there as it was typed.
        self.evaluate(typed, place)

    def evaluate(self, source, menu=()):
        # Never forward an arbitrary terminal string to the local administrative
        # console. Commands, substitutions and script bodies share one parser.
        token, waiting = tasks.TERMINAL.set(self.place), []
        asks = ASKS.set(lambda *question: waiting.append(question))
        try:
            with scripts.held(["script-eval"]):
                # As on the reference, what find or get gives is for :put, and a typed line does not show it.
                scripts.evaluate(source, output=self.say, console=True, declared=self.declared, menu=menu)
            if self.owner.mode == "script":
                # A line with more than the command itself took Safe Mode.
                self.owner.source = self.handle
        except ValueError:
            command = alone(source, self.declared, menu) if waiting else None
            if not command:
                raise
            self.dialogue = confirm(*waiting[0], ["/" + "/".join(command.path), command.name])
            self.answer()
        finally:
            ASKS.reset(asks)
            tasks.TERMINAL.reset(token)
            wanted, self.place.wanted = self.place.wanted, None
            if wanted is not None:
                self.view = tasks.View(self.place, wanted, self.width, self.height, presentation.setting("tab-width"))
                self.emit(editing.ENTER + self.view.draw())

    def submit(self):
        self.settle()
        self.emit("\r\n")
        source = self.partial + self.line
        self.line = ""
        self.cursor = 0
        if self.question:
            self.answer(source)
            self.emit(self.prompt() + self.line)
            return
        if len(source.encode()) > 65536:
            self.partial = ""
            raise ValueError("Script too long")
        if lineedit.unfinished(source):
            self.partial = source + "\n"
            self.emit(self.prompt())
            return
        self.partial = ""
        source = source.strip()
        if source:
            own = []
            if ("\n" not in source and not re.search(
                    r"password|passphrase|secret|token|key=|psk|activation-code|expected-eid|source=|on-event=|on-up=|on-down=|script=|value=|message=|community|certificate=|contents=|^[:{]",
                    self.menu + " " + source if self.menu and not source.startswith("/") else source, re.I)
                    and not source.startswith((":", "{"))):
                self.remember(source)
                own = [source]
            self.index = len(self.history)
            token = RECALLED.set(lambda: self.history.__setitem__(slice(None), own))
            try:
                self.execute(source)
            finally:
                RECALLED.reset(token)
                self.index = len(self.history)
        if not self.closed and self.editor is None and self.view is None and self.locked is None:
            for note in tasks.notes(self.place):
                self.say(note)
            self.emit(self.prompt() + self.line)

    def pulse(self):
        """What happens while nobody types, about once a second."""
        now = time.monotonic()
        if self.view is not None and self.locked is None:
            self.emit(self.view.draw())
        if self.locked is not None or now - self.looked < 5:
            return
        self.looked, limit = now, accounts.idle(self.user)
        if limit is None or now - self.touched < limit[1]:
            return
        if limit[0] == "logout":
            self.say("\nNobody used this terminal for a while, so it was closed.")
            self.close()
            return
        self.lock("Nobody used this terminal for a while, so it is locked.")

    def lock(self, why):
        """Nobody uses this terminal before the password of its account is typed again."""
        self.locked = ""
        self.emit(editing.ENTER + "\x1b[H\x1b[J")
        self.say(why)
        self.emit("Password: ")

    def unlock(self, key):
        """A key for a locked terminal. Nothing of the password is shown."""
        if key in ("\x7f", "\b"):
            self.locked = self.locked[:-1]
        elif key in ("\x03", "\x15"):
            self.locked = ""
        elif len(key) == 1 and key.isprintable() and len(self.locked) < 256:
            self.locked += key
        elif key in ("\r", "\n"):
            password, self.locked, now = self.locked, "", time.monotonic()
            self.emit("\r\n")
            if password and now >= self.wait and accounts.matches(self.user, password):
                self.locked = None
                self.emit(editing.LEAVE)
                screen = self.editor or self.view
                if self.view is not None:
                    self.view.shown = None
                if screen is not None:
                    self.emit(editing.ENTER + screen.draw())
                else:
                    self.repaint()
                return
            if password and now >= self.wait:
                # The others that sign in to this account have to wait as well.
                self.wait = now + 2
                self.say("Login failed.")
            elif password:
                self.say("Wait two seconds between two attempts.")
            self.emit("Password: ")

    def key(self, key):
        if self.locked is not None:
            self.unlock(key)
            return
        if self.view is not None:
            end = self.view.key(key)
            if not end:
                self.emit(self.view.draw())
                return
            view, self.view = self.view, None
            self.emit(editing.LEAVE)
            said = view.close(end)
            if said:
                self.say(said)
            self.emit(self.prompt())
            return
        if self.editor is not None:
            end = self.editor.key(key)
            if not end:
                self.emit(self.editor.draw())
                return
            (menu, ident, name, old), new = self.edited, self.editor.text()
            self.editor = self.edited = None
            self.emit(editing.LEAVE)
            try:
                if end == "keep" and new != old:
                    self.evaluate("/" + menu.replace("/", " ") + " set " + (ident + " " if ident else "")
                                  + name + "=" + editing.quoted(new))
            finally:
                self.emit(self.prompt())
            return
        if not self.question and self.seek(key):
            return
        if key in lineedit.SAFE:
            self.line, self.cursor = "", 0
            self.emit("\r\n")
            self.mode("toggle")
        elif key in lineedit.UP or key in lineedit.DOWN:
            if self.question:
                return
            self.recall(-1 if key in lineedit.UP else 1)
        elif key in lineedit.HOT:
            self.hot = not self.hot
        elif key in lineedit.REDRAW:
            self.emit("\x1b[H\x1b[J")
        elif key in ("\r", "\n"):
            self.submit()
            return
        elif key == "\x03":
            self.line = self.partial = ""
            self.dialogue = self.question = None
            self.index, self.cursor = len(self.history), 0
            self.emit("\r\n")
        elif key == "\x04" and not self.line and not self.partial:
            self.close()
            return
        elif key == "\t" or key in lineedit.HELP or key == "?" and not self.line and not self.question:
            self.complete(key != "\t")
            return
        elif len(key) == 1 and key.isprintable():
            if len(self.line) >= MAX_LINE:
                raise ValueError("Line too long")
            if self.question:
                self.insert(key)
                if self.cursor == len(self.line):
                    self.emit("*" if self.question.secret else key)
                    return
            else:
                self.type(key)
                return
        elif not self.move(key):
            return
        self.repaint()

    def feed(self, data):
        self.touched, typed = time.monotonic(), self.decoder.decode(data)
        for at, key in enumerate(typed, 1):
            if self.closed:
                break
            # Of a line that comes at once only the end is drawn.
            self.waits = at < len(typed)
            if self.skipping:
                # The rest of a line that is too long is no command of its own.
                self.skipping = key not in "\r\n"
                self.after_cr = key == "\r"
                continue
            skip = self.after_cr and key == "\n"
            self.after_cr = key == "\r"
            if skip:
                continue
            if key == "\x1b" or self.escape:
                self.escape += key
                if self.escape in ("\x1b", "\x1b[", "\x1bO"):
                    continue
                if len(self.escape) < 16 and key in "0123456789;":
                    continue
                key, self.escape = self.escape, ""
            try:
                self.key(key)
            except (ValueError, OSError, KeyError, TypeError, OverflowError) as exc:
                self.skipping = len(key) == 1 and key.isprintable()
                self.line = self.partial = ""
                self.cursor, self.sought = 0, None
                # What a script answers is the text of the reference, with nothing in front of it.
                self.say(("" if isinstance(exc, scripts.language.ScriptError) else "failure: ")
                         + (str(exc) if isinstance(exc, ValueError) else "Command failed"))
                self.emit(self.prompt())
        self.settle()


class Channels:
    """The terminals of one authenticated socket, and the Safe Mode that one of them or the button has."""
    def __init__(self, by=None):
        self.token, self.by = safe.new_owner(), by
        self.windows = {}
        self.source = None

    @property
    def mode(self):
        """Who of this connection has Safe Mode: the button, a terminal by its handle, or a script. None when none of
        them has, also after another session took it over."""
        try:
            owned = safe.status(self.token).get("owned")
        except (ValueError, OSError):
            owned = False
        if not owned:
            self.source = None
        return self.source or ("script" if owned else None)

    def transition(self, source, operation, otherwise="abort", lease=None):
        """otherwise: what happens to a Safe Mode that is on. lease: the one to end, which can be another session's."""
        if operation == "take":
            safe.begin(self.token, self.by, otherwise)
            self.source = source
        elif operation in ("commit", "rollback"):
            (safe.commit if operation == "commit" else safe.rollback)(self.token, lease)
        else:
            raise ValueError("Expected take, commit or rollback")
        # Other open windows share the lease. Refresh the marker immediately
        # so a released toolbar lock cannot look like ongoing protection.
        for handle, window in self.windows.items():
            if handle != source and not window.closed:
                window.repaint()

    def disconnect(self):
        for window in self.windows.values():
            tasks.hang_up(window.place)
        self.windows.clear()
        if self.mode is not None:
            safe.disconnect(self.token)
            self.source = None

    def events(self):
        # MEPTY sends an absolute output offset. ACK-only input never triggers
        # another ACK. TCP ordering keeps the reply before the first prompt.
        for handle, window in list(self.windows.items()):
            if not window.closed:
                window.pulse()

            def event(command):
                return (M2().add(UA, SYS_TO, window.target).add(UA, SYS_FROM, [76])
                        .add(U, SYS_CMD, command).add(U, STD_ID, handle))
            for start in range(0, len(window.out), 8192):
                block = bytes(window.out[start:start+8192])
                yield event(MEPTY_DATA).add(U, 3, window.offset).add(RAW, 2, block)
                window.offset = (window.offset + len(block)) & 0xffffffff
            window.out.clear()
            if window.closed:
                del self.windows[handle]
                yield event(LOGOUT)

    def button(self, cmd, lease, reply):
        import openros_journal as journal
        if cmd in (UNDO, REDO):
            (journal.undo if cmd == UNDO else journal.redo)()
        elif cmd in (NEXT_UNDO, NEXT_REDO):
            from openros_winbox_shell_windows import history_entry
            history_entry("undo" if cmd == NEXT_UNDO else "redo", reply)
        elif cmd == TAKE:
            if safe.holder():
                raise ValueError("Safe Mode is on in another session already")
            self.transition("button", "take")
            reply.add(U, STD_ID, safe.holder()["id"])
        elif cmd == HOLDER:
            if holder := safe.holder():
                reply.add(UA, 0xE8, [2, holder["id"] & 0xFFFF, 0, 1]).add(U, STD_ID, holder["id"]).add(S, 0xFE0010, holder["user"])
        elif cmd in (UNROLL, RELEASE):
            if not (holder := safe.holder()) or holder["id"] != lease:
                raise ValueError("This Safe Mode has ended")
            self.transition("button", "commit" if cmd == RELEASE else "rollback", lease=lease)
        else:
            raise ValueError("Unknown action")
        return reply

    def handle(self, to, cmd, msg, reply):
        try:
            handle = msg.one(U, STD_ID)
            if to == [17]:
                return self.button(cmd, handle, reply)
            target = msg.one(UA, SYS_FROM, [])
            if len(target) != 2 or target[0] != 0:
                raise ValueError("Missing terminal channel")
            if cmd == MEPTY_LOGIN:
                # The encrypted socket has already authenticated the user.
                # Never forward, persist or log any credential fields.
                if msg.one(U, 8, 0) != 0 or len(self.windows) >= 8:
                    raise ValueError("Only local terminals are supported, maximum eight")
                if any(w.target == target for w in self.windows.values()):
                    raise ValueError("Channel already open")
                handle = secrets.randbelow(0x7ffffffe) + 1
                while handle in self.windows:
                    handle = secrets.randbelow(0x7ffffffe) + 1
                window = Terminal(self, handle, target, msg.one(U, 5, 80), msg.one(U, 6, 24), colours=True)
                self.windows[handle] = window
                window.greeting()
                return reply.add(U, STD_ID, handle)
            window = self.windows.get(handle)
            if not window or window.target != target:
                raise ValueError("Unknown terminal")
            if cmd == MEPTY_DATA:
                data = msg.one(RAW, 2, b"")
                if len(data) > 16384:
                    raise ValueError("Terminal input too large")
                window.feed(data)
            elif cmd == RESIZE:
                window.resize(msg.one(U, 5, window.width), msg.one(U, 6, window.height))
            elif cmd == LOGOUT:
                window.close()
                del self.windows[handle]
            else:
                raise ValueError("Unknown terminal operation")
            return None
        except (ValueError, OSError) as exc:
            reason = clean(exc) if isinstance(exc, ValueError) else "Operation unavailable"
            return reply.add(U, SYS_STATUS, 2).add(U, SYS_ERRNO, 0xfe0006).add(S, SYS_ERRSTR, reason[:256])
