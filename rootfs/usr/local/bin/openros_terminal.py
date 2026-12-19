# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Authenticated management terminal with typed menu commands and script evaluation."""
import codecs
import re
import secrets
import shlex
import socket

import openros_management as management
import openros_safemode as safe
import openros_script_commands as device
import openros_scripts as scripts
from openros_winbox_codec import (
    M2, SYS_CMD, SYS_TO, SYS_FROM, SYS_STATUS, SYS_ERRNO, SYS_ERRSTR, STD_ID,
    T_DWORD as U, T_DWORD_ARRAY as UA, T_RAW as RAW, T_STRING as S, MEPTY_DATA, MEPTY_LOGIN,
)

LOGOUT, RESIZE = 0xA0066, 0xA0068
TAKE, RELEASE = 0x80003, 0x80005
MAX_LINE = 4096
MAX_OUTPUT = 128 * 1024
HELP = (
    "Enter / for the root, .. for the parent, Tab for completion, ? for help.\n"
    "Try /interface print, /ip address print, /system identity print or :put (2+3).\n"
    "Ctrl-X or F4 takes/releases Safe Mode. Ctrl-D on an empty line cancels changes.\n"
    "/quit ends this terminal. Use safe-mode status, take, commit or rollback."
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


def incomplete(text):
    depth, quote, escape = 0, False, False
    for c in text:
        if escape:
            escape = False
        elif c == "\\":
            escape = True
        elif c == '"':
            quote = not quote
        elif not quote:
            depth += int(c in "{[(") - int(c in "}])")
    return depth > 0 or escape


class Terminal:
    """Per-window line editor and menu state, bounded even for large pastes."""

    def __init__(self, owner, handle, target, width=80, height=24):
        self.owner, self.handle, self.target = owner, handle, target
        self.resize(width, height)
        self.offset = 0
        self.menu = self.line = self.escape = self.partial = self.draft = ""
        self.index = self.cursor = 0
        self.closed = self.after_cr = False
        self.history = []
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.out = bytearray()

    def resize(self, width, height):
        self.width, self.height = max(20, min(width, 512)), max(5, min(height, 256))

    def emit(self, message):
        size = MAX_OUTPUT - len(self.out)
        if size > 0:
            data = message.encode("utf-8", "replace")
            self.out.extend(data[:size])
            if len(data) > size:
                self.out.extend(b"\r\n[output truncated]\r\n")

    def say(self, message):
        self.emit(clean(message).replace("\n", "\r\n") + "\r\n")

    def prompt(self):
        if self.partial:
            return "... "
        marker = " <SAFE>" if self.owner.mode is not None else ">"
        return f"[admin@{clean(socket.gethostname())}] /{self.menu}{marker} "

    def greeting(self):
        self.say("OpenROS management terminal  |  ? for help")
        self.emit(self.prompt())

    def repaint(self):
        self.emit("\r\x1b[2K" + self.prompt() + self.line)
        if self.cursor < len(self.line):
            self.emit(f"\x1b[{len(self.line)-self.cursor}D")

    def history_move(self, delta):
        if self.index == len(self.history):
            self.draft = self.line
        self.index = max(0, min(self.index + delta, len(self.history)))
        self.line = self.draft if self.index == len(self.history) else self.history[self.index]
        self.cursor = len(self.line)
        self.repaint()

    def complete(self, listing=False):
        before = self.line[:self.cursor].lstrip()
        path = before.lstrip("/").replace("/", " ")
        if self.menu and not before.startswith("/"):
            path = self.menu + " " + path
        base, _, prefix = path.rpartition(" ")
        options = {m.split()[-1] for m in PATHS if m.rpartition(" ")[0] == base}
        if base in MENUS:
            key = base.replace(" ", "/")
            page = management.sections.registry().get(key)
            if key == "file":
                options |= device.READ | {"read", "add", "set", "remove"}
            elif key == "system/script":
                options |= device.READ | {"add", "set", "remove", "run", "run-file", "import", "export"}
            elif key == "system/scheduler":
                options |= device.READ | (OPS & set(page["actions"])) | {"export"}
            elif key in PAGES:
                options |= device.READ
                if key.startswith(INTERACTIVE):
                    options |= WRITABLE & set(page["actions"])
            elif key in EXTRA_READS and key not in device.COMMON:
                options.add("print")
            elif page:
                options |= device.READ | (OPS & set(page["actions"]))
            else:
                options |= OPS
        if base.replace(" ", "/") in scripts.routing_export.MENUS:
            options.add("export")
        if not base:
            options |= {"safe-mode", "quit", "import", ":put", ":local", ":global", ":if", ":foreach", ":execute"}
        choices = sorted(v for v in options if v.startswith(prefix))
        if listing or len(choices) != 1:
            self.emit("\r\n")
            if not before:
                self.say(HELP)
            self.say("  ".join(choices) or "No completion")
        else:
            tail = choices[0][len(prefix):] + " "
            if len(self.line) + len(tail) <= MAX_LINE:
                self.line = self.line[:self.cursor] + tail + self.line[self.cursor:]
                self.cursor += len(tail)
        self.repaint()

    def mode(self, op):
        if op == "status":
            status = safe.status(self.owner.token)
            self.say("Safe Mode " + ("active in this session" if status["owned"] else
                                     "active in another session" if status["active"] else "off"))
            return
        if self.owner.mode is not None and self.owner.mode != self.handle:
            raise ValueError("Release Safe Mode using the button or terminal that took it")
        if op == "toggle":
            op = "commit" if self.owner.mode == self.handle else "take"
        self.owner.transition(self.handle, op)
        self.say({"take": "Safe Mode taken", "commit": "Safe Mode released, changes saved",
                  "rollback": "Safe Mode cancelled, changes undone"}[op])

    def close(self, commit=False):
        if self.owner.mode == self.handle:
            self.mode("commit" if commit else "rollback")
        self.closed = True

    def execute(self, source):
        if source in ("quit", "/quit", "exit", "logout"):
            self.close(commit=True)
            return
        if source in ("help", "?"):
            self.say(HELP)
            return
        if re.fullmatch(r"/?safe-mode(?: \w+)?", source):
            self.mode(source.split()[1] if " " in source else "status")
            return
        if source == "..":
            self.menu = self.menu.rpartition(" ")[0]
            return
        if not source.startswith(("/", ":", "{", "[", "#")):
            source = "/" + (self.menu + " " if self.menu else "") + source
        if source.startswith("/"):
            name = " ".join(source.lstrip("/").replace("/", " ").split())
            if not name or name in PATHS:
                self.menu = name
                return
            if name.split()[0] not in PATHS and name.split()[0] != "import":
                raise ValueError("Unknown command or unsupported menu")
            if not any(c in source for c in '[]{};$\n'):
                words = shlex.split(source.lstrip("/"))
                if words:
                    words = words[0].split("/") + words[1:]
                if words[:3] == ["interface", "bonding", "monitor-slaves"]:
                    self.say(display(device.command(words, write=False), self.width))
                    return
                for i, word in enumerate(words):
                    if word in OPS:
                        menu = "/".join(words[:i])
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
                else:
                    raise ValueError("Expected an available menu or operation")
        # Never forward an arbitrary terminal string to the local administrative
        # console. Commands, substitutions and script bodies share one parser.
        with safe.consistent():
            editable = not safe.status(self.owner.token)["active"]
            result = scripts.evaluate(source, output=self.say, allow_job_edits=editable, console=True)
        if result is not None and source.startswith("/") and re.search(r"\b(as-value|find|get|read)\b", source):
            self.say(display(result, self.width))

    def submit(self):
        self.emit("\r\n")
        source = self.partial + self.line
        self.line = ""
        self.cursor = 0
        if len(source.encode()) > 65536:
            self.partial = ""
            raise ValueError("Script too long")
        if incomplete(source):
            self.partial = source + "\n"
            self.emit(self.prompt())
            return
        self.partial = ""
        source = source.strip()
        if source:
            if ("\n" not in source and not re.search(
                    r"password|passphrase|secret|token|key=|psk|activation-code|expected-eid|source=|on-event=|on-up=|on-down=|script=|value=|message=|community|certificate=|contents=|^[:{]",
                    self.menu + " " + source if self.menu and not source.startswith("/") else source, re.I)
                    and not source.startswith((":", "{"))):
                self.history = (self.history + [source])[-32:]
            self.index = len(self.history)
            self.execute(source)
        if not self.closed:
            self.emit(self.prompt())

    def key(self, key):
        if key in ("\x18", "\x1bOS", "\x1b[14~"):
            self.emit("\r\n")
            self.mode("toggle")
        elif key in ("\x1b[A", "\x10", "\x1b[B", "\x0e"):
            self.history_move(-1 if key in ("\x1b[A", "\x10") else 1)
            return
        elif key in ("\r", "\n"):
            self.submit()
            return
        elif key == "\x03":
            self.line = self.partial = ""
            self.index, self.cursor = len(self.history), 0
            self.emit("^C\r\n")
        elif key == "\x04" and not self.line and not self.partial:
            self.close()
            return
        elif key in ("\x01", "\x1b[H", "\x1b[1~", "\x1bOH"):
            self.cursor = 0
        elif key in ("\x05", "\x1b[F", "\x1b[4~", "\x1bOF"):
            self.cursor = len(self.line)
        elif key in ("\x1b[C", "\x06"):
            self.cursor = min(len(self.line), self.cursor + 1)
        elif key in ("\x1b[D", "\x02"):
            self.cursor = max(0, self.cursor - 1)
        elif key == "\x15":
            self.line, self.cursor = self.line[self.cursor:], 0
        elif key == "\x0b":
            self.line = self.line[:self.cursor]
        elif key in ("\x04", "\x1b[3~"):
            self.line = self.line[:self.cursor] + self.line[self.cursor+1:]
        elif key in ("\x7f", "\b") and self.cursor:
            self.line = self.line[:self.cursor-1] + self.line[self.cursor:]
            self.cursor -= 1
        elif key in ("\t", "\x1bOP") or key == "?" and not self.line:
            self.complete(key != "\t")
            return
        elif len(key) == 1 and key.isprintable():
            if len(self.line) >= MAX_LINE:
                raise ValueError("Line too long")
            self.line = self.line[:self.cursor] + key + self.line[self.cursor:]
            self.cursor += 1
            if self.cursor == len(self.line):
                self.emit(key)
                return
        elif key != "\x0c":
            return
        self.repaint()

    def feed(self, data):
        count = 0
        for key in self.decoder.decode(data):
            if self.closed:
                break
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
                if key in ("\r", "\n"):
                    count += 1
                    if count > 32:
                        raise ValueError("Too many lines per paste")
                self.key(key)
            except (ValueError, OSError, KeyError, TypeError, OverflowError) as exc:
                self.line = self.partial = ""
                self.cursor = 0
                self.say("failure: " + (str(exc) if isinstance(exc, ValueError) else "Command failed"))
                self.emit(self.prompt())
                break


class Channels:
    """Terminal handles and the Safe Mode lease belong to one authenticated socket."""
    def __init__(self):
        self.token = safe.new_owner()
        self.windows = {}
        self.mode = self.lease = None

    def transition(self, source, operation):
        if operation == "take":
            if self.mode is not None:
                raise ValueError("Safe Mode is already held")
            safe.begin(self.token)
            self.mode = source
            self.lease = secrets.randbelow(0x7ffffffe) + 1
        elif operation in ("commit", "rollback") and self.mode == source:
            (safe.commit if operation == "commit" else safe.rollback)(self.token)
            self.mode = self.lease = None
        else:
            raise ValueError("Expected take, or commit/rollback in the owning session")
        # Other open windows share the lease. Refresh the marker immediately
        # so a released toolbar lock cannot look like ongoing protection.
        for handle, window in self.windows.items():
            if handle != source and not window.closed:
                window.repaint()

    def disconnect(self):
        self.windows.clear()
        if self.mode is not None:
            safe.disconnect(self.token)
            self.mode = self.lease = None

    def events(self):
        # MEPTY sends an absolute output offset. ACK-only input never triggers
        # another ACK. TCP ordering keeps the reply before the first prompt.
        for handle, window in list(self.windows.items()):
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

    def handle(self, to, cmd, msg, reply):
        try:
            handle = msg.one(U, STD_ID)
            if to == [17]:
                if cmd == TAKE:
                    self.transition("button", "take")
                    return reply.add(U, STD_ID, self.lease)
                if cmd == RELEASE and self.mode == "button" and handle == self.lease:
                    self.transition("button", "commit")
                    return reply
                raise ValueError("Unknown action or invalid Safe Mode handle")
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
                window = Terminal(self, handle, target, msg.one(U, 5, 80), msg.one(U, 6, 24))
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
