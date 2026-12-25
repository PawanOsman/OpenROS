#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The FTP server of /ip service, for the files of /file.

It is off until an administrator enables it: FTP sends the password and the files in clear text. A client sees the
files of /file and nothing else of the router. No name reaches the file system as the client wrote it: it becomes the
parts of a path below the file area, which openros_files opens one by one without following a link. The group of the
user decides, with its policies "ftp", "read" and "write". A file that WinBox gives only to users with "policy", such
as a backup, needs that here as well.
"""
import ctypes
import datetime
import fnmatch
import ipaddress
import re
import select
import socket
import struct
import syslog
import threading
import time

import openros_listeners as listeners
import openros_sign_in as sign_in
import openros_system_accounts as accounts

IDLE, SIGN_IN, DATA, WHOLE = 300, 45, 30, 900
LINE = 1024
NONSENSE = 20
# Clients put Telnet signs before ABOR. Nobody needs options here, so they are left out as a whole.
SIGNS = re.compile(rb"\xff(?:[\xfb-\xfe].|\xfa(?:[^\xff]|\xff\xff)*\xff\xf0|[\xf1-\xf9])", re.S)
SO_ATTACH_FILTER = 26
BLOCK = 64 * 1024
# An upload is in memory until it is complete.
UPLOADS = threading.BoundedSemaphore(4)
NEEDS = {"RETR": "read", "LIST": "read", "NLST": "read", "MLSD": "read", "MLST": "read", "SIZE": "read", "MDTM": "read",
         "STOR": "write", "APPE": "write", "DELE": "write", "MKD": "write", "RMD": "write", "RNFR": "write", "RNTO": "write"}
SAME = {"XPWD": "PWD", "XCWD": "CWD", "XCUP": "CDUP", "XMKD": "MKD", "XRMD": "RMD"}
FEATURES = ("EPRT", "EPSV", "MDTM", "MLST type*;size*;modify*;", "PASV", "REST STREAM", "SIZE", "UTF8")


class Refusal(Exception):
    """An answer that ends a command: its number and its text."""


class Left(Exception):
    """The end of the session, with the last answer to the client if there is one."""


def only(address):
    """A filter for a listening socket. Packets from any other address find no port here. It is a program for the kernel:
    take the source of the IPv4 header, compare it, and keep the whole packet or nothing of it."""
    source = int(ipaddress.IPv4Address(address))
    steps = ((0x20, 0, 0, 0xFFF00000 + 12), (0x15, 0, 1, source), (0x06, 0, 0, 0xFFFFFFFF), (0x06, 0, 0, 0))
    return ctypes.create_string_buffer(b"".join(struct.pack("HBBI", *step) for step in steps)), len(steps)


def moment(row):
    """When a file was changed. The list has the time of a backup as the clock shows it, and of a file in UTC."""
    when = datetime.datetime.strptime(row["last-modified"], "%Y-%m-%d %H:%M:%S")
    return when.astimezone(datetime.timezone.utc) if row["name"].endswith(".backup") else when.replace(tzinfo=datetime.timezone.utc)


def unix(row):
    """A line as ls has it, which is what clients read."""
    when = moment(row)
    recent = abs(datetime.datetime.now(datetime.timezone.utc) - when) < datetime.timedelta(days=180)
    date = f"{when:%b} {when.day:2} " + (f"{when:%H:%M}" if recent else f"{when.year:5}")
    kind = "drwxrwx---" if row["type"] == "directory" else "-rw-rw----"
    return f"{kind}   1 root     root     {row['size']:>10} {date} {row['base']}"


def facts(row, name):
    if row["type"] == "directory":
        return f"type=dir;modify={moment(row):%Y%m%d%H%M%S}; {name}"
    return f"type=file;size={row['size']};modify={moment(row):%Y%m%d%H%M%S}; {name}"


def store():
    import openros_winbox_shell_files
    return openros_winbox_shell_files


class Session:
    def __init__(self, control, address):
        self.control, self.address = control, address
        self.buffer, self.asked, self.visit = b"", None, None
        self.folder, self.offset, self.renamed = [], 0, None
        self.door = self.target = None
        self.wrong = self.unknown = self.came = 0
        self.end = time.monotonic() + SIGN_IN

    # ---- the control connection ----
    def answer(self, code, text):
        self.control.sendall(f"{code} {text}\r\n".encode("ascii", "replace"))

    def lines(self, code, first, lines, last):
        self.control.sendall("".join([f"{code}-{first}\r\n", *(f" {line}\r\n" for line in lines), f"{code} {last}\r\n"]).encode())

    def present(self, now=False):
        if self.visit and not self.visit.lasts(now):
            raise Left("421 This session was ended")

    def left(self):
        left = self.end - time.monotonic()
        if left <= 0:
            raise Left("421 Nothing came for too long" if self.visit else "421 The sign-in took too long")
        # A client that reads slowly gets no more time for its sign-in.
        self.control.settimeout(DATA if self.visit else min(left, DATA))
        return left

    def read(self):
        self.left()
        while b"\n" not in self.buffer:
            if len(self.buffer) > LINE:
                raise Left("500 The line is too long")
            left = self.left()
            if not select.select([self.control], [], [], min(left, 2))[0]:
                self.present()
                continue
            data = self.control.recv(LINE)
            if not data:
                raise Left(None)
            self.came += len(data)
            if self.visit is None and self.came > sign_in.BEFORE:
                raise Left("421 Too much came before the sign-in")
            self.buffer += data
        line, _, self.buffer = self.buffer.partition(b"\n")
        if len(line) > LINE:
            raise Left("500 The line is too long")
        # The second half of the sign before ABOR can come alone, as its first half is urgent data.
        line = SIGNS.sub(b"", line.rstrip(b"\r")).lstrip(b"\xf2")
        if b"\xff" in line:
            raise Left("500 These are no FTP commands")
        return line.decode("utf-8", "replace")

    def run(self):
        self.control.settimeout(DATA)
        if sign_in.barred(self.address):
            self.answer(421, "Too many wrong sign-ins from this address. Try again later")
            return
        place = sign_in.Place(self.address)
        if not place.held:
            self.answer(421, "Too many connections wait for a sign-in. Try again later")
            return
        try:
            self.answer(220, "OpenROS FTP server")
            while True:
                word, _, rest = self.read().partition(" ")
                self.present()
                word = SAME.get(word.upper(), word.upper())
                self.one(word, rest if word == "PASS" else rest.strip(" "))
                if self.visit:
                    place.leave()
                    self.end = time.monotonic() + IDLE
        except Left as exc:
            if exc.args[0]:
                self.answer(*exc.args[0].split(" ", 1))
        finally:
            place.leave()
            self.close()
            if self.visit:
                self.visit.leave()

    def one(self, word, rest):
        action = getattr(self, "do_" + word, None) if word.isascii() and word.isalpha() else None
        try:
            if action is None:
                self.unknown += 1
                if self.unknown > NONSENSE:
                    raise Left("421 These are no FTP commands")
                raise Refusal(502, "This command is not supported")
            if self.visit is None and word not in ("USER", "PASS", "QUIT", "FEAT", "SYST", "NOOP", "OPTS", "AUTH"):
                raise Refusal(530, "Sign in first")
            self.present(now=True)
            if self.visit and NEEDS.get(word, "ftp") not in self.visit.policies:
                raise Refusal(550, f'Your group lacks the policy "{NEEDS[word]}"')
            if "\0" in rest:
                raise Refusal(501, "Invalid argument")
            action(rest)
        except Refusal as exc:
            self.answer(*exc.args)
        except FileNotFoundError:
            self.answer(550, "There is no such file or directory")
        except ValueError as exc:
            self.answer(550, " ".join(str(exc).split())[:200] or "Not possible")
        except (ConnectionError, TimeoutError):
            raise
        except OSError:
            self.answer(550, "The file cannot be read or written")
        if word not in ("REST", "PASV", "EPSV", "PORT", "EPRT", "TYPE"):
            self.offset = 0
        if word != "RNFR":
            self.renamed = None

    # ---- signing in ----
    def do_USER(self, rest):
        if self.visit:
            raise Refusal(530, "Sign out first")
        if not rest or len(rest) > 64:
            raise Refusal(501, "Give the name of a user")
        self.asked = rest
        self.answer(331, "Now the password")

    def do_PASS(self, rest):
        if self.visit:
            raise Refusal(503, "You are signed in")
        if self.asked is None:
            raise Refusal(503, "First USER")
        name, self.asked = self.asked, None
        found = sign_in.allowed(name, self.address, "ftp")
        if sign_in.barred(self.address):
            raise Left("421 Too many wrong sign-ins from this address. Try again later")
        if not sign_in.proved(name, rest, found):
            waits = sign_in.failed(name, self.address, "ftp")
            self.wrong += 1
            time.sleep(self.wrong)
            if waits or self.wrong >= sign_in.TRIES:
                raise Left("421 Too many wrong sign-ins")
            raise Refusal(530, "This name and password do not work")
        self.visit = sign_in.Visit(name, self.address, "ftp", found)
        accounts.ACTING.set(name)
        self.answer(230, "Signed in")

    def do_AUTH(self, rest):
        raise Refusal(502, "This server has no encryption. SFTP of the SSH service has it")

    def do_QUIT(self, rest):
        raise Left("221 Bye")

    # ---- what clients ask before they work ----
    def do_NOOP(self, rest):
        self.answer(200, "OK")

    def do_SYST(self, rest):
        self.answer(215, "UNIX Type: L8")

    def do_FEAT(self, rest):
        self.lines(211, "Features", FEATURES, "End")

    def do_OPTS(self, rest):
        if rest.upper() not in ("UTF8 ON", "UTF8", "UTF-8 ON") and not rest.upper().startswith("MLST"):
            raise Refusal(501, "This option is not supported")
        self.answer(200, "OK")

    def do_TYPE(self, rest):
        # Text travels as it is. Other line ends would change what an upload was.
        if rest.upper() not in ("A", "A N", "I", "L 8"):
            raise Refusal(504, "Use type I or A")
        self.answer(200, "OK")

    def do_MODE(self, rest):
        self.answer(*((200, "OK") if rest.upper() == "S" else (504, "Use mode S")))

    def do_STRU(self, rest):
        self.answer(*((200, "OK") if rest.upper() == "F" else (504, "Use structure F")))

    def do_ALLO(self, rest):
        self.answer(202, "Not necessary")

    def do_STAT(self, rest):
        if rest:
            raise Refusal(502, "Use LIST")
        self.answer(211, f"Signed in as {self.visit.name}")

    def do_ABOR(self, rest):
        self.close()
        self.answer(226, "No transfer is running")

    def do_REST(self, rest):
        if not (rest.isascii() and rest.isdecimal()) or len(rest) > 10:
            raise Refusal(501, "Give a number of bytes")
        self.offset = int(rest)
        self.answer(350, f"The transfer starts at {self.offset}")

    # ---- names ----
    def place(self, text):
        """The parts of a path below the file area. The top directory is the top for ".." as well."""
        parts = [] if text.startswith("/") else list(self.folder)
        for part in text.split("/"):
            if part == "..":
                parts = parts[:-1]
            elif part not in ("", "."):
                parts.append(part)
        if parts:
            store().store._path("/".join(parts))
        return parts

    def item(self, parts, rows=None):
        name = "/".join(parts)
        if not parts:
            return {"name": "", "base": "/", "type": "directory", "size": 0, "last-modified": "1970-01-01 00:00:00"}
        row = next((row for row in (store().tree() if rows is None else rows) if row["name"] == name), None)
        if row is None:
            raise FileNotFoundError(name)
        return row

    def file(self, text, private=True):
        parts = self.place(text)
        row = self.item(parts)
        if row["type"] == "directory":
            raise Refusal(550, "This is a directory")
        if private:
            self.trusted(row["name"])
        return row

    def trusted(self, name):
        if store().private(name) and "policy" not in self.visit.policies:
            raise Refusal(550, 'For this file your group needs the policy "policy"')

    def new(self, text):
        """The name of a file or directory to make, in a directory that is there."""
        parts = self.place(text)
        if not parts:
            raise Refusal(553, "Give a name")
        if self.item(parts[:-1])["type"] != "directory":
            raise FileNotFoundError
        return "/".join(parts)

    def do_PWD(self, rest):
        self.answer(257, f'"/{"/".join(self.folder)}" is the directory you are in')

    def do_CWD(self, rest):
        parts = self.place(rest or "/")
        if self.item(parts)["type"] != "directory":
            raise Refusal(550, "This is no directory")
        self.folder = parts
        self.answer(250, "OK")

    def do_CDUP(self, rest):
        self.do_CWD("..")

    def do_SIZE(self, rest):
        self.answer(213, str(self.file(rest, private=False)["size"]))

    def do_MDTM(self, rest):
        self.answer(213, f"{moment(self.file(rest, private=False)):%Y%m%d%H%M%S}")

    def do_MLST(self, rest):
        parts = self.place(rest)
        self.lines(250, "Facts", [facts(self.item(parts), "/" + "/".join(parts))], "End")

    # ---- lists ----
    def chosen(self, rest):
        """The files a list is about, by a name, a pattern in the last part, or the directory itself."""
        while rest.startswith("-"):
            rest = rest.partition(" ")[2].strip(" ")
        above, slash, last = rest.rpartition("/")
        pattern = last if re.search(r"[*?]", last) else None
        parts = self.place(above + slash if pattern else rest)
        rows = store().tree()
        row = self.item(parts, rows)
        if row["type"] != "directory":
            return above + slash, [row]
        folder = "/".join(parts)
        found = [row for row in rows if row["directory"] == folder and (pattern is None or fnmatch.fnmatchcase(row["base"], pattern))]
        return above + slash if pattern else rest and rest.rstrip("/") + "/", found

    def do_LIST(self, rest):
        self.send("".join(unix(row) + "\r\n" for row in self.chosen(rest)[1]).encode())

    def do_NLST(self, rest):
        above, rows = self.chosen(rest)
        self.send("".join(above + row["base"] + "\r\n" for row in rows).encode())

    def do_MLSD(self, rest):
        if re.search(r"[*?]", rest) or self.item(self.place(rest))["type"] != "directory":
            raise Refusal(501, "Give a directory")
        self.send("".join(facts(row, row["base"]) + "\r\n" for row in self.chosen(rest)[1]).encode())

    # ---- changes ----
    def do_MKD(self, rest):
        name = self.new(rest)
        store().make(name)
        self.answer(257, f'"/{name}" is there now')

    def do_RMD(self, rest):
        parts = self.place(rest)
        rows = store().tree()
        row = self.item(parts, rows)
        if not parts or row["type"] != "directory":
            raise Refusal(550, "This directory cannot be removed" if not parts else "This is no directory")
        if any(other["directory"] == row["name"] for other in rows):
            raise Refusal(550, "The directory is not empty")
        store().change("remove", {}, row)
        self.answer(250, "Removed")

    def do_DELE(self, rest):
        store().change("remove", {}, self.file(rest, private=False))
        self.answer(250, "Removed")

    def do_RNFR(self, rest):
        parts = self.place(rest)
        if not parts:
            raise Refusal(550, "This directory keeps its name")
        self.renamed = self.item(parts)
        self.answer(350, "Now the new name")

    def do_RNTO(self, rest):
        if self.renamed is None:
            raise Refusal(503, "First RNFR")
        store().change("set", {"name": self.new(rest)}, self.renamed)
        self.answer(250, "Renamed")

    # ---- data connections ----
    def close(self):
        if self.door is not None:
            self.door.close()
        self.door = self.target = None

    def bound(self):
        """A socket at the address the client reached, in the VRF it came from."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            device = self.control.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 16).rstrip(b"\0")
            if device:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device + b"\0")
            sock.bind((self.control.getsockname()[0], 0))
        except BaseException:
            sock.close()
            raise
        return sock

    def listen(self):
        self.close()
        self.door = self.bound()
        steps, count = only(self.address)
        self.door.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, struct.pack("HP", count, ctypes.addressof(steps)))
        self.door.listen(1)
        return self.door.getsockname()

    def do_PASV(self, rest):
        address, port = self.listen()
        self.answer(227, f"Entering Passive Mode ({address.replace('.', ',')},{port >> 8},{port & 255})")

    def do_EPSV(self, rest):
        if rest.upper() == "ALL":
            self.answer(200, "OK")
            return
        if rest not in ("", "1"):
            raise Refusal(522, "Use protocol (1)")
        self.answer(229, f"Entering Extended Passive Mode (|||{self.listen()[1]}|)")

    def aim(self, address, port):
        # A connection to somebody else would make this router attack a third one.
        if address != self.address or not 1024 <= port <= 65535:
            raise Refusal(501, "The connection can only go to your own address, at a port from 1024")
        self.close()
        self.target = address, port
        self.answer(200, "OK")

    def do_PORT(self, rest):
        if not re.fullmatch(r"\d{1,3}(,\d{1,3}){5}", rest, re.A):
            raise Refusal(501, "Invalid address")
        parts = rest.split(",")
        self.aim(".".join(str(int(part)) for part in parts[:4]), int(parts[4]) * 256 + int(parts[5]))

    def do_EPRT(self, rest):
        parts = re.fullmatch(r"\|1\|([0-9.]{7,15})\|([0-9]{1,5})\|", rest, re.A)
        if not parts:
            raise Refusal(522, "Use protocol (1)")
        self.aim(parts[1], int(parts[2]))

    def connect(self):
        """The connection for one transfer."""
        door, target, self.door, self.target = self.door, self.target, None, None
        if door is None and target is None:
            raise Refusal(425, "First PASV or PORT")
        self.answer(150, "The data connection opens")
        try:
            if target:
                line = self.bound()
                try:
                    line.settimeout(10)
                    line.connect(target)
                except BaseException:
                    line.close()
                    raise
                return line
            until = time.monotonic() + DATA
            while (left := until - time.monotonic()) > 0:
                door.settimeout(left)
                line, source = door.accept()
                if source[0] == self.address:
                    return line
                line.close()
        except OSError:
            pass
        finally:
            if door is not None:
                door.close()
        raise Refusal(425, "The data connection did not open")

    def pieces(self, line):
        """One step after the other until the transfer is over, with the limits every transfer has."""
        until = time.monotonic() + WHOLE
        line.settimeout(DATA)
        while True:
            self.present()
            if time.monotonic() > until:
                raise Refusal(426, "The transfer takes too long")
            yield

    def send(self, data):
        line = self.connect()
        try:
            with line:
                view, steps = memoryview(data), self.pieces(line)
                while view:
                    next(steps)
                    view = view[line.send(view[:BLOCK]):]
                line.shutdown(socket.SHUT_WR)
        except OSError:
            raise Refusal(426, "The data connection broke") from None
        self.answer(226, "Done")

    def receive(self, most):
        line = self.connect()
        data = bytearray()
        try:
            with line:
                steps = self.pieces(line)
                while True:
                    next(steps)
                    block = line.recv(BLOCK)
                    if not block:
                        return bytes(data)
                    data += block
                    if len(data) > most:
                        raise Refusal(552, f"The largest file is {most // 1024} KiB")
        except OSError:
            raise Refusal(426, "The data connection broke") from None

    def do_RETR(self, rest):
        row = self.file(rest)
        data = store().load(row["name"])
        if self.offset > len(data):
            raise Refusal(554, "The file is shorter than that")
        self.send(data[self.offset:])

    def write(self, rest, start):
        """An upload. start: how much of the old file stays before it, None for all of it."""
        name = self.new(rest)
        self.trusted(name)
        files = store()
        files.check(name)
        before = b""
        if start != 0:
            if any(row["name"] == name for row in files.tree()):
                before = files.load(name)[:start]
            if len(before) < (start or 0):
                raise Refusal(554, "The file is shorter than that")
        if not UPLOADS.acquire(timeout=20):
            raise Refusal(450, "Other uploads are running. Try again")
        try:
            data = self.receive(files.limit(name) - len(before))
            files.save(name, before + data)
        finally:
            UPLOADS.release()
        self.answer(226, "Done")

    def do_STOR(self, rest):
        self.write(rest, self.offset)

    def do_APPE(self, rest):
        self.write(rest, None)


def begin(connection, address, context, done):
    def run():
        try:
            with connection:
                Session(connection, address[0]).run()
        except (OSError, ValueError):
            pass
        finally:
            done()
    threading.Thread(target=run, daemon=True).start()


if __name__ == "__main__":
    syslog.openlog("openros-ftp", 0, syslog.LOG_DAEMON)
    accounts.serving()
    listeners.serve("openros-ftp", begin)
