# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""One session of the Telnet service. openros_listeners.py opens the port and starts it.

An account needs the policy "telnet". One that may do everything gets the shell of the administrator, as over SSH. Any other
gets the console, where each command has the rights of its group.
"""
import fcntl
import os
import pwd
import pty
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import termios
import time

import openros_rights as rights
import openros_sign_in as sign_in
import openros_system_accounts as accounts

SIGN_IN, WRITE = 60, 30
IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
ECHO, AHEAD, TYPE, SIZE = 1, 3, 24, 31
CONSOLE = "/usr/local/bin/openros-console"
OURS, THEIRS = {ECHO, AHEAD}, {TYPE, SIZE}
WAITING = 64 * 1024
# What stands between the start and the end of an option can hold an escaped sign, which does not end it.
OPTION = re.compile(rb"\xff\xfa((?:[^\xff]|\xff\xff)*)(?:\xff(.))?", re.S)


class Ended(Exception):
    """The end of the session, with the last line for the client."""


class Wire:
    """What arrives over Telnet: the keys, the size of the window and the type of the terminal."""

    def __init__(self, send):
        self.send, self.rest, self.term, self.size, self.resized = send, b"", "vt100", None, None
        self.refused, self.enter = set(), False

    def greet(self):
        self.send(bytes([IAC, WILL, ECHO, IAC, WILL, AHEAD, IAC, DO, SIZE, IAC, DO, TYPE]))

    def feed(self, data):
        """The keys in some bytes. What is not complete waits for the rest."""
        data, keys, at = self.rest + data, bytearray(), 0
        while at < len(data):
            byte = data[at]
            if byte != IAC:
                # Enter comes as CR NUL or CR LF. The second one says nothing, and may come later.
                if not (self.enter and byte in (0, 10)):
                    keys.append(byte)
                self.enter = byte == 13
                at += 1
            else:
                used = self.command(data[at:at + 256], keys)
                if not used:
                    break
                at += used
        self.rest = data[at:]
        return bytes(keys)

    def command(self, data, keys):
        """How many bytes one Telnet command has, 0 while it is not complete."""
        if len(data) < 2:
            return 0
        word = data[1]
        if word == IAC:
            keys.append(IAC)
        elif word in (243, 244):
            # Break and interrupt.
            keys.append(3)
        elif word in (WILL, WONT, DO, DONT):
            if len(data) < 3:
                return 0
            self.option(word, data[2])
            return 3
        elif word == SB:
            found = OPTION.match(data)
            if found[2] is None and len(data) < 256:
                return 0
            if found[2] != bytes([SE]):
                raise Ended(None)
            self.told(found[1].replace(b"\xff\xff", b"\xff"))
            return found.end()
        return 2

    def option(self, word, option):
        if word == WILL and option == TYPE:
            self.send(bytes([IAC, SB, TYPE, 1, IAC, SE]))
        # Each option is refused once. Two sides that answer every answer would never stop.
        refusal = {WILL: DONT, DO: WONT}.get(word)
        if refusal and option not in (THEIRS if word == WILL else OURS) and (word, option) not in self.refused:
            self.refused.add((word, option))
            self.send(bytes([IAC, refusal, option]))

    def told(self, text):
        if text[:1] == bytes([SIZE]) and len(text) == 5:
            width, height = struct.unpack("!HH", text[1:])
            self.size = max(5, min(height, 512)), max(20, min(width, 1024))
            if self.resized:
                self.resized(*self.size)
        elif text[:2] == bytes([TYPE, 0]):
            name = text[2:].decode("ascii", "replace").lower()
            if re.fullmatch(r"[a-z0-9][a-z0-9+._-]{0,30}", name):
                self.term = name


def may(policies):
    """Whether an account gets the shell, which can do everything."""
    return rights.EVERY <= policies


class Session:
    def __init__(self, control, address):
        self.control, self.address, self.typed, self.came = control, address, bytearray(), 0
        control.settimeout(WRITE)
        self.wire = Wire(control.sendall)

    def show(self, text):
        self.control.sendall(text.encode().replace(b"\xff", b"\xff\xff"))

    def line(self, prompt, secret, until):
        """One line that the client types. The router echoes it, except for a password."""
        found = bytearray()
        self.hurry(until)
        self.show(prompt)
        while True:
            while self.typed:
                self.hurry(until)
                key = self.typed.pop(0)
                if key in (10, 13):
                    self.show("\r\n")
                    return found.decode("utf-8", "replace")
                if key in (3, 4):
                    raise Ended("")
                if key in (8, 127):
                    if found:
                        while found.pop() & 0xC0 == 0x80 and found:
                            pass
                        if not secret:
                            self.show("\b \b")
                elif key >= 32 and len(found) < 256:
                    found.append(key)
                    if not secret:
                        self.control.sendall(bytes([key]).replace(b"\xff", b"\xff\xff"))
            if not select.select([self.control], [], [], self.hurry(until))[0]:
                raise Ended("The sign-in took too long")
            data = self.control.recv(1024)
            self.came += len(data)
            if not data or self.came > sign_in.BEFORE:
                raise Ended(None)
            self.typed += self.wire.feed(data)

    def hurry(self, until):
        """The time that is left for the sign-in. A client that reads slowly gets no more of it."""
        left = until - time.monotonic()
        if left <= 0:
            raise Ended("The sign-in took too long")
        self.control.settimeout(min(left, WRITE))
        return left

    def enter(self):
        until = time.monotonic() + SIGN_IN
        for count in range(1, sign_in.TRIES + 1):
            name, password = self.line("Login: ", False, until), self.line("Password: ", True, until)
            # The administrator of the router and of its Linux are one.
            name = accounts.ADMIN if name == "root" else name[:64]
            found = sign_in.allowed(name, self.address, "telnet")
            if sign_in.barred(self.address):
                break
            if sign_in.proved(name, password, found):
                # The session ends when its account gets or loses the shell.
                shell = may(found[1])
                return sign_in.Visit(name, self.address, "telnet", found, lambda policies: may(policies) == shell)
            waits = sign_in.failed(name, self.address, "telnet")
            time.sleep(count)
            if waits:
                break
            self.show("Login failed, wrong name or password\r\n\r\n")
        raise Ended("Too many wrong sign-ins")

    def run(self):
        if sign_in.barred(self.address):
            self.show("Too many wrong sign-ins from this address. Try again later\r\n")
            return
        place, visit = sign_in.Place(self.address), None
        if not place.held:
            self.show("Too many connections wait for a sign-in. Try again later\r\n")
            return
        try:
            self.wire.greet()
            self.show("OpenROS\r\n\r\n")
            visit = self.enter()
            place.leave()
            self.control.settimeout(WRITE)
            self.shell(visit)
        except Ended as exc:
            if exc.args[0] is not None:
                self.show("\r\n" + exc.args[0] + "\r\n")
        finally:
            place.leave()
            if visit:
                visit.leave()

    def shell(self, visit):
        root = pwd.getpwuid(0)
        # An account without every policy gets the console, where each command has the rights of the group.
        words = [root.pw_shell, "-l"] if may(visit.policies) else [sys.executable, "-B", CONSOLE]
        master, slave = pty.openpty()

        def resize(height, width):
            fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", height, width, 0, 0))
        try:
            resize(*(self.wire.size or (24, 80)))
            self.wire.resized = resize
            env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "TERM": self.wire.term, "HOME": root.pw_dir,
                   "SHELL": root.pw_shell, "USER": root.pw_name, "LOGNAME": root.pw_name,
                   **({accounts.SESSION_ENV: visit.entry.name} if visit.entry else {}),
                   **({} if visit.name == accounts.ADMIN else {accounts.ACCOUNT_ENV: visit.name})}
            child = subprocess.Popen(["setsid", "--ctty", *words], stdin=slave, stdout=slave, stderr=slave,
                                     cwd=root.pw_dir, env=env)
        except BaseException:
            os.close(master)
            raise
        finally:
            os.close(slave)
        os.set_blocking(master, False)
        try:
            self.relay(master, visit)
        finally:
            self.wire.resized = None
            # The shell and what runs in it get a hangup from the terminal.
            os.close(master)
            for end in (lambda: None, child.terminate, lambda: os.kill(child.pid, signal.SIGKILL)):
                try:
                    end()
                    child.wait(2)
                    break
                except subprocess.TimeoutExpired:
                    continue

    def relay(self, master, visit):
        idle, last = accounts.idle(visit.name), time.monotonic()
        while True:
            if not visit.lasts():
                raise Ended("This session was ended")
            if idle and time.monotonic() - last > idle[1]:
                raise Ended("Nobody typed for too long")
            full = len(self.typed) > WAITING
            read, write, _ = select.select([master] if full else [master, self.control], [master] if self.typed else [], [], 1)
            if self.control in read:
                data = self.control.recv(4096)
                if not data:
                    raise Ended(None)
                self.typed += self.wire.feed(data)
                last = time.monotonic()
            if master in write:
                try:
                    del self.typed[:os.write(master, self.typed[:4096])]
                except BlockingIOError:
                    pass
                except OSError:
                    return
            if master in read:
                try:
                    data = os.read(master, 16384)
                except BlockingIOError:
                    continue
                except OSError:
                    data = b""
                if not data:
                    return
                self.control.sendall(data.replace(b"\xff", b"\xff\xff"))


def serve(connection, address):
    try:
        with connection:
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            Session(connection, address).run()
    except (OSError, ValueError):
        pass
