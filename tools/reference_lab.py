#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Install and run a RouterOS reference router in an isolated QEMU guest for black-box comparison.

The guest has no route to any network. Only loopback ports on this host reach it. Every
run starts from the same disk and discards its writes. Nothing from the vendor image is
copied into this repository. See docs/REFERENCE-LAB.md.
"""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import subprocess
import sys
import time

LAB = Path(os.environ.get("OPENROS_REFERENCE", "/var/tmp/openros-reference"))
ISO = Path(__file__).resolve().parents[2] / "mikrotik-7.24.8.iso"
# Host loopback port and guest port of each management service.
PORTS = {"api": (28728, 8728), "www": (28080, 80), "ssh": (28022, 22), "winbox": (28291, 8291)}
PROMPT = re.compile(rb"\[admin@[^\]\r\n]+\] (?:/[^>\r\n]*)?> $")
# A finished command redraws the prompt twice: once padded with spaces, once bare.
DONE = re.compile(rb"\r\[admin@[^\]\r\n]+\] (?:/[^>\r\n]*)?> +\r\[admin@[^\]\r\n]+\] (?:/[^>\r\n]*)?> $")
KEYS = {" ": "spc", "/": "slash", "-": "minus", "=": "equal", ".": "dot", "\n": "ret"}


class LabError(Exception):
    pass


class ApiError(Exception):
    """The router answered a command with !trap or !fatal."""


def encode_length(size):
    if size < 0x80:
        return bytes([size])
    if size < 0x4000:
        return (size | 0x8000).to_bytes(2, "big")
    if size < 0x200000:
        return (size | 0xC00000).to_bytes(3, "big")
    if size < 0x10000000:
        return (size | 0xE0000000).to_bytes(4, "big")
    return b"\xF0" + size.to_bytes(4, "big")


def encode_sentence(words):
    out = bytearray()
    for word in words:
        data = word.encode() if isinstance(word, str) else word
        out += encode_length(len(data)) + data
    return bytes(out) + b"\0"


def decode_length(read):
    """Read one length prefix through read(count)."""
    first = read(1)[0]
    if first < 0x80:
        return first
    for mask, extra in ((0xC0, 1), (0xE0, 2), (0xF0, 3)):
        if first & mask == (mask << 1) & 0xFF:
            return int.from_bytes(bytes([first & ~mask & 0xFF]) + read(extra), "big")
    return int.from_bytes(read(4), "big")


class Api:
    """A RouterOS API session over the plain loopback port of the lab guest."""

    def __init__(self, port=None, timeout=60):
        self.sock = socket.create_connection(("127.0.0.1", port or PORTS["api"][0]), timeout=timeout)
        # A freshly installed router has the factory account and no password.
        self.call("/login", name="admin", password="")

    def close(self):
        self.sock.close()

    def _read(self, count):
        data = bytearray()
        while len(data) < count:
            chunk = self.sock.recv(count - len(data))
            if not chunk:
                raise LabError("the reference router closed the API connection")
            data += chunk
        return bytes(data)

    def _sentence(self):
        words = []
        while True:
            size = decode_length(self._read)
            if not size:
                return words
            words.append(self._read(size).decode("utf-8", "replace"))

    def call(self, command, **attrs):
        """Run one command. Return its rows. Keys use the API spelling, with _ for -."""
        words = [command] + [f"={key.replace('_', '-')}={value}" for key, value in attrs.items()]
        self.sock.sendall(encode_sentence(words))
        rows, failure = [], None
        while True:
            reply = self._sentence()
            if not reply:
                continue
            fields = {}
            for word in reply[1:]:
                if word.startswith("="):
                    key, _, value = word[1:].partition("=")
                    fields[key] = value
            if reply[0] == "!re":
                rows.append(fields)
            elif reply[0] == "!trap":
                failure = fields.get("message", "trap")
            elif reply[0] == "!fatal":
                raise ApiError(" ".join(reply[1:]) or "fatal")
            elif reply[0] == "!done":
                if failure is not None:
                    raise ApiError(failure)
                if fields:
                    rows.append(fields)
                return rows


def _identity():
    """Run QEMU without privileges when the caller is root, as the image tests do."""
    if os.geteuid() != 0:
        return {}
    import pwd
    user = pwd.getpwnam("nobody")
    kvm = Path("/dev/kvm")
    return {"user": user.pw_uid, "group": user.pw_gid, "extra_groups": [kvm.stat().st_gid] if kvm.exists() else []}


def _own(*paths):
    identity = _identity()
    for path in paths:
        if identity and path.exists():
            os.chown(path, identity["user"], identity["group"])


def _command(disk, *extra, forwards=False):
    nic = "none"
    if forwards:
        nic = "user,restrict=on,model=e1000," + ",".join(
            f"hostfwd=tcp:127.0.0.1:{host}-:{guest}" for host, guest in PORTS.values())
    return ["qemu-system-x86_64", "-machine", "pc,accel=kvm:tcg", "-cpu", "max", "-m", "512", "-smp", "2",
            "-drive", f"if=ide,format=qcow2,file={disk}", "-nic", nic, "-display", "none", *extra]


class Screen:
    """The installer draws on the VGA text screen only. Read it and press keys through QMP."""

    def __init__(self, path, scratch):
        self.scratch = scratch
        deadline = time.monotonic() + 20
        while True:
            try:
                self.sock = socket.socket(socket.AF_UNIX)
                self.sock.connect(str(path))
                break
            except OSError:
                self.sock.close()
                if time.monotonic() > deadline:
                    raise LabError("QEMU did not open its control socket") from None
                time.sleep(0.1)
        self.stream = self.sock.makefile("rw")
        json.loads(self.stream.readline())
        self.command("qmp_capabilities")

    def command(self, name, **arguments):
        self.stream.write(json.dumps({"execute": name, "arguments": arguments}) + "\n")
        self.stream.flush()
        while True:
            reply = json.loads(self.stream.readline())
            if "error" in reply:
                raise LabError(f"QEMU refused {name}")
            if "return" in reply:
                return reply["return"]

    def _monitor(self, line):
        return self.command("human-monitor-command", **{"command-line": line})

    def _port(self, address):
        return int(re.search(r"= (0x[0-9a-f]+)", self._monitor(f"i /b {address:#x}"))[1], 16)

    def text(self):
        # The kernel scrolls by moving the display start. Read that register
        # while the guest is paused and put the index register back.
        self.command("stop")
        try:
            saved = self._port(0x3d4)
            self._monitor("o /b 0x3d4 0x0c")
            high = self._port(0x3d5)
            self._monitor("o /b 0x3d4 0x0d")
            low = self._port(0x3d5)
            self._monitor(f"o /b 0x3d4 {saved:#x}")
            self.command("pmemsave", val=0xb8000, size=32768, filename=str(self.scratch))
        finally:
            self.command("cont")
        data = self.scratch.read_bytes()
        start = ((high << 8) | low) * 2
        view = (data + data)[start:start + 4000]
        return "\n".join(view[row * 160:(row + 1) * 160:2].decode("cp437", "replace").rstrip()
                         for row in range(25)).rstrip()

    def wait(self, *needles, timeout=180):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            text = self.text()
            for index, needle in enumerate(needles):
                if needle in text:
                    return index, text
            time.sleep(0.3)
        raise LabError("the installer did not show: " + " | ".join(needles))

    def press(self, key):
        self.command("send-key", keys=[{"type": "qcode", "data": KEYS.get(key, key)}])
        time.sleep(0.2)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def install(iso, lab):
    """Install every package from the ISO onto a new disk. The disk is never booted here."""
    base = lab / "installed.qcow2"
    if base.exists():
        raise LabError(f"{base} exists. Remove the lab folder to install again.")
    if not iso.is_file():
        raise LabError(f"missing {iso}")
    lab.mkdir(mode=0o755, parents=True, exist_ok=True)
    work = lab / "installing.qcow2"
    work.unlink(missing_ok=True)
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", str(work), "1G"], check=True)
    control, scratch = lab / "qmp.sock", lab / "screen.bin"
    control.unlink(missing_ok=True)
    _own(lab, work)
    command = _command(work, "-boot", "order=d", "-cdrom", str(iso), "-no-reboot", "-serial", "none",
                       "-monitor", "none", "-qmp", f"unix:{control},server,nowait")
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, **_identity()) as process:
        try:
            screen = Screen(control, scratch)
            # The menu takes keys only once its last line is drawn. Select all is
            # idempotent, so repeat it until every box is ticked.
            screen.wait("depends on nothing")
            deadline = time.monotonic() + 30
            while "[ ]" in (text := screen.text()):
                if time.monotonic() > deadline:
                    raise LabError("the installer left a package unselected")
                screen.press("a")
                time.sleep(1)
            packages = sorted(re.findall(r"\[X\] ([a-z0-9-]+)", text))
            screen.press("i")
            deadline = time.monotonic() + 600
            while "Software installed" not in (text := screen.text()):
                if time.monotonic() > deadline:
                    raise LabError("the installer did not finish")
                # Answer only the question on the last line. Earlier questions stay
                # on the screen, and an answered one no longer ends with its colon.
                asked = text.rsplit("\n", 1)[-1].rstrip()
                if asked.endswith("keep old configuration? [y/n]:"):
                    screen.press("n")
                elif asked.endswith("Continue? [y/n]:"):
                    screen.press("y")
                time.sleep(0.5)
            screen.command("quit")
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(20)
    for leftover in (control, scratch):
        leftover.unlink(missing_ok=True)
    work.rename(base)
    base.chmod(0o444)
    (lab / "lab.json").write_text(json.dumps({"iso": iso.name, "iso-sha256": sha256(iso), "packages": packages,
                                             "installed": time.strftime("%Y-%m-%d")}, indent=2) + "\n")
    return packages


class Router:
    """A running reference guest: its serial console and its loopback ports."""

    def __init__(self, process):
        self.process = process
        self.buffer = b""

    def expect(self, *patterns, timeout=60):
        """Wait for one of the byte strings or compiled patterns. Consume the output up to it."""
        deadline = time.monotonic() + timeout
        while True:
            for index, pattern in enumerate(patterns):
                if isinstance(pattern, bytes):
                    at = self.buffer.find(pattern)
                    end = at + len(pattern)
                else:
                    match = pattern.search(self.buffer)
                    at, end = (match.start(), match.end()) if match else (-1, -1)
                if at >= 0:
                    seen, self.buffer = self.buffer[:end], self.buffer[end:]
                    return index, seen
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([self.process.stdout], [], [], left)[0]:
                raise LabError("the reference console did not answer in time")
            chunk = os.read(self.process.stdout.fileno(), 65536)
            if not chunk:
                raise LabError("the reference guest stopped")
            self.buffer += chunk

    def send(self, data):
        self.process.stdin.write(data)
        self.process.stdin.flush()

    def login(self):
        """Enter the serial console as the factory account, without colors or cursor queries."""
        self.expect(b"Login: ", timeout=120)
        self.send(b"admin+cte\r")
        self.expect(b"Password: ")
        self.send(b"\r")
        while True:
            # Answer each notice by itself. Never type a command before the prompt:
            # a fresh router asks for a new password and would take the text as one.
            found, _ = self.expect(b"software license? [Y/n]: ", b'"Enter" to continue!', b"new password> ", PROMPT)
            if found == 3:
                return
            self.send((b"n", b"\r", b"\x03")[found])

    def _settle(self):
        """Discard pending output once the console has gone quiet."""
        while select.select([self.process.stdout], [], [], 0.5)[0]:
            if not os.read(self.process.stdout.fileno(), 65536):
                raise LabError("the reference guest stopped")
        self.buffer = b""

    def console(self, line, timeout=60):
        """Run one short console line after login. Return what it printed.

        This is for setup. Use the API for volume: the dumb terminal redraws long lines.
        """
        if "\r" in line or "\n" in line or len(line) > 60:
            raise ValueError("one short line at a time")
        self._settle()
        self.send(line.encode() + b"\r")
        _, seen = self.expect(DONE, timeout=timeout)
        text = DONE.sub(b"", seen)
        echo = b"> " + line.encode() + b"\r\n"
        at = text.find(echo)
        body = text[at + len(echo):] if at >= 0 else text
        return body.decode("utf-8", "replace").replace("\r", "").strip("\n")

    def api(self, timeout=90):
        """Open an API session, waiting for the guest to finish booting."""
        deadline = time.monotonic() + timeout
        while True:
            try:
                return Api()
            except (OSError, LabError, ApiError):
                if time.monotonic() > deadline or self.process.poll() is not None:
                    raise LabError("the reference router's API did not come up") from None
                time.sleep(1)


@contextmanager
def _boot(disk, *, discard):
    command = _command(disk, *(["-snapshot"] if discard else []), "-monitor", "none", "-serial", "stdio",
                       forwards=True)
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, **_identity()) as process:
        try:
            yield Router(process)
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(10)
            except subprocess.TimeoutExpired:
                process.kill()


def prepare(lab):
    """First boot on an overlay: add the one DHCP client that makes the loopback ports reachable."""
    base, ready = lab / "installed.qcow2", lab / "ready.qcow2"
    if not base.exists():
        raise LabError("install the reference router first")
    ready.unlink(missing_ok=True)
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-b", str(base), "-F", "qcow2", str(ready)], check=True)
    _own(lab, ready)
    with _boot(ready, discard=False) as router:
        router.login()
        failure = router.console("/ip dhcp-client add interface=ether1")
        if failure:
            raise LabError("the reference router refused the DHCP client")
        api = router.api()
        resource = api.call("/system/resource/print")[0]
        packages = sorted(row["name"] for row in api.call("/system/package/print"))
        api.sock.sendall(encode_sentence(["/system/shutdown"]))
        try:
            router.process.wait(60)
        except subprocess.TimeoutExpired:
            raise LabError("the reference router did not shut down") from None
    ready.chmod(0o444)
    record = json.loads((lab / "lab.json").read_text())
    record.update({"version": resource["version"], "architecture": resource["architecture-name"],
                   "board": resource["board-name"], "active-packages": packages,
                   "added-configuration": ["/ip dhcp-client add interface=ether1"]})
    (lab / "lab.json").write_text(json.dumps(record, indent=2) + "\n")
    return record


@contextmanager
def running(lab=LAB):
    """Boot the prepared router. Its writes are discarded when the block ends."""
    ready = lab / "ready.qcow2"
    if not ready.exists():
        raise LabError(f"no reference router in {lab}. Run: python3 oss/tools/reference_lab.py install")
    with _boot(ready, discard=True) as router:
        yield router


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("install", "start", "status"))
    parser.add_argument("--iso", type=Path, default=ISO, help="the RouterOS x86 install disc")
    parser.add_argument("--lab", type=Path, default=LAB, help="folder for the disks, outside the repository")
    args = parser.parse_args()

    def stop(*_):
        raise KeyboardInterrupt
    # A terminated tool must take its guest with it.
    signal.signal(signal.SIGTERM, stop)
    try:
        if args.action == "install":
            if not (args.lab / "installed.qcow2").exists():
                print("installed packages:", ", ".join(install(args.iso, args.lab)))
            record = prepare(args.lab)
            print(f"ready: RouterOS {record['version']} on {record['board']} in {args.lab}")
        elif args.action == "status":
            print((args.lab / "lab.json").read_text() if (args.lab / "lab.json").exists() else "not installed")
        else:
            with running(args.lab) as router:
                router.api().close()
                for name, (host, _) in PORTS.items():
                    print(f"{name}: 127.0.0.1:{host}")
                print("The router runs until this command is interrupted. Its changes are not kept.", flush=True)
                router.process.wait()
    except KeyboardInterrupt:
        return 130
    except LabError as exc:
        print("FAIL", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
