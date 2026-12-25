#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Verify the real encrypted Terminal and Safe Mode endpoints in a private VM."""
import argparse
import os
from pathlib import Path
import select
import subprocess
import sys
import time

from test_iso import boot, CheckFailed, default_iso, passed, refused
from test_management_iso import upload

GUEST = r'''
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import time
import traceback
from wb_client2 import Client, m2_serialize
sys.path.insert(0, "/usr/local/bin")
from openros_winbox_codec import M2

U, RAW, S, B, US = 0x08000000, 0x30000000, 0x20000000, 0, 0x88000000
ID, ERR, SEQ = 0xfe0001, 0xff0008, 0xff0006
OPEN, END, DATA, SIZE = 0xa0065, 0xa0066, 0xa0067, 0xa0068
TAKE, COMMIT = 0x80003, 0x80005
MARKER = Path("/rw/.safe-mode")
pw = secrets.token_urlsafe(24)
subprocess.run(["openros","password","--stdin"], input=pw + "\n", text=True,
               check=True, capture_output=True, timeout=45)


class Session:
    def __init__(self):
        self.c = Client("127.0.0.1", 8291, "admin", pw)
        self.c.s.settimeout(35)
        assert self.c.handshake()
        self.seq = 0
        self.offset = {}

    def receive(self):
        return M2.parse(self.c.decrypt(self.c.read_frame()))

    def send(self, path, cmd, *fields, target=1, reply=True, error=False):
        self.seq += 1
        frame = [(US, 0xff0001, path), (US, 0xff0002, [0, target]), (U, 0xff0007, cmd), *fields]
        if reply:
            frame += [(B,0xff0005,True), (U,SEQ,self.seq)]
        self.c.s.sendall(self.c.encrypt(m2_serialize(frame)))
        if reply:
            result = self.receive()
            assert result.get(SEQ) == self.seq and result.has(ERR) == error
            return result

    def output(self, handle):
        event = self.receive()
        assert event.get(ID) == handle and event.get(0xff0007) == DATA
        assert event.get(0xff0001) == [0,self.offset[handle][0]] and event.get(0xff0002) == [76]
        assert event.get(3) == self.offset[handle][1]
        data = event.one(RAW, 2)
        self.offset[handle][1] += len(data)
        return re.sub(rb"\x1b\[[0-9;]*m", b"", data)  # without the colours

    def open(self, target=30):
        handle = self.send([76], OPEN, (U,5,81),(U,6,23),(U,8,0),target=target).one(U,ID)
        self.offset[handle] = [target,0]
        assert b"OpenROS" in self.output(handle)
        return handle

    def type(self, handle, data):
        channel, offset = self.offset[handle]
        self.send([76], DATA, (U,ID,handle), (RAW,2,data), (U,3,offset),target=channel,reply=False)
        return self.output(handle)


def hostname():
    return socket.gethostname()


def wait_restore(name):
    for _ in range(150):
        if not MARKER.exists() and hostname() == name:
            return
        time.sleep(.1)
    raise AssertionError("rollback incomplete")


def run():
    a, b = Session(), Session()
    a.send([76], OPEN, (U,8,2),target=33,error=True)
    one, two = a.open(), a.open(31)
    assert one != two
    b.send([76], DATA, (U,ID,one),(RAW,2,b"ignored"),target=30,error=True)
    a.send([76], SIZE,(U,ID,one),(U,5,100),(U,6,41),target=30,reply=False)
    a.send([76], DATA,(U,ID,one),(U,3,a.offset[one][1]),target=30,reply=False)
    assert b"ether1" in a.type(one, b"/interface print\r")
    assert b"/ip/address> " in a.type(one, b"/ip address\r")
    assert b"10.0.2.15" in a.type(one, b"print\r")
    assert b"10.0.2.15" in a.type(one, b"\x1b[A\r")
    assert b"/ip/address> " not in a.type(two, b"/system identity print\r")
    print("PASS terminal-routing-and-history")
    # A menu of the command engine: names cut short, Tab, F1 and the editor of the edit command.
    assert b"failure:" not in a.type(two, b"/ip po add na=term-lab ran=10.9.0.1-10.9.0.9 comm=first\r")
    assert b"10.9.0.1-10.9.0.9" in a.type(two, b"/ip pool pr\t\r")
    assert b"/ip/pool> " in a.type(two, b"/ip po\r")
    assert b"remove     reset" in a.type(two, b"re\t")
    assert b"add -- " in a.type(two, b"\x03\x1bOP")
    assert b"term-lab" in a.type(two, b"set \t")
    assert b"name=" in a.type(two, b"\x03add na\t")
    assert b"] > " in a.type(two, b"\x03/\r")
    assert b"\x1b[?1049h" in a.type(two, b"/ip pool edit term-lab comment\r")
    assert b"\x1b[?1049l" in a.type(two, b"X\r\x0f")
    assert b"X\r\nfirst" in a.type(two, b":put [/ip pool get term-lab comment]\r")
    a.type(two, b"/ip pool ed term-lab ranges\r")
    assert b"value of range" in a.type(two, b"\x0bnot-a-range\x0f")
    a.type(two, b"/ip pool edit term-lab comment\r")
    assert b"failure:" not in a.type(two, b"dropped\x03")
    assert b"X\r\nfirst\r\n10.9.0.1-10.9.0.9" in a.type(
        two, b":put [/ip pool get term-lab comment]; :put [/ip pool get term-lab ranges]\r")
    assert b"failure:" in a.type(two, b"/ip pool edit term-lab\r")
    assert b"Total" in a.type(two, b"/ip pool print count-only group-by=comment\r")
    assert b"failure:" not in a.type(two, b"/ip pool reset term-lab ranges=10.9.0.5\r")
    assert b"pool" in a.type(two, b":put [/ip pool get [find ranges=10.9.0.5] name]\r")
    assert b"failure:" not in a.type(two, b"/ip pool remove [find ranges=10.9.0.5]\r")
    print("PASS terminal-engine-completion-help-edit")
    assert b"... " in a.type(two, b":for i from=1 to=3 do={\r")
    assert b"1\r\n2\r\n3\r\n" in a.type(two,b":put $i\r}\r")
    said = a.type(two, b"!touch /tmp/terminal-blocked\r")
    assert b"bad command name" in said or b"expected" in said or b"failure:" in said, said[-200:]
    assert not Path("/tmp/terminal-blocked").exists()
    # A restart waits for a yes.
    said = a.type(two, b"/system reboot\r")
    assert b"[y/N]" in said, said[-200:]
    assert b"] > " in a.type(two, b"n\r")
    print("PASS terminal-scripting-and-shell-denial")
    old = hostname()
    assert b"<SAFE>" in a.type(one,b"\x18")
    assert b"] > " in a.output(two)  # The mark is in the window that has it.
    assert b"failure:" not in a.type(one,b"/system identity set name=staged\r")
    assert hostname() == "staged"
    assert b"failure:" in a.type(one,b"/file add name=forbidden.txt\r")
    b.send([17],TAKE,error=True)
    b.send([24,1],0xfe000e,(S,12,"other"))  # Other sessions go on, and what they change goes back too.
    assert hostname() == "other"
    assert b"undone" in a.type(one,b"\x04")
    assert a.receive().get(0xff0007) == END
    assert b"] > " in a.output(two)
    wait_restore(old)
    print("PASS terminal-control-x-control-d-owner")
    assert b"<SAFE>" in a.type(two,b"\x1bOS")
    a.type(two,b"/system identity set name=kept\r")
    assert b"saved" in a.type(two,b"\x18") and hostname() == "kept"
    lease = a.send([17],TAKE).one(U,ID)
    assert b"] > " in a.output(two)  # The mark is in the window that has it.
    a.send([24,1],0xfe000e,(S,12,"frombutton"))
    a.send([17],COMMIT,(U,ID,lease+1),error=True)
    assert MARKER.exists()
    a.send([17],COMMIT,(U,ID,lease))
    assert b"[admin@frombutton] > " in a.output(two)
    a.send([76],END,(U,ID,two),target=31,reply=False)
    assert hostname() == "frombutton" and not MARKER.exists()
    print("PASS terminal-f4-and-toolbar-commit")
    a.send([17],TAKE)
    a.send([24,1],0xfe000e,(S,12,"lostsession"))
    a.send([20,0],0xfe0005,(S,0x10006,"lostbr"),(U,0x10001,12))
    assert hostname() == "lostsession" and Path("/sys/class/net/lostbr").exists()
    a.c.s.close()
    wait_restore("frombutton")
    assert not Path("/sys/class/net/lostbr").exists()
    b.c.s.close()
    print("PASS toolbar-disconnect-restored-identity-and-bridge")


try:
    run()
except Exception as exc:
    print("FAIL", type(exc).__name__, [entry.lineno for entry in traceback.extract_tb(exc.__traceback__)], ascii(exc.args)[:400])
'''


def typed(guest, keys, want, timeout=40):
    """Type raw keys at the local console and read until the wanted text has come."""
    guest.process.stdin.write(keys)
    guest.process.stdin.flush()
    deadline, seen = time.monotonic() + timeout, bytearray()
    while want not in seen:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([guest.process.stdout], [], [], remaining)[0]:
            raise CheckFailed("the console did not answer a key")
        chunk = os.read(guest.process.stdout.fileno(), 16384)
        if not chunk:
            raise CheckFailed("lost the QEMU serial console")
        seen.extend(chunk)
    return bytes(seen)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=default_iso())
    parser.add_argument("--uefi", action="store_true")
    args = parser.parse_args()
    client = Path(__file__).resolve().parents[2] / "wb_client2.py"
    try:
        with boot(args.iso.resolve(), args.uefi) as guest:
            guest.cli("system identity set name=base")
            for command in ("safe-mode take", "/system identity set name=localtest", "safe-mode rollback"):
                guest.send(command)
                output = guest.prompt("console Safe Mode")
                if "Safe Mode error" in output or refused(output):
                    raise CheckFailed("console Safe Mode failed")
            guest.check("original console identity", "hostname", pattern="^base$")
            passed("Local console Safe Mode rollback")
            # Keys at the local console: Tab completes, F1 helps, Ctrl-C drops the line, edit opens the editor.
            typed(guest, b"/sys ident pr\t", b"/sys ident print ")
            if b"name: base" not in typed(guest, b"\n", b"openros> "):
                raise CheckFailed("a completed line did not run")
            typed(guest, b"/ip pool re\t", b"remove     reset")
            typed(guest, b"\x03", b"\r\nopenros> ")
            typed(guest, b"/system identity \x1bOP", b"set -- ")
            typed(guest, b"\x03", b"\r\nopenros> ")
            typed(guest, b"/system identity edit name\n", b"\x1b[?1049h")
            typed(guest, b"\x0bkeyed\x0f", b"openros> ")
            guest.check("identity from the editor", "hostname", pattern="^keyed$")
            typed(guest, b"/system identity edit name\n", b"\x1b[?1049h")
            typed(guest, b"dropped\x03", b"openros> ")
            guest.check("identity the editor left", "hostname", pattern="^keyed$")
            guest.cli("system identity set name=base")
            passed("Local console keys")
            upload(guest, "wb_client2.py", client.read_bytes())
            upload(guest, "terminal_test.py", GUEST.encode())
            result = guest.check("terminal", "python3 -B /run/terminal_test.py", timeout=200)
            for label in ("terminal-routing-and-history", "terminal-engine-completion-help-edit",
                          "terminal-scripting-and-shell-denial",
                          "terminal-control-x-control-d-owner", "terminal-f4-and-toolbar-commit",
                          "toolbar-disconnect-restored-identity-and-bridge"):
                if "PASS " + label not in result.splitlines():
                    cause = next((x for x in result.splitlines() if x.startswith("FAIL ")), "incomplete")
                    raise CheckFailed(label + " " + cause)
                passed(label)
    except (OSError, CheckFailed, subprocess.CalledProcessError) as exc:
        sys.exit(f"FAIL {exc}")


if __name__ == "__main__":
    main()
