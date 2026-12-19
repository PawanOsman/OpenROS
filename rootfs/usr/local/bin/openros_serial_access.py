# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Serial service over a designated WireGuard peer or authenticated SSH subsystem."""
from contextlib import contextmanager, suppress
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import select
import socket
import stat
import sys
import time

import openros_hardware as hardware
import openros_network as net
import openros_provider as provider
import openros_storage as storage

REMOTE = "port/remote-access"
SPECIAL = "special-login"
FIELDS = " *port ?disabled !active !busy !status !device-id !rx-bytes !tx-bytes"
SCHEMAS = {
    REMOTE: (provider.EDIT, FIELDS + " #channel *local-address #ip-port protocol log-file *interface "
             "*allowed-addresses *peer-public-key !remote-address !remote-port !logging-active !inactive comment"),
    SPECIAL: (provider.EDIT, "*user" + FIELDS),
}
HINTS = {
    REMOTE: "Use an unused USB serial adapter and one WireGuard peer. Enter the interface address, peer public key and a single allowed /32. Logging records times and byte counts only.",
    SPECIAL: "Map the existing root administrator to a USB serial adapter. Request the openros-serial SSH subsystem with key authentication. No login or password is created.",
}
DEFAULTS = {REMOTE: {"disabled": True, "protocol": "rfc2217", "channel": 0, "ip-port": 9999},
            SPECIAL: {"disabled": True}}
RUN = Path("/run/openros-serial-access")


def _validate(tables):
    ports, endpoints, users = set(), set(), set()
    for path, rows in tables.items():
        if len(rows) > 16:
            raise ValueError("Too many serial mappings")
        for row in rows:
            dev = row["port"]
            if not re.fullmatch(r"[a-f0-9]{64}", row.get("usb-id", "")):
                raise ValueError("Invalid adapter binding")
            if not re.fullmatch(r"tty(?:ACM|USB)[0-9]{1,3}", dev):
                raise ValueError("Select ttyACM or ttyUSB")
            if path == REMOTE:
                local = ipaddress.IPv4Address(row["local-address"])
                remote = ipaddress.IPv4Network(row["allowed-addresses"])
                if remote.prefixlen != 32 or remote.network_address == local:
                    raise ValueError("Choose one different IPv4 peer address")
                for addr in (local, remote.network_address):
                    if not any(addr in ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
                        raise ValueError("Use private WireGuard addresses")
                if row["protocol"] not in ("raw", "rfc2217") or row["channel"]:
                    raise ValueError("Use raw or rfc2217 on channel zero")
                if not re.fullmatch(r"[A-Za-z0-9+/]{43}=", row["peer-public-key"]):
                    raise ValueError("Select a configured WireGuard public key")
                net.name(row["interface"])
                if row.get("log-file"):
                    provider.label(row["log-file"])
                ep = (local, net.number(row["ip-port"], 1024, 65535))
                if not row["disabled"]:
                    if ep in endpoints:
                        raise ValueError("Duplicated listener")
                    endpoints.add(ep)
            else:
                if row["user"] != "root" or row["user"] in users:
                    raise ValueError("Select the existing root administrator once")
                users.add(row["user"])
            if not row["disabled"]:
                if dev in ports:
                    raise ValueError("A serial port can have only one enabled mapping")
                ports.add(dev)


STORED = {path: (ops, spec + " *usb-id") for path, (ops, spec) in SCHEMAS.items()}
DB = provider.Database("serial-access", STORED, DEFAULTS, set(), _validate)
validate_settings = DB.validate_settings


def check_detach(devices, *, address=None, public=None, allowed=()):
    for row in DB.read(REMOTE):
        if row["disabled"] or row["interface"] not in devices:
            continue
        if address is not None and row["local-address"]!=address:
            continue
        if public is not None and (row["peer-public-key"]!=public or
                str(ipaddress.IPv4Network(row["allowed-addresses"])) in allowed):
            continue
        raise ValueError("Disable the remote serial mapping before changing this WireGuard binding")


def _identity(row):
    name = row["port"]
    device = Path("/dev") / name
    info = device.lstat()
    link = Path("/sys/class/tty") / name
    if not stat.S_ISCHR(info.st_mode) or link.joinpath("dev").read_text().strip() != (
            f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"):
        raise ValueError("Serial device changed")
    physical = link.resolve(strict=True)
    for parent in physical.parents:
        if (parent / "idVendor").exists() and (parent / "idProduct").exists():
            ids = [hardware._text(parent / k) for k in ("idVendor", "idProduct", "serial")]
            if not all(ids):
                raise ValueError("Use an identifiable USB adapter with a serial number")
            ids.append(str(physical.relative_to(parent)))
            return hashlib.sha256(json.dumps(ids).encode()).hexdigest()
    raise ValueError("No physical USB adapter")


def _peer(row):
    dev = row["interface"]
    peers = net.command("wg", "show", dev, "allowed-ips").splitlines()
    required = str(ipaddress.IPv4Network(row["allowed-addresses"]))
    for line in peers:
        name, _, allowed = line.partition("\t")
        if name == row["peer-public-key"] and required in re.split(r"[,\s]+", allowed):
            break
    else:
        raise ValueError("The named WireGuard peer must own the exact allowed /32")
    links = json.loads(net.command("ip", "-j", "-4", "address", "show", "dev", dev))
    if not any(a.get("local") == row["local-address"] for iface in links if "UP" in iface.get("flags", [])
               for a in iface.get("addr_info", [])):
        raise ValueError("WireGuard listener address is unavailable")


def _listener(row):
    _peer(row)
    sock = socket.socket()
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, row["interface"].encode()+b"\0")
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((row["local-address"], row["ip-port"]))
        sock.listen(1)
        sock.settimeout(1)
        return sock
    except Exception:
        sock.close()
        raise


def _state(row, status=None, **info):
    RUN.mkdir(mode=0o700, exist_ok=True)
    file = RUN / row[".id"][1:]
    signature = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
    if status is not None:
        storage._write(file, json.dumps({"signature": signature, "stamp": time.monotonic(),
                                        "status": status, **info}).encode())
        return
    try:
        data = json.loads(storage._read(file, 4096))
        if data.pop("signature") == signature and time.monotonic() - data.pop("stamp") <= 5:
            return data
    except (OSError, ValueError, KeyError):
        pass
    return {}


def _active(path, row):
    return not row["disabled"] and row in DB.load()[path] and row["usb-id"] == _identity(row)


@contextmanager
def _port(row):
    import serial
    dev = row["port"]
    with provider.locked("serial-" + dev, wait=False):
        if dev in hardware._busy() or _identity(row) != row["usb-id"]:
            raise ValueError("Serial adapter is in use or was replaced")
        file = Path("/dev") / dev
        mode = hardware._serial(file)
        if not mode["baud-rate"]:
            raise ValueError("Unsupported serial baud rate")
        with serial.Serial(str(file), baudrate=mode["baud-rate"], bytesize=mode["data-bits"],
                           parity=mode["parity"][0].upper(), stopbits=mode["stop-bits"],
                           rtscts=mode["flow-control"] == "hardware", xonxoff=mode["flow-control"] == "software",
                           timeout=0, write_timeout=2, exclusive=True) as adapter:
            if os.fstat(adapter.fileno()).st_rdev != file.lstat().st_rdev or _identity(row) != row["usb-id"]:
                raise ValueError("Serial adapter changed")
            yield adapter


class _Writer:
    def __init__(self, link):
        self.link = link

    def write(self, data):
        if self.link:
            self.link.sendall(data)
        else:
            view = memoryview(data)
            while view:
                if not select.select([], [1], [], 2)[1]:
                    raise TimeoutError
                n = os.write(1, view)
                if not n:
                    raise EOFError
                view = view[n:]


def _session(path, row, link=None):
    from serial.rfc2217 import PortManager
    if not _active(path, row):
        raise ValueError("Inactive mapping")
    status = {"rx-bytes": 0, "tx-bytes": 0}
    if link:
        remote, port = link.getpeername()
        status.update({"remote-address": remote, "remote-port": port})
        link.settimeout(2)
    with _port(row) as adapter:
        writer = _Writer(link)
        manager = PortManager(adapter, writer) if row.get("protocol") == "rfc2217" else None
        reader = link or 0
        check = 0
        activity = time.monotonic()
        try:
            while time.monotonic() - activity < 900:
                if time.monotonic() >= check:
                    if not _active(path, row):
                        return
                    if link:
                        _peer(row)
                    if manager:
                        manager.check_modem_lines()
                    _state(row, "connected", **status)
                    check = time.monotonic() + 1
                ready = select.select([reader, adapter], [], [], 0.5)[0]
                if reader in ready:
                    received = link.recv(4096) if link else os.read(0, 4096)
                    if not received:
                        return
                    data = b"".join(manager.filter(received)) if manager else received
                    if data:
                        status["tx-bytes"] += adapter.write(data)
                    activity = time.monotonic()
                if adapter in ready:
                    data = adapter.read(4096)
                    if not data:
                        return
                    writer.write(b"".join(manager.escape(data)) if manager else data)
                    status["rx-bytes"] += len(data)
                    activity = time.monotonic()
        finally:
            _state(row, "closed", **status)
            if row.get("log-file"):
                log = RUN / ("log-" + row["log-file"])
                with provider.locked("serial-audit"):
                    previous = storage._read(log, 65536) if log.exists() else b""
                    line = json.dumps({"closed": int(time.time()), "port": row["port"], **status}).encode()
                    storage._write(log, b"\n".join([*previous.splitlines()[-99:], line]) + b"\n")


def _worker(key):
    while True:
        row = next((r for r in DB.load()[REMOTE] if r[".id"] == key and not r["disabled"]), None)
        if not row:
            return
        try:
            if not _active(REMOTE, row):
                raise ValueError
            with _listener(row) as sock:
                while _active(REMOTE, row):
                    _state(row, "listening")
                    try:
                        client, addr = sock.accept()
                    except socket.timeout:
                        continue
                    with client:
                        if ipaddress.IPv4Address(addr[0]) in ipaddress.IPv4Network(row["allowed-addresses"]):
                            _peer(row)
                            _session(REMOTE, row, client)
        except Exception:
            _state(row, "adapter or peer unavailable")
            time.sleep(2)


def boot():
    if any(not r["disabled"] for r in DB.load()[REMOTE]):
        provider.worker(__file__, "serial-access")


def _supervise():
    import threading
    children = {}
    while True:
        with provider.locked(DB.name):
            live = {r[".id"] for r in DB.load()[REMOTE] if not r["disabled"]}
        children = {key: t for key,t in children.items() if t.is_alive()}
        for key in live - children.keys():
            thread = threading.Thread(target=_worker, args=(key,), daemon=True)
            thread.start()
            children[key] = thread
        time.sleep(1)


def read(path):
    result = []
    for raw in DB.read(path):
        info = _state(raw)
        row = {k: v for k, v in raw.items() if k != "usb-id"}
        state = info.get("status", "waiting")
        if raw["disabled"]:
            state = "disabled"
        elif path == SPECIAL and state != "connected":
            try:
                state = "ready" if _active(path, raw) else "adapter mismatch"
            except (OSError, ValueError):
                state = "adapter unavailable"
        running = state in ("ready", "listening", "connected")
        row.update({**info, "active": running, "busy": state == "connected", "status": state,
                    "device-id": raw.get("usb-id", "")})
        if path == REMOTE:
            row.update({"logging-active": bool(raw.get("log-file")) and running, "inactive": not running})
        result.append(row)
    return result


def change(path, verb, attrs):
    if "usb-id" in attrs:
        raise ValueError("USB identity is assigned automatically")
    def pin(_, values):
        if "port" in values:
            if not re.fullmatch(r"tty(?:ACM|USB)[0-9]{1,3}", values["port"]):
                raise ValueError("Invalid port")
            values["usb-id"] = _identity(values)
    def apply(new, old):
        previous = {r[".id"]: r for r in old[path]}
        for item in new[path]:
            if item["disabled"] or previous.get(item[".id"]) == item:
                continue
            if item[".id"] in previous and not previous[item[".id"]]["disabled"]:
                raise ValueError("Disable this serial mapping before changing it")
            if item["usb-id"] != _identity(item) or item["port"] in hardware._busy():
                raise ValueError("Adapter is unavailable or busy")
            if path == REMOTE:
                with _listener(item):
                    pass
    result = DB.change(path, verb, attrs, prepare=pin, apply=apply)
    result.pop("usb-id", None)
    boot()
    return result


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        _supervise()
    elif sys.argv[1:] == ["--subsystem"] and os.getenv("SSH_CONNECTION") and os.getuid() == 0:
        user = pwd.getpwuid(os.getuid()).pw_name
        matches = [r for r in DB.read(SPECIAL) if not r["disabled"] and r["user"] == user]
        if len(matches) != 1:
            raise SystemExit("No serial mapping enabled")
        _session(SPECIAL, matches[0])
    else:
        raise SystemExit("Expected an authenticated SSH subsystem")
