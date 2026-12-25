# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Optional periodic DHCPv4 lease snapshots, independent of configuration backups."""
import fcntl
import hashlib
import ipaddress as ip
import json
from pathlib import Path
import re
import subprocess
import sys
import syslog
import time

import openros_dhcp as dhcp
import openros_network as net
import openros_storage as storage

SNAPSHOT = storage.RW / ".dhcp-leases-v4"
LOCK = Path("/run/openros-lease-store.lock")
STATUS = Path("/run/openros-lease-store.json")
KEY = "store-leases-disk"
LIMIT = 2 << 20
# How often leases are kept while nobody chose a time. Without a data disk there is nowhere to keep them.
DEFAULT = "5m"


def _period(value):
    if value in ("never", "no", "0", "0s"):
        return 0
    return net.number(dhcp.interval(value), 60, 86400)


def _chosen(config):
    return config.get("dhcp-config", {}).get(KEY) or (DEFAULT if storage.status()["persistent"] else "never")


def _seconds(config):
    return _period(_chosen(config)) if config.get("servers") or config.get("dhcp-config") else 0


def settings(c, args, kv):
    if args in ([], ["print"]) and not kv:
        value = _chosen(c)
        result = {KEY: value, "last-stored": "", "status": "disabled"}
        if _period(value):
            result["status"] = "waiting" if storage.status()["persistent"] else "no data disk"
            if STATUS.is_file():
                result.update(json.loads(STATUS.read_text()))
        return result, False
    if args != ["set"] or set(kv) != {KEY}:
        raise ValueError("Expected store-leases-disk=never or an interval from 1m to 1d")
    period = _period(kv[KEY])
    if period and not storage.status()["persistent"]:
        raise ValueError("Lease storage requires a persistent OpenROS data disk")
    c["dhcp-config"] = {KEY: kv[KEY] if period else "never"}
    return dict(c["dhcp-config"]), True


def _scope(c):
    # An old lease is invalid after changing an address range, moving a
    # server or replacing reservations. Do not include subscriber names.
    data = [c["pools"], c["addresses"], c["servers"], c["leases"], c.get("dhcp-matchers", {})]
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def restore(c):
    if not _seconds(c) or dhcp.LEASES.exists() or not storage.status()["persistent"]:
        return
    try:
        scope, data = storage._read(SNAPSHOT, LIMIT + 65).split(b"\n", 1)
        if scope != _scope(c).encode():
            return
        now = int(time.time())
        valid = []
        for line in data.decode("ascii").splitlines():
            expiry, hardware, address, host, client = line.split()
            end = net.number(expiry, 0, (1 << 63) - 1)
            if (end and end <= now) or not dhcp.origin(c, ip.IPv4Address(address), live=True):
                continue
            if host != "*" and not re.fullmatch(r"[\w.-]{1,255}", host):
                host = "*"
            if client != "*":
                client = dhcp.client_id(client)
            valid.append(f"{end} {dhcp.mac(hardware)} {address} {host} {client}\n")
        if valid:
            net.atomic(dhcp.LEASES, "".join(valid))
    except FileNotFoundError:
        pass
    except (OSError, ValueError, UnicodeError):
        syslog.syslog(syslog.LOG_WARNING, "Discarding unreadable DHCP lease snapshot")


def configure(c):
    if not _seconds(c) or not storage.status()["persistent"]:
        return
    with LOCK.open("a") as fd:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
    subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--store"],
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True, close_fds=True,
                     env={"PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"})


def _capture(c):
    if not dhcp.LEASES.is_file():
        return
    raw = storage._read(dhcp.LEASES, LIMIT)
    if raw and not raw.endswith(b"\n"):
        return
    value = _scope(c).encode() + b"\n" + raw
    try:
        previous = storage._read(SNAPSHOT, LIMIT + 65)
    except (ValueError, FileNotFoundError):
        previous = None
    if previous != value:
        storage._write(SNAPSHOT, value)
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(SNAPSHOT.stat().st_mtime))
    net.atomic(STATUS, json.dumps({"status": "stored", "last-stored": stamp}))


def _store():
    with LOCK.open("a") as fd:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        last = 0
        while True:
            # Wait for the writer to commit network.json before consuming it.
            with Path("/run/openros-network.lock").open("a") as state:
                fcntl.flock(state, fcntl.LOCK_SH)
                c = net.load()
                period = _seconds(c)
                if not period or not storage.status()["persistent"]:
                    STATUS.unlink(missing_ok=True)
                    if not period and storage.status()["persistent"]:
                        SNAPSHOT.unlink(missing_ok=True)
                    return
                if not last or time.monotonic() - last >= period:
                    try:
                        _capture(c)
                    except (ValueError, OSError):
                        net.atomic(STATUS, json.dumps({"status": "storage error"}))
                    last = time.monotonic()
            time.sleep(5)


if __name__ == "__main__" and sys.argv[1:] == ["--store"]:
    _store()
