# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""LinuxPTP hardware timestamp monitors.

The daemon is client-only, runs free, and has CAP_SYS_TIME removed from its
capability bounding set. It can exchange PTP messages and select a master but
cannot discipline the system clock. No phc2sys or external scripts are used.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import subprocess
import time

import openros_provider as provider
from openros_network import atomic, name, number

BASE = "system/ptp"
PORT, STATUS = BASE + "/port", BASE + "/status"
RUN = Path("/run/openros-ptp")
TOOLS = "/usr/sbin:/usr/bin:/sbin:/bin"
ENV = {"PATH": TOOLS, "LC_ALL": "C"}
SINGLE = set()
SCHEMAS = {
    BASE: (provider.EDIT, "*name *#domain profile #priority1 #priority2 delay-mode transport ?disabled comment "
           "!running !status !clock-id !gm !gm-clock-id !gm-priority1 !gm-priority2 !master-clock-id "
           "!slave-port !offset !slave-port-delay !phc"),
    PORT: ("add set remove", "*ptp *interface anno-interval sync-interval delay-interval pdelay-interval comment !phc"),
    STATUS: ("", "!ptp !interface !state !delay !port-nr !as-capable !offset !phc !gm-clock-id"),
}
HINTS = {
    BASE: "Client-only PTPv2 hardware monitoring. Choose domain 0–127, ipv4, ipv6 or l2 transport and "
          "e2e or p2p delay. Add a physical port before enabling. Offsets and delays are nanoseconds. "
          "Neither the system clock nor the hardware clock is synchronized.",
    PORT: "Assign one dedicated hardware timestamp NIC per monitor. Intervals are signed base-two exponents "
          "in seconds, from -7 to 7. Disable the monitor before changing its port.",
    STATUS: "Live port data from the private linuxptp management socket. A selected master does not "
            "imply that the local clock is synchronized.",
}
DEFAULTS = {
    BASE: {"profile": "default", "priority1": 128, "priority2": 128, "delay-mode": "e2e",
           "transport": "ipv4", "disabled": True},
    PORT: {"anno-interval": "1", "sync-interval": "0", "delay-interval": "0", "pdelay-interval": "0"},
}
TRANSPORT = {"l2": "L2", "ipv4": "UDPv4", "ipv6": "UDPv6"}
INTERVALS = {"anno-interval": "logAnnounceInterval", "sync-interval": "logSyncInterval",
             "delay-interval": "logMinDelayReqInterval", "pdelay-interval": "logMinPdelayReqInterval"}


def _validate(tables):
    monitors = {r["name"]: r for r in tables[BASE]}
    if len(monitors) > 8:
        raise ValueError("Up to eight PTP monitors are supported")
    ports, devices = set(), set()
    for port in tables[PORT]:
        iface = name(port["interface"])
        if (iface in ("lo", "all", "default", "global", "unicast_master_table") or ":" in iface
                or iface in devices or port["ptp"] in ports or port["ptp"] not in monitors):
            raise ValueError("Choose one unique physical interface for each existing PTP monitor")
        for key in INTERVALS:
            if not re.fullmatch(r"(?:-?[1-7]|0)", port[key]):
                raise ValueError("PTP intervals must be log2 seconds from -7 to 7")
        ports.add(port["ptp"])
        devices.add(iface)
    for row in monitors.values():
        number(row["domain"], 0, 127)
        number(row["priority1"], 0, 255)
        number(row["priority2"], 0, 255)
        if (row["profile"] != "default" or row["transport"] not in TRANSPORT
                or row["delay-mode"] not in ("e2e", "p2p")):
            raise ValueError("Use the default profile with ipv4, ipv6 or l2 and e2e or p2p")
        if not row["disabled"] and row["name"] not in ports:
            raise ValueError("Assign a PTP port before enabling")


DB = provider.Database("ptp", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _tool(program):
    binary = shutil.which(program, path=TOOLS)
    if not binary:
        raise ValueError("Required PTP component unavailable: " + program)
    return binary


def _file(row, suffix):
    return RUN / (row[".id"][1:] + "." + suffix)


def _identity(pid):
    root = Path("/proc") / str(pid)
    start = (root / "stat").read_text().rsplit(")", 1)[1].split()[19]
    return {"pid": pid, "start": start, "exe": os.readlink(root / "exe")}


def _owner(row):
    try:
        saved = json.loads(_file(row, "owner").read_text())
        pid = saved.get("pid")
        if (type(pid) is int and pid > 1 and saved["exe"] == os.path.realpath(_tool("ptp4l"))
                and _identity(pid) == {k: saved[k] for k in ("pid", "start", "exe")}
                and os.fsencode(_file(row, "conf")) in (Path("/proc") / str(pid) / "cmdline").read_bytes().split(b"\0")):
            return saved
    except (FileNotFoundError, ProcessLookupError):
        pass
    return None


def _stop(row):
    owner = _owner(row)
    if owner:
        try:
            fd = os.pidfd_open(owner["pid"])
            try:
                if _owner(row) != owner:
                    raise ValueError("PTP monitor ownership changed")
                signal.pidfd_send_signal(fd, signal.SIGTERM)
                if not select.select([fd], [], [], 3)[0]:
                    raise ValueError("PTP monitor did not stop")
            finally:
                os.close(fd)
        except (ProcessLookupError, FileNotFoundError):
            pass
    for suffix in ("owner", "conf", "sock", "ro", "query"):
        _file(row, suffix).unlink(missing_ok=True)


def _phc(iface):
    dev = Path("/sys/class/net") / iface
    if not (dev / "device").is_dir() or (dev / "master").exists() or (dev / "phy80211").exists():
        raise ValueError("Choose a dedicated physical Ethernet interface")
    flags = int((dev / "flags").read_text().strip(), 16)
    if not flags & 1 or (dev / "type").read_text().strip() != "1":
        raise ValueError("Enable the Ethernet interface before PTP")
    proc = subprocess.run([_tool("ethtool"), "-T", iface], capture_output=True, text=True, env=ENV, timeout=3)
    match = re.search(r"(?mi)^\s*PTP Hardware Clock:\s*(\d{1,5})\s*$", proc.stdout)
    if (proc.returncode or not match or "hardware-transmit" not in proc.stdout or "hardware-receive" not in proc.stdout
            or "hardware-raw-clock" not in proc.stdout):
        raise ValueError("This interface does not advertise hardware PTP timestamp support")
    clock = "ptp" + match[1]
    if not (Path("/dev") / clock).is_char_device():
        raise ValueError("Hardware clock device unavailable")
    return clock


def _config(row, port):
    # Interface names are supplied to -i, never interpreted as config headers.
    values = {"time_stamping": "hardware", "free_running": 1, "domainNumber": row["domain"],
              "priority1": row["priority1"], "priority2": row["priority2"],
              "network_transport": TRANSPORT[row["transport"]], "delay_mechanism": row["delay-mode"].upper(),
              "uds_address": _file(row, "sock"), "uds_ro_address": _file(row, "ro"),
              "uds_file_mode": "0600", "uds_ro_file_mode": "0600", "use_syslog": 0,
              **{option: port[key] for key, option in INTERVALS.items()}}
    return "[global]\n" + "".join(f"{key} {value}\n" for key, value in values.items())


def _query(row):
    # Only GET messages on this instance's private, read-only Unix socket.
    endpoint, client = _file(row, "ro"), _file(row, "query")
    args = [_tool("pmc"), "-u", "-b", "0", "-d", str(row["domain"]), "-s", str(endpoint), "-i", str(client),
            "GET DEFAULT_DATA_SET", "GET PARENT_DATA_SET", "GET CURRENT_DATA_SET", "GET PORT_DATA_SET",
            "GET TIME_STATUS_NP", "GET PORT_DATA_SET_NP"]
    client.unlink(missing_ok=True)
    try:
        reply = subprocess.run(args, capture_output=True, text=True, timeout=2, env=ENV)
    finally:
        client.unlink(missing_ok=True)
    if reply.returncode or len(reply.stdout) > 65536:
        return {}
    values = {}
    for line in reply.stdout.splitlines():
        match = re.fullmatch(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z0-9_.:+-]{1,80})\s*", line)
        if match:
            values[match[1]] = match[2]
    result = {}
    for source, target in (("clockIdentity", "clock-id"), ("grandmasterIdentity", "gm-clock-id"),
                           ("grandmasterPriority1", "gm-priority1"), ("grandmasterPriority2", "gm-priority2"),
                           ("parentPortIdentity", "master-clock-id"), ("portState", "state"),
                           ("offsetFromMaster", "offset"), ("master_offset", "offset"), ("meanPathDelay", "delay")):
        if source in values:
            result[target] = values[source]
    if row["delay-mode"] == "p2p" and "peerMeanPathDelay" in values:
        result["delay"] = values["peerMeanPathDelay"]
    if values.get("asCapable") in ("1", "0", "true", "false"):
        result["as-capable"] = values["asCapable"] in ("1", "true")
    if "portIdentity" in values and values["portIdentity"].rsplit("-", 1)[-1].isdecimal():
        result["port-nr"] = int(values["portIdentity"].rsplit("-", 1)[-1])
    if "master-clock-id" in result:
        result["master-clock-id"] = result["master-clock-id"].rsplit("-", 1)[0]
    return result


def _start(row, port, tables):
    if _owner(row):
        return
    iface = port["interface"]
    clock = _phc(iface)
    for other in tables[BASE]:
        if other[".id"] != row[".id"] and (_owner(other) or {}).get("phc") == clock:
            raise ValueError("This PTP hardware clock is already being monitored")
    # Avoid changing timestamp filters used by a different ptp4l service.
    managed = {owner["pid"] for entry in tables[BASE] if (owner := _owner(entry))}
    for entry in Path("/proc").glob("[0-9]*"):
        try:
            if int(entry.name) not in managed and (entry / "comm").read_text().strip() == "ptp4l":
                raise ValueError("An unmanaged ptp4l instance is already active")
        except (FileNotFoundError, ProcessLookupError):
            pass
    RUN.mkdir(parents=True, mode=0o700, exist_ok=True)
    _stop(row)
    config = _file(row, "conf")
    atomic(config, _config(row, port))
    args = [_tool("setpriv"), "--bounding-set=-sys_time", "--no-new-privs", _tool("ptp4l"),
            "-s", "-H", "-q", "-f", str(config), "-i", iface]
    proc = subprocess.Popen(args, env=ENV, start_new_session=True, close_fds=True, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        end = time.monotonic() + 4
        while proc.poll() is None and time.monotonic() < end:
            if _file(row, "ro").is_socket() and _query(row).get("clock-id"):
                identity = _identity(proc.pid)
                if identity["exe"] == os.path.realpath(_tool("ptp4l")):
                    atomic(_file(row, "owner"), json.dumps({**identity, "phc": clock}))
                    return
            time.sleep(0.1)
        raise ValueError("PTP startup failed. Check hardware timestamping, network transport and linuxptp support.")
    except Exception:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        _stop(row)
        raise


def _jobs(tables):
    ports = {r["ptp"]: r for r in tables[PORT]}
    return {row[".id"]: (row, ports[row["name"]]) for row in tables[BASE] if not row["disabled"]}


def _apply(tables, previous):
    before, after = _jobs(previous), _jobs(tables)
    if any(before[key] != after[key] for key in before.keys() & after.keys()):
        raise ValueError("Disable the PTP monitor before changing its configuration or port")
    for key in before.keys() - after.keys():
        _stop(before[key][0])
    for key in after.keys() - before.keys():
        _start(*after[key], tables)


def read(path):
    if path not in SCHEMAS:
        raise ValueError("Unknown PTP menu")
    with provider.locked("ptp"):
        tables = DB.load()
        ports = {r["ptp"]: r for r in tables[PORT]}
        status = []
        for monitor in tables[BASE]:
            owner = _owner(monitor)
            port = ports.get(monitor["name"])
            live = {}
            if owner and path != PORT:
                try:
                    live = _query(monitor)
                except (OSError, ValueError, subprocess.SubprocessError):
                    pass
            state = ("disabled" if monitor["disabled"] else "stopped" if not owner
                     else live.get("state", "monitoring"))
            phc = owner["phc"] if owner else ""
            monitor.update(status=state, running=bool(owner), gm=False, phc=phc)
            monitor.update({k: v for k, v in live.items() if k not in ("state", "delay", "port-nr", "as-capable")})
            if "delay" in live:
                monitor["slave-port-delay"] = live["delay"]
            if port:
                port["phc"] = phc
                if state in ("SLAVE", "CLIENT", "UNCALIBRATED"):
                    monitor["slave-port"] = port["interface"]
                status.append({".id": port[".id"], "ptp": monitor["name"], "interface": port["interface"],
                               "state": state, "phc": phc, **{k: v for k, v in live.items()
                               if k in ("port-nr", "delay", "offset", "gm-clock-id", "as-capable")}})
        return status if path == STATUS else tables[path]


def change(path, verb, attrs):
    if path not in DEFAULTS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported PTP action")
    return DB.change(path, verb, attrs, apply=_apply)


def boot():
    if not DB.path.is_file():
        return
    with provider.locked("ptp"):
        tables = DB.load()
        failed = []
        for row, port in _jobs(tables).values():
            try:
                _start(row, port, tables)
            except (OSError, ValueError, subprocess.SubprocessError):
                failed.append(row["name"])
        if failed:
            raise ValueError("Unable to start PTP monitors: " + ", ".join(failed))
