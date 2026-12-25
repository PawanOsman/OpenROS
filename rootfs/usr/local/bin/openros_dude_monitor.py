# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Checks of the services of Dude devices, and the notifications their changes send."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import ipaddress as ip
import json
from pathlib import Path
import random
import re
import socket
import struct
import subprocess
import sys
import syslog
from tempfile import TemporaryDirectory
import time

import openros_extras as extras
from openros_observer_netwatch import duration
import openros_packages as packages
import openros_provider as provider
import openros_script as script
import openros_storage as storage

DEVICE, PROBES, SERVICES = "dude/devices/device", "dude/probes", "dude/services"
NOTIFY, SERVER, PROFILES = "dude/notifications", "dude/server-config", "dude/snmp-profiles"
MAPS, PASSIVE = "dude/network-maps/network-map", "dude/network-maps/discoveries"
RAM = Path("/run/openros-dude-monitor.json")
PATH = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}
UPTIME_OID = "1.3.6.1.2.1.1.3.0"

# Properties the monitor adds to the tables of openros_dude and openros_dude_catalog.
PROBE = ("type #packet-size #ttl #retry-count #retry-interval #probability #port ?connect-only send receive send-2 receive-2 "
         "send-3 receive-3 dns-name allowed-addresses snmp-profile oid oid-type compare-method compare-value logic-type probes")
POLL = "#probe-interval #probe-timeout #probe-down-count ?use-notifications notifications"
SERVICE = "*device *probe #port " + POLL + " ?disabled comment"
SEEN = "!problem-description !probes-down !time-last-up !time-last-down"
ALERT = ("*name type ?disabled subject text syslog-server #syslog-port log-prefix members comment")
TYPES = ("local", "icmp", "random", "tcp", "dns", "snmp", "udp", "logic")
KINDS = ("email", "syslog", "group", "log")
LIMITS = {"packet-size": (28, 65535), "ttl": (1, 255), "retry-count": (1, 100), "retry-interval": (10, 10000), "probability": (0, 100),
          "port": (1, 65535), "syslog-port": (1, 65535), "probe-interval": (1, 86400), "probe-timeout": (1, 60), "probe-down-count": (1, 100)}
OID_TYPES = ("integer", "octet-string", "object-id", "ip-address", "counter", "gauge", "timeticks", "opaque", "counter64", "unsigned-integer")
COMPARE = ("equal", "not-equal", "less", "less-or-equal", "more", "more-or-equal", "match", "not-match")
TEXT = "Service [Probe.Name] on [Device.Name] is now [Service.Status] ([Service.ProblemDescription])"
WORDS = re.compile(r"\[(Device|Probe|Service|Notification)\.(\w+)\]")
MAX_EVENTS = 128


def _list(text):
    return [part.strip() for part in text.split(",")] if text else []


def _limits(row):
    for key, (low, high) in LIMITS.items():
        if key in row and not low <= row[key] <= high:
            raise ValueError(f"Use {low} to {high} for {key}")


def _references(names, known, what):
    if len(names) > 16 or len(set(names)) != len(names) or set(names) - known:
        raise ValueError(f"Select up to 16 different {what}")


def validate(tables):
    """Check the monitor's part of all tables. The tables come from openros_dude, which checks everything else."""
    if len(tables[SERVICES]) > 256 or len(tables[NOTIFY]) > 32:
        raise ValueError("Use at most 256 services and 32 notifications")
    probes, devices = {r["name"]: r for r in tables[PROBES]}, {r["name"] for r in tables[DEVICE]} | {"local"}
    alerts, profiles = {r["name"]: r for r in tables[NOTIFY]}, {r["name"] for r in tables[PROFILES]}
    for row in probes.values():
        kind = row.get("type", "local")
        if kind not in TYPES:
            raise ValueError("Choose a probe of type icmp, tcp, udp, dns, snmp, random, logic or local")
        _limits(row)
        if kind in ("tcp", "udp") and "port" not in row:
            raise ValueError("Enter the port of the probe")
        if kind == "dns" and not re.fullmatch(r"(?=.{1,253}$)[A-Za-z0-9_-]{1,63}(\.[A-Za-z0-9_-]{1,63})*\.?", row.get("dns-name", "")):
            raise ValueError("Enter the DNS name to ask for")
        for address in _list(row.get("allowed-addresses")):
            ip.ip_address(address)
        for key in ("receive", "receive-2", "receive-3"):
            if row.get(key) and script.pattern_cost(row[key]) > 64:
                raise ValueError("The expected answer is too complex a pattern")
        if not re.fullmatch(r"\d{1,10}(\.\d{1,10}){1,63}", row.get("oid", UPTIME_OID)):
            raise ValueError("Enter a numeric object identifier")
        if row.get("oid-type", "integer") not in OID_TYPES:
            raise ValueError("Choose a kind of value: " + ", ".join(OID_TYPES))
        if row.get("compare-method", "equal") not in COMPARE:
            raise ValueError("Choose a comparison: " + ", ".join(COMPARE))
        if row.get("logic-type", "and") not in ("and", "or", "not"):
            raise ValueError("Choose and, or or not")
        used = _list(row.get("probes"))
        _references(used, probes.keys(), "probes")
        if kind == "logic" and not used:
            raise ValueError("Select the probes to combine")
        if any(probes[name].get("type", "local") in ("logic", "local") for name in used):
            raise ValueError("Combine probes that test a device")
    seen = set()
    for row in tables[SERVICES]:
        _limits(row)
        if row["device"] not in devices or row["probe"] not in probes or probes[row["probe"]].get("type", "local") == "local":
            raise ValueError("Select an existing device and a probe that tests a device")
        if (row["device"], row["probe"], row.get("port")) in seen:
            raise ValueError("The device has this service already")
        seen.add((row["device"], row["probe"], row.get("port")))
        _references(_list(row.get("notifications")), alerts.keys(), "notifications")
    for row in tables[DEVICE]:
        _limits(row)
        _references(_list(row.get("notifications")), alerts.keys(), "notifications")
        _references(_list(row.get("parents")), devices - {row["name"]}, "parent devices")
    for row in alerts.values():
        kind = row.get("type", "log")
        if kind not in KINDS:
            raise ValueError("Choose a notification of type log, syslog, email or group")
        _limits(row)
        if kind == "syslog":
            address = ip.ip_address(row.get("syslog-server", ""))
            if address.is_multicast or address.is_unspecified:
                raise ValueError("Enter the address of the syslog server")
        if any(len(row.get(key, "")) > 512 for key in ("subject", "text")):
            raise ValueError("Use up to 512 characters for the subject and the text")
        members = _list(row.get("members"))
        _references(members, alerts.keys(), "notifications")
        if kind == "group" and (not members or any(alerts[name].get("type", "log") == "group" for name in members)):
            raise ValueError("Select the notifications of the group. A group cannot hold another group")
    server = tables[SERVER][0]
    chosen = [row.get("snmp-profile") for row in (*probes.values(), *tables[DEVICE])] + [server.get("default-snmp-profile")]
    if {name for name in chosen if name} - profiles:
        raise ValueError("Select an existing SNMP profile")
    _limits({key: server[key] for key in ("probe-timeout",) if key in server})


def tidy(path, row, defaults):
    """An empty text, or 0 for a number that starts at 1, takes an optional property away again."""
    for key, value in list(row.items()):
        if key not in defaults and (value == "" or value == 0 and LIMITS.get(key, (0,))[0]):
            del row[key]


# ---- probes ----
class Down(Exception):
    """Why a service does not answer as expected."""


def _icmp(address, probe, timeout):
    for attempt in range(probe.get("retry-count", 3)):
        if attempt:
            time.sleep(probe.get("retry-interval", 1000) / 1000)
        done = subprocess.run(["ping", "-n", "-c", "1", "-s", str(probe.get("packet-size", 32) - 28 if address.version == 4 else 32),
                               "-t", str(probe.get("ttl", 64)), "-W", str(timeout), "-w", str(timeout), str(address)],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=PATH, timeout=timeout + 5)
        if done.returncode == 0:
            return
    raise Down("no answer to ping")


def _exchange(sock, probe):
    """Up to three rounds of text to send and a pattern to expect."""
    for number in ("", "-2", "-3"):
        words, wanted = probe.get("send" + number), probe.get("receive" + number)
        if words:
            sock.sendall(re.sub(r"\\([rnt\\])", lambda m: {"r": "\r", "n": "\n", "t": "\t", "\\": "\\"}[m[1]], words).encode())
        if wanted:
            answer = sock.recv(2048).decode("utf-8", "replace")
            if not script.safe_match(answer[:2048], wanted):
                raise Down("unexpected answer")


def _tcp(address, probe, timeout):
    try:
        with socket.create_connection((str(address), probe["port"]), timeout) as sock:
            if not probe.get("connect-only"):
                _exchange(sock, probe)
    except TimeoutError:
        raise Down("timeout") from None


def _udp(address, probe, timeout):
    with socket.socket(socket.AF_INET if address.version == 4 else socket.AF_INET6, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((str(address), probe["port"]))
        try:
            _exchange(sock, probe)
        except TimeoutError:
            raise Down("timeout") from None


def _dns(address, probe, timeout):
    number = random.randrange(65536)
    name = b"".join(bytes([len(part)]) + part.encode() for part in probe["dns-name"].rstrip(".").split("."))
    with socket.socket(socket.AF_INET if address.version == 4 else socket.AF_INET6, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((str(address), probe.get("port", 53)))
        sock.send(struct.pack(">6H", number, 0x100, 1, 0, 0, 0) + name + b"\0" + struct.pack(">2H", 1, 1))
        try:
            answer = sock.recv(4096)
        except TimeoutError:
            raise Down("timeout") from None
    if len(answer) < 12 or answer[:2] != struct.pack(">H", number):
        raise Down("unexpected answer")
    if answer[3] & 15:
        raise Down(f"the DNS server answers with error {answer[3] & 15}")
    allowed = {str(ip.ip_address(item)) for item in _list(probe.get("allowed-addresses"))}
    if allowed and not set(_records(answer, 12 + len(name) + 5)) & allowed:
        raise Down("the DNS server answers with another address")


def _records(answer, at):
    """IPv4 addresses of the answers in a DNS reply."""
    for _ in range(min(struct.unpack(">H", answer[6:8])[0], 64)):
        while at < len(answer) and answer[at] and answer[at] < 192:
            at += answer[at] + 1
        at += 2 if at < len(answer) and answer[at] >= 192 else 1
        if at + 10 > len(answer):
            return
        kind, size = struct.unpack(">H", answer[at:at + 2])[0], struct.unpack(">H", answer[at + 8:at + 10])[0]
        at += 10
        if kind == 1 and size == 4 and at + 4 <= len(answer):
            yield str(ip.IPv4Address(answer[at:at + 4]))
        at += size


def _snmp(address, probe, timeout, profile):
    if not profile or "identity-id" in profile:
        raise Down("the probe needs an SNMP profile for devices")
    if profile["version"] == "3":
        level = {"none": "noAuthNoPriv", "authorize": "authNoPriv", "private": "authPriv"}[profile.get("security", "none")]
        lines = ["defSecurityName " + profile["community"], "defSecurityLevel " + level]
        if level != "noAuthNoPriv":
            lines += ["defAuthType " + profile.get("auth-method", "sha1").upper().replace("SHA1", "SHA"),
                      "defAuthPassphrase " + profile["auth-password"]]
        if level == "authPriv":
            lines += ["defPrivType " + profile.get("crypt-method", "aes").upper(), "defPrivPassphrase " + profile["crypt-password"]]
    else:
        lines = ["defCommunity " + profile.get("community", "public")]
    # The credentials stay out of the process arguments.
    with TemporaryDirectory(prefix="openros-dude-probe-", dir="/run") as folder:
        storage._write(Path(folder) / "snmp.conf", ("\n".join(lines) + "\n").encode())
        host = f"udp6:[{address}]" if address.version == 6 else f"udp:{address}"
        tries, wait = profile["tries"], max(1, min(timeout, profile["try-timeout"]))
        try:
            done = subprocess.run(["snmpget", "-v", profile["version"], "-r", str(tries - 1), "-t", str(wait), "-OqvtUe",
                                   f"{host}:{profile.get('port', 161)}", "." + probe.get("oid", UPTIME_OID)],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=tries * wait + 3,
                                  env={**PATH, "HOME": folder, "MIBS": "", "SNMPCONFPATH": folder, "SNMP_PERSISTENT_DIR": folder})
        except subprocess.TimeoutExpired:
            raise Down("timeout") from None
    value = done.stdout[:1024].decode("utf-8", "replace").strip().strip('"')
    if done.returncode or value.startswith("No Such"):
        raise Down("no SNMP answer")
    if probe.get("compare-value") and not _compare(value, probe.get("compare-method", "equal"), probe["compare-value"]):
        raise Down(f"the value is {value[:64]}")


def _compare(value, method, wanted):
    if method in ("match", "not-match"):
        return script.safe_match(value, wanted) == (method == "match")
    try:
        value, wanted = float(value), float(wanted)
    except ValueError:
        pass
    if method in ("equal", "not-equal"):
        return (value == wanted) == (method == "equal")
    if isinstance(value, str) or isinstance(wanted, str):
        return False
    return {"less": value < wanted, "less-or-equal": value <= wanted, "more": value > wanted, "more-or-equal": value >= wanted}[method]


def test(address, probe, probes, profiles, timeout):
    """None when the service is up, or what is wrong with it."""
    kind = probe["type"]
    try:
        if kind == "logic":
            up = [test(address, probes[name], probes, profiles, timeout) is None for name in _list(probe["probes"])]
            good = {"and": all, "or": any, "not": lambda values: not any(values)}[probe.get("logic-type", "and")](up)
            return None if good else "the combined probes fail"
        if kind == "random":
            return None if random.randrange(100) < probe.get("probability", 50) else "chance"
        if kind == "snmp":
            _snmp(address, probe, timeout, profiles.get(probe.get("snmp-profile") or profiles.get("")))
        else:
            {"icmp": _icmp, "tcp": _tcp, "udp": _udp, "dns": _dns}[kind](address, probe, timeout)
    except Down as why:
        return str(why)
    except subprocess.TimeoutExpired:
        return "timeout"
    except (OSError, ValueError, KeyError) as error:
        return (error.strerror or "no connection").lower() if isinstance(error, OSError) else "the probe cannot run"
    return None


def local_address():
    """Services of this router can listen on its own addresses only, so the probes use the first of them."""
    found = [part.split("/")[0] for part in _list(extras.read(DEVICE)[0]["addresses"])]
    return next((part for part in found if ":" not in part), "127.0.0.1")


def timing(row, device, server, key, fallback):
    return row.get(key) or device.get(key) or server.get(key) or fallback


def check(service, tables):
    """Run one service's probe against the device's first address."""
    probes = {r["name"]: r for r in tables[PROBES]}
    device = next((r for r in tables[DEVICE] if r["name"] == service["device"]), None) or {"addresses": local_address()}
    probe = dict(probes[service["probe"]])
    if service.get("port"):
        probe["port"] = service["port"]
    address = ip.ip_interface(_list(device["addresses"])[0]).ip
    server = tables[SERVER][0]
    # The unnamed entry names the profile of a probe that has none.
    profiles = {"": device.get("snmp-profile") or server.get("default-snmp-profile"), **{r["name"]: r for r in tables[PROFILES]}}
    return test(address, probe, probes, profiles, timing(service, device, server, "probe-timeout", 5))


# ---- notifications ----
def words(text, service, state, tables):
    device = next((r for r in tables[DEVICE] if r["name"] == service["device"]), {"name": "local", "addresses": "127.0.0.1"})
    values = {"Device.Name": device["name"], "Device.Address": _list(device["addresses"])[0], "Device.Addresses": device["addresses"],
              "Device.Type": device.get("type", ""), "Probe.Name": service["probe"], "Service.Name": service["probe"],
              "Service.Status": state["status"], "Service.ProblemDescription": state.get("problem") or "ok",
              **{f"Device.CustomField{n}": device.get(f"custom-field-{n}", "") for n in (1, 2, 3)}}
    return "".join(c if c.isprintable() else " " for c in WORDS.sub(lambda m: str(values.get(f"{m[1]}.{m[2]}", "")), text))[:1024]


def send(row, text, subject, alerts, depth=0, skip=()):
    """Deliver one notification. Returns what happened."""
    kind = row.get("type", "log")
    if row.get("disabled"):
        return "disabled"
    if kind in skip:
        return "skipped"
    try:
        if kind == "group":
            if depth:
                return "skipped"
            return ", ".join(name + " " + send(alerts[name], text, subject, alerts, 1, skip) for name in _list(row["members"]))
        if kind == "log":
            syslog.syslog(syslog.LOG_NOTICE, " ".join(filter(None, (row.get("log-prefix"), text))))
        elif kind == "syslog":
            server = ip.ip_address(row["syslog-server"])
            with socket.socket(socket.AF_INET if server.version == 4 else socket.AF_INET6, socket.SOCK_DGRAM) as sock:
                # <local0.notice>, as in RFC 3164
                sock.sendto(f"<133>{datetime.now():%b %e %H:%M:%S} {socket.gethostname()} dude: {text}".encode(),
                            (str(server), row.get("syslog-port", 514)))
        else:
            import openros_mail as mail
            mail.change(mail.MAIL, "send-email", {"subject": subject[:150], "body": text})
        return "sent"
    except (OSError, ValueError, KeyError) as error:
        return "failed: " + str(error)[:80]


def _alert(service, state, tables, states):
    device = next((r for r in tables[DEVICE] if r["name"] == service["device"]), {})
    if not (service.get("use-notifications", True) and device.get("use-notifications", True)):
        return "off"
    alerts = {r["name"]: r for r in tables[NOTIFY]}
    down = {r["device"] for r in tables[SERVICES] if states.get(r[".id"], {}).get("status") == "down"}
    if state["status"] == "down" and down & set(_list(device.get("parents"))):
        return "parent device is down"
    result = []
    for name in _list(service.get("notifications") or device.get("notifications")):
        text = words(alerts[name].get("text") or TEXT, service, state, tables)
        subject = words(alerts[name].get("subject") or "[Device.Name]: [Probe.Name] [Service.Status]", service, state, tables)
        result.append(name + " " + send(alerts[name], text, subject, alerts))
    return ", ".join(result)


def matched(rule, now, state, tables):
    """Send the notification of a syslog rule. It never carries the log entry, and never writes to the log it watches."""
    alerts = {r["name"]: r for r in tables[NOTIFY]}
    row = alerts.get(rule.get("notification"))
    if row is None:
        return ""
    if now < state.get("sent", 0) + 10:
        return "skipped, one was sent within 10 seconds"
    state["sent"] = now
    text = f"{socket.gethostname()}: a log entry matched a Dude syslog rule ({row['name']})"
    return row["name"] + " " + send(row, text, text, alerts, skip=("log",))


# ---- worker ----
def _scan(network):
    """The addresses of a network that answer a ping."""
    done = subprocess.run(["fping", "-a", "-q", "-r", "1", "-t", "500", "-i", "5", "-g", network], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=PATH, timeout=60)
    return sorted({str(ip.ip_address(line)) for line in done.stdout.decode("ascii", "ignore").split()})


def _discover(tables, data, pool, running):
    """Start the ping scans that are due and collect those that ended. True when there is a new result."""
    active = {r["name"] for r in tables[MAPS] if r["enabled"]}
    wanted = {r["network"]: duration(r.get("scan-interval") or "5m", 5, 86400)
              for r in tables[PASSIVE] if not r["disabled"] and r.get("mode") == "fast" and r["network-map"] in active}
    scans, fresh = data.setdefault("scans", {}), False
    for network in set(scans) - set(wanted):
        del scans[network]
        running.pop(network, None)
    for network, period in wanted.items():
        started, job = running.get(network, (None, None))
        if job and job.done():
            scans[network], fresh = ([] if job.exception() else job.result()), True
            running[network] = started, None
        elif not job and (started is None or time.monotonic() - started >= max(30, period)):
            running[network] = time.monotonic(), pool.submit(_scan, network)
    return fresh


def saved():
    try:
        data = json.loads(storage._read(RAM, 1 << 20))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def signature(service, tables):
    device = next((r for r in tables[DEVICE] if r["name"] == service["device"]), {})
    return [service["device"], service["probe"], service.get("port"), device.get("addresses")]


def update(service, problem, before, tables):
    """The state of a service after one more probe, and whether it changed."""
    device = next((r for r in tables[DEVICE] if r["name"] == service["device"]), {})
    limit = timing(service, device, tables[SERVER][0], "probe-down-count", 3)
    now, old = time.time(), before.get("status", "unknown")
    failed = before.get("failed", 0) + 1 if problem else 0
    # A service that was never up is down at once. One that was up gets its count of failures first.
    status = "up" if not problem else "down" if failed >= limit or old in ("down", "unknown") else "unstable"
    state = {**before, "status": status, "failed": min(failed, 1000), "problem": problem or "", "signature": signature(service, tables),
             "time-last-" + ("down" if problem else "up"): now}
    settled = before.get("settled", "unknown")
    if status in ("up", "down"):
        state["settled"] = status
    return state, status in ("up", "down") and status != settled and (settled, status) != ("unknown", "up")


def _round(tables, data, pool):
    """Probe everything that is due. Returns the number of finished probes."""
    states, now = data.setdefault("services", {}), time.monotonic()
    rows, devices = {r[".id"]: r for r in tables[SERVICES]}, {r["name"]: r for r in tables[DEVICE]}
    for key in list(states):
        if key not in rows or states[key].get("signature") != signature(rows[key], tables):
            del states[key]
    due = []
    for key, row in rows.items():
        device = devices.get(row["device"], {})
        if row.get("disabled") or device.get("disabled"):
            states.pop(key, None)
        elif now >= data.setdefault("next", {}).get(key, 0) or key not in states:
            data["next"][key] = now + timing(row, device, tables[SERVER][0], "probe-interval", 30)
            due.append(row)
    data["next"] = {key: value for key, value in data.get("next", {}).items() if key in rows}
    changed = []
    for row, problem in zip(due, pool.map(lambda row: check(row, tables), due)):
        states[row[".id"]], moved = update(row, problem, states.get(row[".id"], {}), tables)
        if moved:
            changed.append(row)
    for row in changed:
        state = states[row[".id"]]
        sent = _alert(row, state, tables, states)
        stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        event = extras._row(NOTIFY, (row[".id"], stamp), time=stamp, name=row["device"], status=state["status"],
                            value=state["problem"], unit="", **{"data-source": row["probe"], "condition": sent})
        data["events"] = (data.get("events", []) + [event])[-MAX_EVENTS:]
    return len(due)


def active(tables):
    import openros_dude as dude
    return dude._enabled(tables) and (bool(tables[SERVICES]) or any(r.get("mode") == "fast" for r in tables[PASSIVE]))


def start(tables):
    if active(tables):
        provider.worker(__file__, "dude-monitor")


def _worker():
    import openros_dude as dude
    data, running = {"events": saved().get("events", [])}, {}
    with ThreadPoolExecutor(16) as pool:
        while packages.enabled("dude"):
            try:
                with provider.locked("dude"):
                    tables = dude.DB.load()
                if not active(tables):
                    data = {"events": data.get("events", [])}
                    storage._write(RAM, json.dumps(data).encode())
                    time.sleep(3)
                elif _discover(tables, data, pool, running) | bool(_round(tables, data, pool)):
                    storage._write(RAM, json.dumps(data).encode())
            except (OSError, ValueError, KeyError, IndexError):
                time.sleep(5)
            time.sleep(1)


# ---- what the menus show ----
def services(tables, enabled):
    states = saved().get("services", {}) if enabled else {}
    for row in tables[SERVICES]:
        state = states.get(row[".id"], {})
        if state.get("signature") != signature(row, tables):
            state = {}
        stamps = {key: datetime.fromtimestamp(state[key], timezone.utc).isoformat(timespec="seconds")
                  for key in ("time-last-up", "time-last-down") if key in state}
        yield {**row, "probe-port": str(row["port"]) if row.get("port") else "",
               "status": "disabled" if row.get("disabled") else state.get("status", "unknown"),
               "problem-description": state.get("problem", ""), "probes-down": state.get("failed", 0), **stamps}


def device_states(tables, enabled):
    """The status of each device from its services."""
    found = {}
    for row in services(tables, enabled):
        if row["status"] != "disabled":
            found.setdefault(row["device"], []).append(row["status"])
    result = {}
    for name, states in found.items():
        good, bad = sum(s in ("up", "unstable") for s in states), states.count("down")
        result[name] = "partially-down" if good and bad else "down" if bad else "up" if good else "unknown"
    return result


def events():
    return list(reversed(saved().get("events", [])))


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit("Expected --worker")
    _worker()
