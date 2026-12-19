# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""One opt-in PPPoE concentrator on a dedicated Ethernet interface."""
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import signal
import subprocess
import time

import openros_access as access
import openros_network as net
import openros_provider as provider
import openros_storage as storage
from openros_ppp_options import options as ppp_options


SERVER = "interface/pppoe-server/server"
SCHEMAS = {
    SERVER: (provider.EDIT, "*service-name *interface interface-mac *local-address *remote-address "
             "#max-sessions #max-mtu #max-mru #mrru #keepalive-timeout ?one-session-per-host "
             "?disabled comment !authentication default-profile !accept-empty-service "
             "pppoe-over-vlan-range ?accept-untagged #pool-prefix-length !access-interfaces "
             "!last-address !running !state"),
}
SINGLE = set()
SECRET_FIELDS = {}
HINTS = {SERVER: "A dedicated unnumbered Ethernet parent and optionally up to eight configured VLAN interfaces. "
         "Enter VLAN IDs or ranges such as 10,20-22. Turn off Accept Untagged for tagged-only access. "
         "Use one private /16–30 for local-address and the pool beginning at remote-address. Max sessions sets "
         "the pool size. Only local MS-CHAPv2 authentication is supported. PPPoE does not encrypt traffic. "
         "Disable before changing the server. Use only on a trusted subscriber segment."}
DEFAULTS = {"disabled": True, "max-sessions": 1, "max-mtu": 1492, "max-mru": 1492, "keepalive-timeout": 10}
RUN = Path("/run/openros-pppoe")
OPTIONS = RUN / "options"
PID = RUN / "pid"
NET = Path("/sys/class/net")
PRIVATE = tuple(ip.IPv4Network(s) for s in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def _pool(row):
    local = ip.IPv4Address(row["local-address"])
    start = ip.IPv4Address(row["remote-address"])
    last = start + row["max-sessions"] - 1
    bits = net.number(row.get("pool-prefix-length", 24), 16, 30)
    subnet = ip.IPv4Network((local, bits), strict=False)
    if (not any(subnet.subnet_of(block) for block in PRIVATE) or start not in subnet or last not in subnet
            or start <= local <= last or start == subnet.network_address or last == subnet.broadcast_address
            or local in (subnet.network_address, subnet.broadcast_address)):
        raise ValueError("Use distinct local and subscriber addresses within one private IPv4 prefix")
    return local, start, last


def _tags(row):
    tags = set()
    spec = row.get("pppoe-over-vlan-range", "")
    for value in spec.split(",") if spec else ():
        match = re.fullmatch(r"([1-9][0-9]{0,3})(?:-([1-9][0-9]{0,3}))?", value.strip())
        if not match:
            raise ValueError("Specify VLAN IDs or inclusive intervals separated by commas")
        a, b = int(match[1]), int(match[2] or match[1])
        if not a <= b <= 4094 or len(tags) + b - a + 1 > 8 or tags.intersection(range(a, b + 1)):
            raise ValueError("Choose at most eight distinct VLAN IDs in 1–4094")
        tags.update(range(a, b + 1))
    if not tags and not row.get("accept-untagged", True):
        raise ValueError("Enable untagged PPPoE or select at least one VLAN")
    return tags


def _ports(row, *, live=False):
    ports = {row["interface"]: 0} if row.get("accept-untagged", True) else {}
    wanted = _tags(row)
    if not wanted:
        return ports
    config = net.load()
    parent = row["interface"]
    for dev, item in config["links"].items():
        if item.get("kind") != "vlan" or item.get("link") != parent:
            continue
        tag = int(item["vlan-id"])
        if tag not in wanted:
            continue
        if live:
            if (tag in ports.values() or item.get("disabled")
                    or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", dev)):
                raise ValueError("Choose one enabled VLAN interface per selected tag")
            links = json.loads(net.command("ip", "-j", "-d", "link", "show", "dev", dev))
            info = links[0].get("linkinfo", {}) if len(links) == 1 else {}
            data = info.get("info_data", {})
            if (info.get("info_kind") != "vlan" or int(data.get("id", 0)) != tag
                    or data.get("protocol") != "802.1Q"
                    or (NET / dev / "iflink").read_text().strip() != (NET / parent / "ifindex").read_text().strip()):
                raise ValueError("Live VLAN ID, protocol or parent differs from the configured access port")
        ports[dev] = tag
    if live and wanted - set(ports.values()):
        raise ValueError("Create the listed VLAN interfaces on this Ethernet parent before enabling PPPoE")
    return ports


def session_port(row, owner):
    """Resolve the managed pppd process's actual access device without exposing its arguments."""
    if not row:
        return ""
    ports = _ports(row)
    if len(ports) == 1:
        return next(iter(ports))
    proc = Path("/proc") / str(owner[1])
    try:
        tokens = storage._read(proc / "cmdline", 16384).decode().split("\0")
        candidates = set()
        for key, value in zip(tokens, tokens[1:]):
            if key == "pty":
                args = shlex.split(value)
                candidates.update(arg for option, arg in zip(args, args[1:]) if option == "-I")
                candidates.update(arg[2:] for arg in args if arg.startswith("-I") and len(arg) > 2)
            elif key == "plugin" and "pppoe" in value:
                candidates.update(arg.removeprefix("nic-") for arg in tokens if arg.removeprefix("nic-") in ports)
        candidates.intersection_update(ports)
        if len(candidates) == 1 and int((proc / "stat").read_text().rsplit(")", 1)[1].split()[19]) == owner[2]:
            return candidates.pop()
    except (OSError, ValueError, IndexError):
        pass
    return ""


def _validate(tables):
    if len(tables[SERVER]) > 1:
        raise ValueError("Only one OpenROS PPPoE server is supported")
    for row in tables[SERVER]:
        device = net.name(row["interface"])
        if device == "lo" or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", device):
            raise ValueError("Invalid PPPoE Ethernet interface")
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}", row["service-name"]):
            raise ValueError("Expected a simple PPPoE service name")
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", row.get("interface-mac", "")):
            raise ValueError("Expected the Ethernet MAC assigned to this PPPoE server")
        if (not 1 <= row["max-sessions"] <= 128 or not 576 <= row["max-mtu"] <= 1492
                or not 576 <= row["max-mru"] <= 1492 or not 5 <= row["keepalive-timeout"] <= 300):
            raise ValueError("Sessions must be 1–128, MTU/MRU 576–1492 and keepalive 5–300 seconds")
        ppp_options(row)
        _tags(row)
        if row.get("default-profile"):
            access._label(row["default-profile"])
        _pool(row)


DB = provider.Database("pppoe", SCHEMAS, {SERVER: DEFAULTS}, SINGLE, _validate)
validate_settings = DB.validate_settings


def _enabled(tables):
    return next((r for r in tables[SERVER] if not r["disabled"]), None)


def _accounts(row, data):
    from openros_ppp_tunnels import guard_pppoe, pppd_bindings
    guard_pppoe(row["service-name"])
    bindings = pppd_bindings()
    tables = data["tables"]
    if any(dev in data["outbound"] for dev in (row["interface"], *_ports(row))):
        raise ValueError("Remove the PPPoE client on this interface first")
    if tables[access.AAA][0]["use-radius"]:
        raise ValueError("The PPPoE server requires local authentication and fixed private subscriber addresses")
    local, first, last = _pool(row)
    profile = next((p for p in tables[access.PROFILE] if p["name"] == row.get("default-profile", "default")), None)
    if not profile or profile.get("local-address") and profile["local-address"] != str(local):
        raise ValueError("Choose an existing profile compatible with the concentrator's local address")
    used = set()
    for subscriber in tables[access.SECRET]:
        if (subscriber["disabled"] or subscriber["service"] not in ("any", "pppoe")
                or bindings.get(("pppoe", subscriber["name"]), {}).get("disabled")):
            continue
        effective = access._effective(subscriber, tables)
        remote = ip.IPv4Address(effective.get("remote-address", ""))
        if (not first <= remote <= last or remote in used
                or effective.get("local-address") and effective["local-address"] != str(local)):
            raise ValueError("Use unique PPPoE subscriber addresses within the configured server pool")
        used.add(remote)
    if not used:
        raise ValueError("Enable at least one local PPPoE subscriber")
    return profile


def guard_access(data):
    """Caller holds the access lock. Never acquire the server lock in reverse order."""
    if DB.path.exists():
        row = _enabled(DB.load())
        if row:
            updated = _accounts(row, data)
            if updated != _accounts(row, access._load()):
                raise ValueError("Disable PPPoE before editing the default server profile")


def owns(device):
    """Atomic settings read for link management while the network lock is held."""
    row = _enabled(DB.load()) if DB.path.exists() else None
    return bool(row and (row["interface"] == device or device in _ports(row)))


def guard_interface(device):
    from openros_wifi_ports import reserved
    from openros_lines import owns as dedicated
    from openros_fabric import owns as fabric_port
    if reserved(device) or dedicated(device) or fabric_port(device):
        raise ValueError("Disable the dedicated PPP, MACsec or authenticated access link before changing this port")
    if owns(device):
        raise ValueError("Disable the PPPoE server before changing this interface")


def _mac(device):
    try:
        return (NET / net.name(device) / "address").read_text().strip().lower()
    except OSError:
        raise ValueError("PPPoE Ethernet device unavailable") from None


def _prepare(path, attrs):
    if "interface" in attrs:
        attrs.setdefault("interface-mac", _mac(attrs["interface"]))
    if "interface-mac" in attrs:
        attrs["interface-mac"] = attrs["interface-mac"].lower()


def _dedicated(row):
    device = row["interface"]
    ports = _ports(row, live=True)
    from openros_lines import owns as dedicated
    from openros_wifi_ports import reserved
    from openros_fabric import owns as fabric_port
    config = net.load()
    devices_in_use = set(ports) | {device}
    for name in devices_in_use:
        if reserved(name) or dedicated(name) or fabric_port(name):
            raise ValueError("This port already has a dedicated link service")
        sys = NET / name
        if (row["interface-mac"] != _mac(name) or (sys / "type").read_text().strip() != "1"
                or any((sys / attr).exists() for attr in ("master", "bridge", "phy80211", "tun_flags"))
                or int((sys / "mtu").read_text()) < 8 + max(row["max-mru"], row["max-mtu"])):
            raise ValueError("Use dedicated unbridged Ethernet interfaces with sufficient MTU and the parent's MAC")
        if any(name in config.get(k, {}) for k in ("servers", "dhcp-clients", "ports")):
            raise ValueError("Remove DHCP or bridge settings from the PPPoE access interfaces first")
    local, first, last = _pool(row)
    devices = json.loads(net.command("ip", "-j", "address", "show"))
    if devices_in_use - {link["ifname"] for link in devices if "UP" in link["flags"]}:
        raise ValueError("Bring all selected access interfaces up before enabling PPPoE")
    for link in devices:
        for addr in link.get("addr_info", []):
            if link["ifname"] in devices_in_use and not (addr["family"] == "inet6" and addr["scope"] == "link"):
                raise ValueError("Remove configured IP addresses from the dedicated PPPoE interface")
            if addr["family"] == "inet":
                network = ip.IPv4Network((addr["local"], addr["prefixlen"]), strict=False)
                if local in network or first <= network.broadcast_address and last >= network.network_address:
                    raise ValueError("The PPPoE address pool conflicts with a connected network")
    for path in Path("/proc").glob("[0-9]*/comm"):
        try:
            if path.read_text().strip() == "pppoe-server" and (path.parent / "exe").exists():
                raise ValueError("A PPPoE concentrator is already running")
        except FileNotFoundError:
            continue
    return ports


def _owner():
    if not PID.exists():
        return None
    raw = PID.read_text().strip()
    if not re.fullmatch("[1-9][0-9]{0,7}", raw):
        raise ValueError("Invalid PPPoE owner record")
    proc = Path("/proc") / raw
    try:
        fd = os.pidfd_open(int(raw))
    except ProcessLookupError:
        return None
    try:
        if ((proc / "exe").resolve().name == "pppoe-server" and proc.stat().st_uid == 0
                and os.fsencode(OPTIONS) in (proc / "cmdline").read_bytes().split(b"\0")):
            return fd
    except FileNotFoundError:
        pass
    except Exception:
        os.close(fd)
        raise
    os.close(fd)
    return None


def _running():
    fd = _owner()
    if fd is None:
        return False
    os.close(fd)
    return True


def _stop():
    fd = _owner()
    if fd is not None:
        try:
            try:
                signal.pidfd_send_signal(fd, signal.SIGTERM)
            except ProcessLookupError:
                pass
            if not select.select([fd], [], [], 5)[0]:
                raise ValueError("PPPoE server did not stop")
        finally:
            os.close(fd)
    PID.unlink(missing_ok=True)
    OPTIONS.unlink(missing_ok=True)


def _start(row):
    if _running():
        return
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise ValueError("Safe PPPoE process control is unavailable")
    path = "/usr/sbin:/usr/bin:/sbin:/bin"
    server = shutil.which("pppoe-server", path=path)
    if not server or not all(shutil.which(cmd, path=path) for cmd in ("pppd", "pppoe")):
        raise ValueError("Install the PPP and RP-PPPoE components first")
    ports = _dedicated(row)
    access.configure_server()
    with access._locked():
        profile = _accounts(row, access._load())
        peer = storage._read(access.PPP / "peers/openros-pppoe")
        if peer != b"auth\nrefuse-eap\nname openros-pppoe\n":
            raise ValueError("Unexpected PPPoE authentication settings")
        records = storage._read(access.PPP / "chap-secrets")
        if (not records.startswith(access.START) or access.END not in records
                or any(line.strip() and not line.lstrip().startswith(b"#")
                       for line in records.partition(access.END)[2].splitlines())):
            raise ValueError("Unmanaged CHAP entries conflict with PPPoE subscriber authentication")
    RUN.mkdir(mode=0o700, exist_ok=True)
    options = ppp_options(row)
    for setting, name in (("session-timeout", "maxconnect"), ("idle-timeout", "idle")):
        if profile.get(setting):
            options.append(f"{name} {profile[setting]}")
    if profile.get("dns-server"):
        options.extend("ms-dns " + addr for addr in profile["dns-server"].split(","))
    net.atomic(OPTIONS, "call openros-pppoe\nauth\nrequire-mschap-v2\nrefuse-pap\nrefuse-eap\n"
               "hide-password\nnoipdefault\nnodefaultroute\nnoipv6\nlcp-echo-failure 3\n"
               f"lcp-echo-interval {row['keepalive-timeout']}\nmtu {row['max-mtu']}\nmru {row['max-mru']}\n"
               + "".join(line + "\n" for line in options))
    local, first, _ = _pool(row)
    argv = [server, "-F", "-C", "OpenROS", "-S", row["service-name"],
            "-L", str(local), "-R", str(first), "-N", str(row["max-sessions"]), "-O", str(OPTIONS)]
    for interface in ports:
        argv += ["-I", interface]
    if row.get("one-session-per-host"):
        argv += ["-x", "1"]
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               start_new_session=True, env={"PATH": path, "LC_ALL": "C"})
    try:
        net.atomic(PID, str(process.pid) + "\n")
        time.sleep(0.2)
        if process.poll() is not None or not _running():
            raise ValueError("PPPoE server startup failed")
    except (ValueError, OSError):
        if process.poll() is None:
            process.terminate()
        PID.unlink(missing_ok=True)
        OPTIONS.unlink(missing_ok=True)
        raise


def _apply(tables, previous):
    if tables[SERVER]:
        from openros_ppp_tunnels import guard_pppoe
        guard_pppoe(tables[SERVER][0]["service-name"])
    before, after = _enabled(previous), _enabled(tables)
    if before and after and before != after:
        raise ValueError("Disable the server before editing live PPPoE settings")
    if after:
        _start(after)
    elif before:
        _stop()


def change(path, verb, attrs):
    if path != SERVER:
        raise ValueError("Unsupported PPPoE menu")
    if verb == "add" and attrs.get("disabled", True) is not True:
        raise ValueError("Create the PPPoE server disabled and enable it separately")
    with provider.locked("network"):
        return DB.change(path, verb, attrs, prepare=_prepare, apply=_apply)


def read(path):
    if path != SERVER:
        raise ValueError("Unsupported PPPoE menu")
    result = []
    for row in DB.read(path):
        running = _running()
        result.append({"default-profile": "default", "one-session-per-host": False,
                       "pool-prefix-length": 24, "accept-untagged": True, **row,
                       "access-interfaces": ",".join(sorted(_ports(row))),
                       "authentication": "mschap2", "accept-empty-service": True, "last-address": str(_pool(row)[2]),
                       "running": running, "state": "running" if running else "disabled" if row["disabled"] else "stopped"})
    return result


def boot():
    if DB.path.exists():
        with provider.locked("pppoe"):
            row = _enabled(DB.load())
            if row:
                _start(row)
