# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""PPPoE servers on the Ethernet interfaces of the router. Each entry has a program of its own."""
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import signal
import socket
import subprocess
import time

import openros_access as access
import openros_names as names
import openros_network as net
import openros_provider as provider
import openros_storage as storage
from openros_ppp_options import keepalive, options as ppp_options


SERVER = "interface/pppoe-server/server"
SCHEMAS = {
    SERVER: (provider.EDIT, "service-name *interface local-address remote-address "
             "#max-sessions #max-mtu #max-mru #mrru #keepalive-timeout ?one-session-per-host "
             "?disabled comment !authentication default-profile !accept-empty-service "
             "pppoe-over-vlan-range ?accept-untagged #pool-prefix-length !access-interfaces "
             "!last-address !invalid !running !state"),
}
SINGLE = set()
SECRET_FIELDS = {}
HINTS = {SERVER: "Answers PPPoE users on an Ethernet interface or a bridge, and on up to eight configured VLANs of it. The interface "
         "keeps its addresses and other services. Enter VLAN IDs or ranges such as 10,20-22. Turn off Accept Untagged for "
         "tagged-only access. The server takes its own address from local-address or its PPP profile. The addresses of the users "
         "come from their PPP secrets or the RADIUS server. To keep them in one range, set remote-address to the first one, with "
         "max-sessions as the size, in one private /16–30. Users sign in with MS-CHAPv2. PPPoE does not encrypt traffic."}
# No limit on the sessions is written as 0.
DEFAULTS = {"disabled": True, "max-sessions": 0, "max-mtu": 1492, "max-mru": 1492, "keepalive-timeout": 10}
RUN = Path("/run/openros-pppoe")
SESSION = "/usr/local/bin/openros-pppoe-session"
NET = Path("/sys/class/net")
# As many as fit in the memory of a small router.
MOST = 1024
# An Ethernet frame has 1500 bytes for PPPoE, and its header takes 8 of them.
HEADER = 8
SERVERS = 16
REDIAL = 10
ERRORS = (OSError, ValueError, subprocess.SubprocessError)
PRIVATE = tuple(ip.IPv4Network(s) for s in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def _folder(row):
    return RUN / row[".id"][1:].lower()


def _item(row):
    """The name that openros_names keeps the trouble of a server by."""
    return "pppoe server " + row[".id"]


def _local(row, profiles=None):
    """The address of the server for users whose profile has none: its own, or the one of its profile, or None."""
    if row.get("local-address"):
        return ip.IPv4Address(row["local-address"])
    if profiles is None:
        profiles = access._load()["tables"][access.PROFILE]
    name = row.get("default-profile") or "default"
    address = next((p.get("local-address") for p in profiles if p["name"] == name), None)
    return ip.IPv4Address(address) if address else None


def _pool(row, profiles=None):
    """The server's address, and the first and last of the users' range. Without a range each secret has its address."""
    local = _local(row, profiles)
    if not row.get("remote-address"):
        return local, None, None
    start = ip.IPv4Address(row["remote-address"])
    bits = net.number(row.get("pool-prefix-length", 24), 16, 30)
    subnet = ip.IPv4Network((local, bits), strict=False)
    last = start + row["max-sessions"] - 1 if row["max-sessions"] else subnet.broadcast_address - 1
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
            if tag in ports.values() or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", dev):
                raise ValueError("Choose one VLAN interface per selected tag")
            links = json.loads(net.command("ip", "-j", "-d", "link", "show", "dev", dev))
            info = links[0].get("linkinfo", {}) if len(links) == 1 else {}
            data = info.get("info_data", {})
            if (info.get("info_kind") != "vlan" or int(data.get("id", 0)) != tag
                    or data.get("protocol") != "802.1Q"
                    or (NET / dev / "iflink").read_text().strip() != (NET / parent / "ifindex").read_text().strip()):
                raise ValueError("Live VLAN ID, protocol or parent differs from the configured access port")
        ports[dev] = tag
    if live and wanted - set(ports.values()):
        missing = ", ".join(map(str, sorted(wanted - set(ports.values()))))
        raise ValueError(f"{parent} has no VLAN interface for {missing}")
    return ports


def session(owner):
    """The entry that a pppd of pppd_owner() works for, or None."""
    try:
        tokens = storage._read(Path("/proc") / str(owner[1]) / "cmdline", 16384).decode().split("\0")
    except (OSError, ValueError):
        return None
    files = {value for option, value in zip(tokens, tokens[1:]) if option == "file"}
    return next((row for row in _enabled(DB.load()) if str(_folder(row) / "options") in files), None)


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
    if len(tables[SERVER]) > SERVERS:
        raise ValueError(f"Use at most {SERVERS} PPPoE servers")
    for row in tables[SERVER]:
        device = net.name(row["interface"])
        if device == "lo" or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", device):
            raise ValueError("Invalid PPPoE Ethernet interface")
        if row.get("service-name") and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}", row["service-name"]):
            raise ValueError("Expected a simple PPPoE service name")
        if row["max-sessions"] > MOST or not 576 <= row["max-mtu"] <= 1492 or not 576 <= row["max-mru"] <= 1492:
            raise ValueError(f"Use up to {MOST} sessions, and an MTU and MRU of 576–1492")
        keepalive(row)
        ppp_options(row)
        _tags(row)
        if row.get("default-profile"):
            access._label(row["default-profile"], profile=True)
        if row.get("local-address"):
            access._ip(row["local-address"])
        if row.get("remote-address"):
            if not row.get("local-address"):
                raise ValueError("Set local-address too when the server has a range of its own")
            _pool(row)


# An entry was tied to the Ethernet address of its interface before.
DB = provider.Database("pppoe", SCHEMAS, {SERVER: DEFAULTS}, SINGLE, _validate, retired={SERVER: {"interface-mac"}})
validate_settings = DB.validate_settings


def _enabled(tables):
    return [row for row in tables[SERVER] if not row["disabled"]]


def _settings(row):
    """What the program of a server depends on."""
    return {key: value for key, value in row.items() if key != "comment"}


def _accounts(row, data):
    """The profile of a server for its next user. An own range of addresses has to fit the users."""
    from openros_ppp_tunnels import pppd_bindings
    tables = data["tables"]
    name = row.get("default-profile") or "default"
    profile = next((p for p in tables[access.PROFILE] if p["name"] == name), None)
    if not profile:
        raise ValueError(f"There is no PPP profile {name}")
    if profile.get("use-encryption") == "required":
        raise ValueError(f"PPPoE links are not encrypted, and the PPP profile {name} requires encryption")
    if row.get("remote-address"):
        local, first, last = _pool(row, tables[access.PROFILE])
        used, leases, bindings = set(), access._leases(tables), pppd_bindings()
        for subscriber in tables[access.SECRET]:
            if (subscriber["disabled"] or access.told(subscriber) not in ("any", "pppoe")
                    or bindings.get(("pppoe", subscriber["name"]), {}).get("disabled")):
                continue
            effective = access._effective(subscriber, tables, leases)
            if not effective.get("remote-address") or effective.get("use-encryption") == "required":
                continue
            remote = ip.IPv4Address(effective["remote-address"])
            if not first <= remote <= last or remote in used or remote == local:
                raise ValueError("Use unique PPPoE subscriber addresses within the configured server pool")
            used.add(remote)
    return {**profile, "ipv6": access.ipv6(profile, tables[access.PROFILE])}


def guard_access(data):
    """Caller holds the access lock. Never acquire the server lock in reverse order."""
    for row in _enabled(DB.load()) if DB.path.exists() else ():
        if row.get("remote-address"):
            _accounts(row, data)


def refresh(data):
    """The next login gets the profile as it is now. Sessions that are up keep what they have."""
    for row in _enabled(DB.load()) if DB.path.exists() else ():
        options = _folder(row) / "options"
        if options.exists() and _running(row):
            try:
                text = _options(row, _accounts(row, data), _local(row, data["tables"][access.PROFILE]))
            except ValueError as exc:
                names.failed(_item(row), exc)
                continue
            if options.read_text() != text:
                net.atomic(options, text)


def owns(device):
    """Whether PPPoE runs on this interface, for a server or a client. It shares the interface with everything but services
    that take all its packets. Atomic settings read for link management while the network lock is held."""
    from openros_lines import calls
    return calls(device) or DB.path.exists() and any(row["interface"] == device or device in _ports(row)
                                                     for row in _enabled(DB.load()))


def check_detach(devices, *, port_only=False):
    """An interface that goes away leaves its PPPoE servers and clients without one."""
    if not port_only and any(owns(device) for device in devices):
        raise ValueError("Disable the PPPoE servers and clients of this interface first")


def _taken(device):
    from openros_wifi_ports import reserved
    from openros_lines import owns as dedicated
    from openros_fabric import held
    return reserved(device) or dedicated(device) or held(device)


def guard_interface(device):
    from openros_fabric import held
    if held(device):
        raise ValueError(f"{device} is a port of a mesh or of an MST bridge. Remove it there first")
    if _taken(device):
        raise ValueError("Disable the dedicated PPP, MACsec or authenticated access link before changing this port")


def _pinned(ports):
    """What a running server depends on: a new interface with the same name is another one."""
    return {name: [(NET / name / field).read_text().strip() for field in ("ifindex", "address")] for name in ports}


def room(name):
    """The largest PPP packet on an interface that PPPoE can use."""
    sys = NET / name
    if not sys.exists():
        raise ValueError(f"There is no interface {name}")
    if (sys / "type").read_text().strip() != "1":
        raise ValueError(f"PPPoE needs Ethernet, and {name} is no Ethernet interface")
    if _taken(name):
        raise ValueError(f"{name} belongs to a MACsec, 802.1X or fabric link")
    if (sys / "master").exists():
        master = (sys / "master").resolve()
        if (master / "bridge").exists() or (master / "bonding").exists():
            raise ValueError(f"{name} is a port of {master.name}, which takes its packets. Use {master.name} itself")
    size = int((sys / "mtu").read_text()) - HEADER
    if size < 576:
        raise ValueError(f"The MTU of {name} leaves no room for PPPoE")
    return size


def _access_ports(row):
    """The interfaces to listen on and the largest packet that fits all of them."""
    if not (NET / row["interface"]).exists():
        raise ValueError(f"There is no interface {row['interface']}")
    ports = _ports(row, live=True)
    return ports, min(map(room, ports))


def _owner(row):
    folder = _folder(row)
    try:
        record = json.loads(storage._read(folder / "owner", 4096))
        proc = Path("/proc") / str(int(record["pid"]))
        fd = os.pidfd_open(int(record["pid"]))
    except (FileNotFoundError, ProcessLookupError):
        return None
    try:
        if ((proc / "exe").resolve().name == "pppoe-server" and proc.stat().st_uid == 0
                and os.fsencode(folder / "options") in (proc / "cmdline").read_bytes().split(b"\0")):
            return fd, record
    except FileNotFoundError:
        pass
    except Exception:
        os.close(fd)
        raise
    os.close(fd)
    return None


def _running(row):
    owner = _owner(row)
    if owner is None:
        return False
    os.close(owner[0])
    return True


def _stop(row):
    owner = _owner(row)
    if owner is not None:
        fd = owner[0]
        try:
            try:
                signal.pidfd_send_signal(fd, signal.SIGTERM)
            except ProcessLookupError:
                pass
            if not select.select([fd], [], [], 5)[0]:
                raise ValueError("PPPoE server did not stop")
        finally:
            os.close(fd)
    folder = _folder(row)
    for name in ("owner", "options", "sizes"):
        (folder / name).unlink(missing_ok=True)
    if folder.is_dir():
        folder.rmdir()


def _options(row, profile, local=None):
    """What pppd reads at every login."""
    options = ppp_options(row) + ([] if profile["ipv6"] else ["noipv6"])
    if row.get("service-name"):
        # An entry for a user can be for one service only.
        options.append("set OPENROS_CALLED=" + row["service-name"])
    if local:
        # A user whose own profile has another address gets that one with the login.
        options.append(f"{local}:")
    for setting, name in (("session-timeout", "maxconnect"), ("idle-timeout", "idle")):
        if profile.get(setting):
            options.append(f"{name} {profile[setting]}")
    if profile.get("dns-server"):
        options.extend("ms-dns " + addr for addr in profile["dns-server"].split(","))
    if profile.get("wins-server"):
        options.extend("ms-wins " + addr for addr in profile["wins-server"].split(","))
    return ("call openros-pppoe\nauth\nrequire-mschap-v2\nrefuse-pap\nrefuse-eap\n"
            "hide-password\nnoipdefault\nnodefaultroute\nlcp-echo-failure 3\n"
            f"lcp-echo-interval {row['keepalive-timeout']}\n" + "".join(line + "\n" for line in options))


def _start(row, tables):
    if _running(row):
        return
    path = "/usr/sbin:/usr/bin:/sbin:/bin"
    server = shutil.which("pppoe-server", path=path)
    if not server or not shutil.which("pppd", path=path):
        raise ValueError("Install the PPP and RP-PPPoE components first")
    ports, room = _access_ports(row)
    access.configure_server()
    with access._locked():
        data = access._load()
        profile, local = _accounts(row, data), _local(row, data["tables"][access.PROFILE])
        access.private_records("PPPoE")
    folder, name = _folder(row), socket.gethostname()
    RUN.mkdir(mode=0o700, exist_ok=True)
    folder.mkdir(mode=0o700, exist_ok=True)
    net.atomic(folder / "options", _options(row, profile, local))
    net.atomic(folder / "sizes", f"mtu {min(row['max-mtu'], room)}\nmru {min(row['max-mru'], room)}\n")
    # Two servers on one interface must not give the same number to a session of one host.
    first = next(n for n, other in enumerate(tables[SERVER]) if other[".id"] == row[".id"]) * MOST
    argv = [server, "-F", "-k", "-q", SESSION, "-C", name, "-D", "-N", str(row["max-sessions"] or MOST), "-o", str(first),
            "-O", str(folder / "options")]
    if row.get("service-name"):
        argv += ["-S", row["service-name"]]
    for interface in ports:
        argv += ["-I", interface]
    if row.get("one-session-per-host"):
        argv += ["-x", "1"]
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               start_new_session=True, env={"PATH": path, "LC_ALL": "C", "OPENROS_SIZES": str(folder / "sizes")})
    try:
        net.atomic(folder / "owner", json.dumps({"pid": process.pid, "ports": _pinned(ports), "name": name}))
        time.sleep(0.2)
        if process.poll() is not None or not _running(row):
            raise ValueError(f"The PPPoE server does not start on {row['interface']}")
    except ERRORS:
        if process.poll() is None:
            process.terminate()
            process.wait(timeout=5)
        _stop(row)
        raise


def _begin(row, tables):
    """Start one server, or keep in words why it waits."""
    try:
        _start(row, tables)
        names.tell(_item(row))
    except ERRORS as exc:
        names.failed(_item(row), exc, "the PPPoE server does not start")


def _busy(row):
    """Whether a user is connected to this server."""
    options = os.fsencode(_folder(row) / "options")
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if (proc / "comm").read_text().strip() == "pppd" and options in (proc / "cmdline").read_bytes().split(b"\0"):
                return True
        except OSError:
            continue
    return False


def _current(row):
    """Whether a server still runs, on the interfaces that are there now and with the name of the router."""
    owner = _owner(row)
    if owner is None:
        return False
    os.close(owner[0])
    try:
        if owner[1]["ports"] != _pinned(_access_ports(row)[0]):
            return False
    except ERRORS:
        return False
    return owner[1]["name"] == socket.gethostname() or _busy(row)


def called():
    """These servers call nobody."""
    return []


def follow():
    """Start each server again that ended, or whose interface was made again."""
    if not DB.path.exists() or all(map(_current, _enabled(DB.load()))):
        return
    from openros_safemode import consistent
    with consistent(), provider.locked("network"), provider.locked(DB.name):
        tables = DB.load()
        for row in _enabled(tables):
            if not _current(row):
                _stop(row)
                _begin(row, tables)


def _apply(tables, previous):
    before, after = ({row[".id"]: row for row in _enabled(rows)} for rows in (previous, tables))
    same = {key for key in before.keys() & after.keys() if _settings(before[key]) == _settings(after[key])}
    for key in before.keys() - same:
        _stop(before[key])
        names.tell(_item(before[key]))
    for key in after.keys() - same:
        _begin(after[key], tables)


def change(path, verb, attrs):
    if path != SERVER:
        raise ValueError("Unsupported PPPoE menu")
    if verb == "add" and attrs.get("disabled", True) is not True:
        raise ValueError("Create the PPPoE server disabled and enable it separately")
    with provider.locked("network"):
        return DB.change(path, verb, attrs, apply=_apply)


def read(path):
    if path != SERVER:
        raise ValueError("Unsupported PPPoE menu")
    result = []
    for row in DB.read(path):
        running = not row["disabled"] and _running(row)
        state = "running" if running else "disabled" if row["disabled"] else names.why(None, 0, _item(row)) or "stopped"
        result.append({"default-profile": "default", "one-session-per-host": False,
                       "pool-prefix-length": 24, "accept-untagged": True, **row,
                       "access-interfaces": ",".join(sorted(_ports(row))),
                       "authentication": "mschap2", "accept-empty-service": True,
                       "last-address": str(_pool(row)[2]) if row.get("remote-address") else "",
                       "invalid": not row["disabled"] and not running, "running": running, "state": state})
    return result


def boot():
    if DB.path.exists():
        with provider.locked("network"), provider.locked(DB.name):
            tables = DB.load()
            for row in _enabled(tables):
                _begin(row, tables)
