# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The interface of a PPP user has the name of the user's entry in /interface pppoe-server, l2tp-server, pptp-server or
sstp-server, so that rules, addresses, routes and queues can use that name and wait for the user.

pppd asks for the name before the link goes up. accel-ppp cannot ask anybody, so settle() renames its interfaces a moment
after they came, and until then gate() lets nothing through that belongs to a user with an entry. The former name stays as
the second name of the interface, since the program of the session goes on using it.

pppd runs this file for every login. It loads other modules only where it needs them."""
import json
import os
import re
import signal
import socket
import subprocess
import syslog
import time
from contextlib import suppress
from pathlib import Path

FILE = Path("/etc/openros/ppp-tunnels.json")
SYS = Path("/sys/class/net")
RUN = Path("/run/openros-tunnels")
ENTRIES = {f"interface/{service}-server": service for service in ("pppoe", "l2tp", "pptp", "sstp")}
# The names that the programs give, in each service.
BORN = {**dict.fromkeys(("pppoe", "l2tp"), re.compile(r"ppp\d{1,8}")),
        **{service: re.compile(rf"or{service}\d{{1,8}}") for service in ("pptp", "sstp")}}
ANY = re.compile("|".join(sorted({pattern.pattern for pattern in BORN.values()})))
TABLE = "openros_ppp_names"
ERRORS = (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError)


def _run(*args, **more):
    return subprocess.run(args, capture_output=True, text=True, timeout=10, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}, **more)


def _tables():
    try:
        return json.loads(FILE.read_text())["tables"]
    except FileNotFoundError:
        return {}


def named(row):
    """Whether the interface of the user can have the name of the entry. Linux takes at most 15 characters, and no spaces."""
    from openros_ppp_options import device
    return bool(device(row.get("name", ""), ""))


def names(tables):
    """The names of the entries that are names of interfaces, whether the users are there or not."""
    return {row["name"] for menu in ENTRIES for row in tables.get(menu, ()) if named(row)}


def entry(tables, service, user, called=""):
    """The entry of a user who signed in. called: the service-name of the PPPoE server."""
    return next((row for row in tables.get(f"interface/{service}-server", ()) if row["user"] == user and not row.get("disabled")
                 and (not row.get("service") or called in ("", row["service"]))), None)


# ---- the two names of an interface ----
# {name: (number, name that the program gave)}
_born = {}


def born(name):
    """The name that the program of a session knows its interface by. Another interface has only the one."""
    if not name or "/" in name or ANY.fullmatch(name):
        return name
    try:
        index = int((SYS / name / "ifindex").read_text())
        if _born.get(name, (0,))[0] != index:
            _born.clear()
            _born[name] = index, name
            for link in json.loads(_run("ip", "-j", "link", "show", "type", "ppp").stdout or "[]"):
                other = next((other for other in link.get("altnames", ()) if ANY.fullmatch(other)), link["ifname"])
                _born[link["ifname"]] = link["ifindex"], other
    except (OSError, ValueError, subprocess.SubprocessError):
        return name
    return _born[name][1]


def present(name):
    """The name an interface has now, from either of its names."""
    try:
        return socket.if_indextoname(socket.if_nametoindex(name))
    except OSError:
        return name


def give(device, name):
    """Give the interface of a session its other name. False when another session has that one."""
    if (SYS / name).exists():
        if born(name) == name:
            raise ValueError(f"another interface has the name {name}")
        return False
    if (holder := present(name)) != name:
        # A former name that a program still looks for.
        _run("ip", "link", "property", "del", "dev", holder, "altname", name)
    done = _run("ip", "link", "set", "dev", device, "name", name)
    if done.returncode:
        if (SYS / name).exists():
            return False
        raise ValueError(done.stderr.strip()[:200] or f"{device} cannot be renamed")
    done = _run("ip", "link", "property", "add", "dev", name, "altname", device)
    if done.returncode:
        # Without it nobody would find the program of the session again.
        _run("ip", "link", "set", "dev", name, "name", device)
        raise ValueError(done.stderr.strip()[:200] or f"{name} cannot keep its former name")
    return True


def arrive():
    """For pppd, at a login."""
    device, user, service = (os.environ.get(key, "") for key in ("IFNAME", "PEERNAME", "OPENROS_SERVICE"))
    try:
        if service not in BORN or not BORN[service].fullmatch(device):
            return
        row = entry(_tables(), service, user, os.environ.get("OPENROS_CALLED", ""))
        if row and named(row):
            give(device, row["name"])
    except ERRORS as exc:
        # The rules for this user name an interface that is not there. So nothing may pass by them.
        syslog.openlog("pppd", syslog.LOG_PID, syslog.LOG_DAEMON)
        syslog.syslog(syslog.LOG_WARNING, f"no link for user {user}: its interface did not get the name of its entry: {exc}")
        os.kill(int(os.environ["PPPD_PID"]), signal.SIGTERM)


# ---- names that the listings have and Linux has not ----
TOO_LONG = "Linux takes at most 15 letters, digits, dots, dashes and underscores for the name of an interface"
PLACES = re.compile(r"(?:^|-)interfaces?$|^(?:gateway|target|dst|parent|slaves)$")
SESSION = re.compile(r"<(pppoe|l2tp|pptp|sstp|ovpn|ppp)-(.+)>")


class Unusable(ValueError):
    """An interface that the listings name and that cannot be used by itself."""


def _guest(name):
    """The server of a user of OpenVPN, by the name of the user's entry or session. None for another name."""
    from openros_ovpn import BIND, DB, read
    session = SESSION.fullmatch(name)
    if session:
        return next((row["server"] for row in read(BIND) if row.get("name") == name), None) if session[1] == "ovpn" else None
    return next((row["server"] for row in DB.load()[BIND] if row.get("name") == name), None)


def why_not(key, value):
    """Why a setting cannot name an interface that is in the listing, or None. Without this a rule for one user would match
    nothing, or the next user who gets the same device."""
    if not PLACES.search(key):
        return None
    for name in re.findall(r"<[^<>]+>|[^,!%/@]+", value):
        if (SYS / name).exists() or re.fullmatch(r"[\d.:a-fA-F]+", name):
            continue
        session = SESSION.fullmatch(name)
        if session and session[1] not in ("ovpn", "ppp"):
            return (f"This interface is there only until the user goes. /interface {session[1]}-server add name=NAME user=USER "
                    f"{'service=SERVICE ' if session[1] == 'pppoe' else ''}gives it a lasting name")
        try:
            if server := _guest(name) or session and session[1] == "ovpn" and "the name of the server":
                return f"The users of an OpenVPN server share its interface. Use {server} for all of them, or the address of the user"
        except ERRORS:
            pass
        if any(row.get("name") == name and not row.get("disabled") and not named(row) for rows in _tables().values() for row in rows):
            return f"{TOO_LONG}. Give the entry such a name first"
    return None


def device(name):
    """The device that a listing shows under another name, such as <pppoe-user>. For a command that acts now."""
    if not name or "/" in name or (SYS / name).exists():
        return name
    try:
        if server := _guest(name):
            raise Unusable(f"the users of an OpenVPN server share its interface. Use {server}")
        from openros_engine import session_names
        return next((device for device, other in session_names().items() if other == name), name)
    except Unusable:
        raise
    except ERRORS:
        return name


# ---- sessions that are there ----
def _open(service):
    """[(user, service-name, device)] of the users who are connected."""
    import openros_ppp_tunnels as tunnels
    if service in tunnels.SERVER_FOR:
        return [(row["user"], "", row["interface"]) for row in tunnels._sessions(service)]
    return [(row["user"], row["service"] if service == "pppoe" else "", row.get("actual-interface", row["interface"]))
            for row in tunnels._pppd_rows(service)]


def _up(name):
    try:
        return int((SYS / name / "flags").read_text(), 16) & 1
    except (OSError, ValueError):
        return False


# The entries whose users were there at the last look.
_there = set()


def settle(every=False, patience=1):
    """Give sessions the names of their entries: those of accel-ppp, and one that waited for the end of an earlier session
    of the same user. every: also one that was there before its entry."""
    rows = {(service, row["name"]) for menu, service in ENTRIES.items() for row in _tables().get(menu, ())
            if not row.get("disabled") and named(row)}
    there = {item for item in rows if (SYS / item[1]).exists()}
    ended = _there - there
    _there.clear()
    _there.update(there)
    waiting = {item[0] for item in rows - there if every or item in ended or BORN[item[0]] is not BORN["pppoe"]}
    until = time.monotonic() + patience
    while waiting:
        found = {service: {path.name for path in SYS.iterdir() if BORN[service].fullmatch(path.name) and _up(path.name)}
                 for service in waiting}
        late = False
        for service, devices in found.items():
            if not devices:
                continue
            for user, called, device in _open(service):
                if device in devices:
                    devices.discard(device)
                    _settle(service, user, called, device)
            # accel-ppp lists a session a moment after its interface came.
            late = late or bool(devices) and BORN[service] is not BORN["pppoe"]
        if not late or time.monotonic() >= until:
            return
        time.sleep(.1)


def _settle(service, user, called, device):
    from openros_provider import locked
    with locked("ppp-tunnels"):
        row = entry(_tables(), service, user, called)
        if row and named(row) and not (SYS / row["name"]).exists():
            try:
                give(device, row["name"])
            except ERRORS as exc:
                syslog.syslog(syslog.LOG_WARNING, f"The interface of the {service} user {user} did not get the name {row['name']}: {exc}")


def left(before, after):
    """{(service, former name, name now)} of the entries whose users have to call again: the entry is gone or off, or it has
    another name or user."""
    found = set()
    for menu, service in ENTRIES.items():
        now = {row[".id"]: row for row in after.get(menu, ())}
        for row in before.get(menu, ()):
            other = now.get(row[".id"], {})
            if named(row) and not row.get("disabled") and (other.get("disabled") or any(
                    (row.get(key) or "") != (other.get(key) or "") for key in ("name", "user", "service"))):
                found.add((service, row["name"], other.get("name") or row["name"]))
    return found


def release(before, after):
    """End the sessions of the entries that changed, as RouterOS does."""
    import openros_access as access
    import openros_ppp_tunnels as tunnels
    for service, former, name in left(before, after):
        device = next((name for name in (former, name) if (SYS / name).exists() and BORN[service].fullmatch(born(name))), None)
        if not device:
            continue
        try:
            if service in tunnels.SERVER_FOR:
                for session in tunnels._sessions(service):
                    if session["interface"] == device:
                        tunnels._terminate(service, session)
                continue
            owner = access.pppd_owner(device)
            if owner and owner[0] == service:
                handle = os.pidfd_open(owner[1])
                try:
                    if access.pppd_owner(device) == owner:
                        signal.pidfd_send_signal(handle, signal.SIGTERM)
                finally:
                    os.close(handle)
        except (FileNotFoundError, ProcessLookupError):
            continue  # It has ended.
        except ERRORS as exc:
            syslog.syslog(syslog.LOG_WARNING, f"The session on {device} goes on with its former name: {exc}")


# ---- until the name is there ----
def gate():
    """Stop the packets of the users of accel-ppp who have an entry, as long as their interface lacks its name."""
    tables, held = _tables(), {}
    for service in ("pptp", "sstp"):
        users = {row["user"] for row in tables.get(f"interface/{service}-server", ()) if not row.get("disabled") and named(row)}
        with suppress(FileNotFoundError):
            rows = [line.split() for line in (RUN / service / "accounts").read_text().splitlines()] if users else ()
            if found := sorted({row[3] for row in rows if row[0] in users}):
                held[service] = found
    text = f"table inet {TABLE}\ndelete table inet {TABLE}\n"
    if held:
        text += f"table inet {TABLE} {{\n" + "".join(
            f"set {service} {{ type ipv4_addr; elements = {{ {', '.join(addresses)} }} }}\n" for service, addresses in held.items())
        for chain, hook, priority, match, side in (("arriving", "prerouting", -310, "iifname", "saddr"),
                                                   ("leaving", "postrouting", -310, "oifname", "daddr")):
            text += f"chain {chain} {{ type filter hook {hook} priority {priority}; policy accept;\n" + "".join(
                f'{match} "or{service}*" ip {side} @{service} drop\n' for service in held) + "}\n"
        text += "}\n"
    done = _run("nft", "-f", "-", input=text)
    if done.returncode and held:
        raise ValueError("The kernel did not take the rules for the users who have an entry")


if __name__ == "__main__":
    arrive()
