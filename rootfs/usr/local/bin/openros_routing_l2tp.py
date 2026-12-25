# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The L2TP server and the L2TP clients of the router, each with an xl2tpd of its own, inside IPsec or without it."""
from contextlib import suppress
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import stat
import subprocess
import time

import openros_access as access
import openros_ipsec as ipsec
import openros_network as net
import openros_names as names
import openros_ppp_dns as peer_dns
import openros_provider as provider
import openros_storage as storage
from openros_ppp_options import credential, device, keepalive, options as ppp_options, profile_lines, quoted

CLIENT = "interface/l2tp-client"
SERVER = "interface/l2tp-server/server"
SECRET = "interface/l2tp-server/l2tp-secret"
COMMON = ("#max-mtu #max-mru #mrru #keepalive-timeout ?use-ipsec ipsec-peer ipsec-secret !has-ipsec-secret ?challenge "
          "!running !status !authentication !l2tp-protocol-version !source-port !challenge-prefix")
SCHEMAS = {
    SERVER: ("set", "?enabled listen-address remote-address local-address ?one-session-per-host ?require-ipsec default-profile "
             "!active-sessions !protocol " + COMMON),
    CLIENT: (provider.EDIT, "*name *connect-to src-address *user *password ?disabled ?add-default-route "
             "#default-route-distance ?use-peer-dns ?random-source-port allow profile comment !password-set "
             "!rx-bytes !tx-bytes !actual-interface !mru " + COMMON),
    SECRET: (provider.EDIT, "*address local-name remote-name *secret !secret-set ?disabled !in-use !matched-host comment"),
}
SINGLE = {SERVER}
SECRET_FIELDS = {CLIENT: {"password", "ipsec-secret"}, SERVER: {"ipsec-secret"}, SECRET: {"secret"}}
HINTS = {
    SERVER: "Takes any client. With use-ipsec and an ipsec-secret only clients that know the secret get through, and their traffic is "
            "encrypted. With require-ipsec=no others get through too, without encryption. Without use-ipsec nothing is encrypted. With use-ipsec and no secret it has one fixed client inside a managed IPsec "
            "tunnel: set listen-address and remote-address to its local/remote host selectors. The server takes its own address from "
            "local-address or its PPP profile, and those of the users from their PPP secrets or the RADIUS server.",
    CLIENT: "Calls an L2TP server. With use-ipsec, set the ipsec-secret of the server, or select a managed IPsec peer protecting "
            "src-address and connect-to with exact /32 selectors. Without use-ipsec nothing is encrypted. The first client calls from "
            "port 1701 while no server is on, and every other one from a port of its own. Peer DNS goes to pppd only.",
    SECRET: "Optional second L2TP tunnel challenge. A host, a /24 to /32 subnet or 0.0.0.0/0 matches the protected peer, longest prefix first. Without names the key serves any xl2tpd hostname "
            "and use the same private 32–64 character key at both ends. Enable challenge on the peer to use it.",
}
DEFAULT = {"max-mtu": 1450, "max-mru": 1450, "keepalive-timeout": 30, "use-ipsec": False, "challenge": False}
# What the headers of a tunnel take of a frame, without and with IPsec.
HEADERS = {False: 40, True: 140}
DEFAULTS = {
    SERVER: {**DEFAULT, "enabled": False},
    CLIENT: {**DEFAULT, "keepalive-timeout": 60, "disabled": True, "use-peer-dns": False, "add-default-route": False},
    SECRET: {},
}
RUN = Path("/run/openros-l2tpv2")
BIN = Path("/usr/sbin/xl2tpd")
TABLE = "openros_l2tpv2"
# Where xl2tpd listens for the clients of every address of the router. RFC 7600 keeps this address out of all networks.
DUMMY = "192.0.0.8"
FILES = OPTIONS, CONF, AUTH, FIFO, PID, OWNER = "ppp.options", "xl2tpd.conf", "secrets", "control", "pid", "owner"
# A server may end a call and keep the tunnel. xl2tpd does not call again then, so after so many seconds it starts anew.
SILENCE = 40


def _host(value):
    addr = ip.IPv4Address(value)
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local or addr.is_reserved:
        raise ValueError("Choose a unicast L2TP IPv4 endpoint")
    return str(addr)


def _prefix(value):
    net = ip.IPv4Network(value)
    if not net.prefixlen:
        return net  # For every host that has no secret of its own.
    if net.prefixlen < 24:
        raise ValueError("Set an exact L2TP tunnel host, a range of /24 to /32, or 0.0.0.0/0 for all")
    _host(str(net.network_address))
    _host(str(net.broadcast_address))
    return net


def _far(value):
    """The server of a client: an address, or a DNS name as it was written."""
    if names.is_name(value):
        return value
    try:
        return _host(value)
    except ip.AddressValueError:
        raise ValueError(f"{value} is neither an IPv4 address nor a DNS name") from None


def _jobs(tables):
    """What is on: [(menu, row, own address, address or name of the other end, challenge)]. The server comes first."""
    rows = [(SERVER, r) for r in tables[SERVER] if r["enabled"]] + [(CLIENT, r) for r in tables[CLIENT] if not r["disabled"]]
    return [_job(tables, path, row) for path, row in rows]


def _job(tables, path, row):
    local, remote = (("listen-address", "remote-address") if path == SERVER else ("src-address", "connect-to"))
    if row.get("ipsec-secret") or not row["use-ipsec"]:
        # A client leaves from the address on the way to its server. A server waits for anyone, on all addresses.
        src = _host(row[local]) if row.get(local) else ""
        dst = _far(row[remote]) if row.get(remote) else ""
    else:
        src, dst = _host(row.get(local, "")), _far(row.get(remote, ""))
        provider.label(row.get("ipsec-peer"))
    if src and src == dst or path == SERVER and row.get("local-address") and _host(row["local-address"]) in (src, dst):
        raise ValueError("Use separate transport and PPP endpoint addresses")
    challenge = None
    if row["challenge"] and not names.is_name(dst):
        challenge = _challenge(tables, dst)
    elif row["challenge"] and names.current(dst):
        try:
            challenge = _challenge(tables, names.current(dst))
        except ValueError as exc:
            challenge = exc  # The name decides, and not the settings. _placed() tells it.
    return path, row, src, dst, challenge


def _challenge(tables, dst):
    if not dst:
        raise ValueError("A challenge needs the remote-address of the one client")
    choices = [s for s in tables[SECRET] if ip.IPv4Address(dst) in _prefix(s["address"])]
    challenge = max(choices, key=lambda s: _prefix(s["address"]).prefixlen, default=None)
    if challenge and challenge.get("disabled"):
        raise ValueError("The most specific L2TP challenge key is disabled")
    if not challenge:
        raise ValueError("Add an L2TP tunnel secret for this peer first")
    return challenge


def _validate(tables):
    if len(tables[CLIENT]) > 32 or len(tables[SECRET]) > 64:
        raise ValueError("Limit L2TP to 32 client definitions and 64 tunnel secrets")
    seen = set()
    for r in tables[SECRET]:
        if _prefix(r["address"]) in seen:
            raise ValueError("Address already has a tunnel secret")
        seen.add(_prefix(r["address"]))
        for field in ("local-name", "remote-name"):
            if r.get(field) and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,30}", r[field]):
                raise ValueError("Use short, literal L2TP hostnames")
        if len(access._credential(r["secret"], 32)) > 64:
            raise ValueError("L2TP challenge keys may contain up to 64 characters")
    for path in (SERVER, CLIENT):
        for r in tables[path]:
            for key in ("max-mtu", "max-mru"):
                net.number(r[key], 576, 1500)
            keepalive(r)
            ppp_options(r)
            if r.get("ipsec-peer"):
                provider.label(r["ipsec-peer"])
            if r.get("ipsec-secret") and not re.fullmatch(r"[ -~]{32,128}", r["ipsec-secret"]):
                raise ValueError("Use an ipsec-secret of 32–128 printable ASCII characters")
            if path == CLIENT and r["use-ipsec"] and not r.get("ipsec-secret") and not r.get("src-address"):
                raise ValueError("Set the ipsec-secret, or the src-address of an IPsec policy for the traffic to the server")
            for key in ("profile", "default-profile"):
                if r.get(key):
                    access._label(r[key], profile=True)
            for key in ("listen-address", "remote-address", "local-address", "src-address", "connect-to"):
                if r.get(key):
                    (_far if key == "connect-to" else _host)(r[key])
            if path == CLIENT:
                credential(r["user"], "user name")
                credential(r["password"], "password")
    sealed = [_sealed_name(path, row) for path, row, *_ in _jobs(tables) if _secret(row)]
    if len(set(sealed)) != len(sealed):
        raise ValueError("Two L2TP clients with an ipsec-secret need names that differ in the first 15 characters")


def _secret(row):
    return row["use-ipsec"] and row.get("ipsec-secret")


def _strict(path, row):
    """Whether cleartext is refused. A server can take both kinds of clients."""
    return row["use-ipsec"] and (path == CLIENT or row.get("require-ipsec", True))


def _sealed_name(path, row):
    """The name of the IPsec peer of a tunnel. The one for the server is the name it has on other routers."""
    return "l2tp-in-server" if path == SERVER else row["name"][:15]


DB = provider.Database("routing-l2tp", SCHEMAS, DEFAULTS, SINGLE, _validate, secrets_map=SECRET_FIELDS,
                       initial={SERVER: [{"default-profile": "default-encryption"}]})
validate_settings = DB.validate_settings


class NoWay(ValueError):
    """The server cannot be reached for now. The client starts when it can."""


def _source(dst):
    return _way(dst)[0]


def _way(dst):
    """The address of this router that the way to the server starts from, and the largest packet there."""
    try:
        routes = json.loads(net.command("ip", "-j", "-4", "route", "get", dst))
    except (ValueError, RuntimeError, OSError):
        routes = []
    if len(routes) != 1 or not routes[0].get("prefsrc") or routes[0].get("type", "unicast") != "unicast":
        raise NoWay("There is no way to the L2TP server")
    try:
        size = int((Path("/sys/class/net") / routes[0].get("dev", "lo") / "mtu").read_text())
    except (OSError, ValueError):
        size = 1500
    return routes[0]["prefsrc"], size


def _seal(jobs):
    """Tell IPsec which L2TP traffic a secret protects, for all tunnels that are on."""
    wanted = {}
    for path, row, src, dst, _ in jobs:
        if not _secret(row):
            continue
        if path == CLIENT and not src:
            try:
                src = (_owned(_folder(path, row)) or {}).get("src") or _source(names.current(dst) or "")
            except NoWay:
                continue  # follow() starts it when there is a way.
        wanted[_sealed_name(path, row)] = {"secret": row["ipsec-secret"], "remote": row.get("connect-to", dst), "protocols": ["udp"],
                                           "port": "1701", **({"local": src} if src else {}),
                                           **({} if _strict(path, row) else {"optional": True})}
    ipsec.tunnels("l2tp", wanted)


def secret_of(path, ident):
    """The ipsec-secret of an entry, for the history of changes. A client never gets it. The settings of the server have no number."""
    return next((row.get("ipsec-secret") for row in DB.load()[path] if path == SERVER or row[".id"] == ident), None)


def _reqid(path, row, src, dst):
    if not row["use-ipsec"]:
        return None
    if row.get("ipsec-secret"):
        found = ipsec.covering("l2tp", _sealed_name(path, row))
        if found is None:
            raise ValueError("IPsec does not run, or has another peer at this address, so the ipsec-secret cannot protect L2TP")
        return found
    found = ipsec.protecting(row["ipsec-peer"], src, dst)
    if found is None:
        raise ValueError("Use an enabled IPsec peer that is ready, with a policy for exactly these two addresses")
    return found


def _anywhere(path, src):
    """A server without an address of its own answers with the one that the client called."""
    return path == SERVER and not src


def _dialled(reqid):
    """The sessions of xl2tpd have a socket of their own in the kernel, which sends from the address that the daemon has or, without
    one, from the first of the router. So the daemon has an address that nobody else uses, and the connection table keeps
    the one that the client called. The rules of the administrator see only this one: it is put back before them, and for
    an answer this also looks for the route and the IPsec policy again. The kernel compares a packet with the selectors
    of its IPsec state when it reaches the socket, and it asks the connection table for the addresses, so nothing but
    destination NAT will do here.

    An entry of the connection table may end while the link is quiet, and a packet to the client would not make it again.
    So after a pause the address comes from a map of our own, until the client is heard again. Each address of the router
    has a zone of its own in the table. NAT decides once for each entry, and it would give a client that changes to another
    address a new port while the entry of the last call is there."""
    chain = f"add chain inet {TABLE} "
    rule = f"add rule inet {TABLE} "
    zone = "ct zone set jhash ip {} mod 65535 seed 0x1 offset 1"
    sealed = f"ipsec in reqid {reqid} " if reqid else ""
    answer = f"taken ct direction original ct reply ip saddr {DUMMY} "
    return [f"add map inet {TABLE} dialled {{ type ipv4_addr . inet_service : ipv4_addr; flags dynamic,timeout; timeout 1h; size 65535; }}",
            f"add set inet {TABLE} heard {{ type ipv4_addr . inet_service; flags dynamic,timeout; timeout 5s; size 65535; }}",
            chain + "apart { type filter hook prerouting priority -320; policy accept; }",
            rule + f"apart meta nfproto ipv4 udp dport 1701 fib daddr type local {sealed}{zone.format('daddr')}",
            chain + "called { type nat hook prerouting priority -99; policy accept; }",
            rule + f"called meta nfproto ipv4 udp dport 1701 fib daddr type local {sealed}dnat ip to {DUMMY}",
            chain + "shown { type filter hook input priority -160; policy accept; }",
            rule + f"shown ip daddr {DUMMY} ct direction original ct status dnat ip daddr set ct original ip daddr return",
            rule + f"shown ip daddr {DUMMY} counter drop",
            chain + "taken { type filter hook input priority 200; policy accept; }",
            # An update leaves the address of an entry that is there, and the client may call another one now.
            *(rule + answer + f"{when} delete @dialled {{ ip saddr . udp sport : ip daddr }}"
              for when in ("ct state new", "ip saddr . udp sport != @heard")),
            rule + answer + "update @heard { ip saddr . udp sport } "
            f"update @dialled {{ ip saddr . udp sport : ip daddr }} ip daddr set {DUMMY}",
            chain + "pause { type route hook output priority -320; policy accept; }",
            rule + f"pause ip saddr {DUMMY} udp sport 1701 ip daddr . udp dport != @heard "
            "ip saddr set ip daddr . udp dport map @dialled notrack",
            rule + f"pause ip saddr {DUMMY} udp sport 1701 ip saddr set ip daddr . udp dport map @dialled {zone.format('saddr')} "
            f"ip saddr set {DUMMY}",
            chain + "answer { type route hook output priority -190; policy accept; }",
            rule + f"answer ip saddr {DUMMY} ct direction reply ct status dnat update @heard {{ ip daddr . udp dport }} ip saddr set ct original ip daddr",
            rule + f"postrouting ip saddr {DUMMY} counter drop"]


def _dummy(verb):
    """Make the address one of the router, for programs of the router only. It is on no interface and in no list."""
    net.command("ip", "-4", "route", verb, "local", DUMMY + "/32", "dev", "lo", "table", "local")


def _table(path, row):
    return TABLE if path == SERVER else TABLE + "_" + row[".id"][1:].lower()


def _guard(table, src=None, dst=None, reqid=None, port=1701, anywhere=False):
    """Refuse cleartext of a protected tunnel even if the operator later stops the IPsec service."""
    tables = json.loads(net.command("nft", "-j", "list", "tables", "inet"))["nftables"]
    lines = []
    if any(obj.get("table", {}).get("name") == table for obj in tables):
        entries = json.loads(net.command("nft", "-j", "list", "table", "inet", table))["nftables"]
        if not any(obj.get("chain", {}).get("name") == "openros_l2tpv2_v1" for obj in entries):
            raise ValueError("L2TP protection table already in use")
        handle = net.number(next(x["table"]["handle"] for x in entries if "table" in x), 1, 2**64-1)
        lines.append(f"delete table inet handle {handle}")
    if reqid or anywhere:
        lines += [f"create table inet {table}", f"add chain inet {table} openros_l2tpv2_v1"]
        for hook, match, peer, side in (("input", "daddr", "saddr", "in"),
                                        ("postrouting", "saddr", "daddr", "out")):
            lines.append(f"add chain inet {table} {hook} {{ type filter hook {hook} priority -15; policy accept; }}")
            if not reqid:
                continue
            # Without an address it is the traffic of the router itself, and not what it forwards.
            ours = f"ip {match} {src}" if src else "meta nfproto ipv4" + " fib saddr type local" * (hook != "input")
            base = f"add rule inet {table} {hook} {ours} udp {match[0]}port {port}"
            there = f"ip {peer} {dst} " if dst else ""
            lines += [f"{base} {there}ipsec {side} reqid {reqid} return", f"{base} counter drop"]
        lines += _dialled(reqid) if anywhere else []
    if lines:
        net.command("nft", "-f", "-", stdin="\n".join(lines) + "\n")


def _server_accounts(row):
    """Write what pppd needs for the logins. A user without an own address here gets the one of the server at the other end."""
    with access._locked():
        access._commit(access._ppp_files(access._load()["tables"]))
        access.private_records("L2TP")


def _interface(row):
    return device(row["name"], "orlt" + row[".id"][1:].lower())


def _folder(path, row):
    return RUN / ("server" if path == SERVER else row[".id"][1:].lower())


def _options(path, row, dst):
    """What pppd reads at the start of each call."""
    room = (_way(dst)[1] if path == CLIENT else 1500) - HEADERS[row["use-ipsec"]]
    options = ["hide-password", "refuse-eap", "noipdefault", "lcp-echo-failure 3", f"lcp-echo-interval {row['keepalive-timeout']}",
               *(f"{word} {max(576, min(row['max-' + word], room))}" for word in ("mtu", "mru"))]
    if path == SERVER:
        options += ["call openros-l2tp", "auth", "require-mschap-v2", "refuse-pap", "nodefaultroute"]
    else:
        options += ["noauth", f"ifname {_interface(row)}", "user " + quoted(row["user"]), "password " + quoted(row["password"]),
                    "defaultroute" if row["add-default-route"] else "nodefaultroute"]
        if row["use-peer-dns"]:
            options.extend(peer_dns.options())
        if "allow" not in row:
            options += ["refuse-pap", "refuse-chap", "refuse-mschap"]
    profile = profile_lines(row, server=path == SERVER, local=row.get("local-address"))
    if path == SERVER and row.get("local-address") and f"{row['local-address']}:" not in profile:
        profile.append(f"{row['local-address']}:")
    return "\n".join(options + [line for line in ppp_options(row) if line not in options] + profile) + "\n"


def mru(folder):
    """The largest packet that the links of a program take, from what pppd reads."""
    try:
        found = re.search(r"^mru (\d+)$", (folder / OPTIONS).read_text(), re.M)
    except OSError:
        return None
    return int(found[1]) if found else None


def _write(job, port):
    path, row, src, dst, challenge = job
    folder = _folder(path, row)
    if _anywhere(path, src):
        src = DUMMY
    lines = ["[global]", *([f"listen-addr = {src}"] if src else []), f"port = {port}", f"auth file = {folder / AUTH}"]
    if path == SERVER:
        _server_accounts(row)
        lines += [*(["access control = yes", "[lns openros]", f"lac = {dst}"] if dst else ["[lns default]"]), "assign ip = no",
                  "require authentication = yes", "name = openros-l2tp"]
        if row.get("one-session-per-host"):
            lines.append("exclusive = yes")
    else:
        for _ in range(100):  # The link of the last session takes a moment to end.
            if not (Path("/sys/class/net")/_interface(row)).exists():
                break
            time.sleep(.1)
        else:
            raise ValueError("L2TP client device name is occupied")
        lines += ["[lac openros]", f"lns = {dst}:1701", "autodial = yes", "redial = yes", "redial timeout = 30"]
    auth = ""
    if challenge:
        hosts = [challenge.get(field) or "*" for field in ("local-name", "remote-name")]
        lines += ["challenge = yes"] + (["hostname = " + hosts[0]] if hosts[0] != "*" else [])
        auth = " ".join([*hosts, challenge["secret"]]) + "\n"
    lines += [f"pppoptfile = {folder / OPTIONS}"]
    net.atomic(folder / OPTIONS, _options(path, row, dst))
    net.atomic(folder / AUTH, auth)
    net.atomic(folder / CONF, "\n".join(lines) + "\n")


def _owned(folder):
    try:
        info = json.loads(storage._read(folder / OWNER, 1024))
        pid = net.number(info["pid"], 2, 2**31-1)
        proc = Path("/proc")/str(pid)
        if (proc/"exe").samefile(BIN) and (proc/"stat").read_text().rsplit(")", 1)[1].split()[19] == info["start"]:
            return info
    except (FileNotFoundError, ProcessLookupError):
        pass
    return None


def _stop(path, row, others=()):
    """End one tunnel. others: the tunnels that stay."""
    folder = _folder(path, row)
    owner = _owned(folder)
    if owner:
        fd = os.pidfd_open(owner["pid"])
        try:
            if owner != _owned(folder):
                raise ValueError("L2TP daemon ownership changed")
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            if not select.select([fd], [], [], 8)[0]:
                raise ValueError("Waiting for the managed L2TP daemon to stop")
        finally:
            os.close(fd)
    for name in FILES:
        (folder / name).unlink(missing_ok=True)
    _quiet.pop(row[".id"], None)
    _guard(_table(path, row))
    if path == SERVER:
        with suppress(ValueError):
            _dummy("del")
    _seal(others)


def _placed(job):
    """A client with the address that the name of its server has now, and the address that the way there starts from."""
    path, row, src, dst, challenge = job
    address = names.current(dst)
    if address is None:
        raise NoWay(names.why(dst))
    if address and address in (src, row.get("local-address")):
        raise ValueError("Use separate transport and PPP endpoint addresses")
    if isinstance(challenge, ValueError):
        raise challenge
    return path, row, src or (_source(address) if path == CLIENT else ""), address, challenge


def _directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("Choose a private root-owned runtime directory for the PPP credentials")


def _fixed(job, jobs):
    """Whether a client calls from port 1701. The server has that port, and two clients cannot share it."""
    if job[0] == SERVER:
        return True
    first = next((row[".id"] for path, row, *_ in jobs if path == CLIENT and not row.get("random-source-port")), None)
    return all(path != SERVER for path, *_ in jobs) and first == job[1][".id"]


def _start(job, jobs):
    """Start one of the tunnels that are on."""
    folder = _folder(*job[:2])
    if _owned(folder):
        raise ValueError("An OpenROS L2TP daemon is already active")
    if not BIN.is_file() or not Path("/usr/sbin/pppd").is_file():
        raise ValueError("The xl2tpd and ppp packages are required")
    fixed, others = _fixed(job, jobs), [other for other in jobs if other[1] is not job[1]]
    job = _placed(job)
    path, row, src, dst, _ = job
    _seal([job, *others])
    try:
        reqid = _reqid(path, row, src, dst)
    except ValueError:
        _seal(others)
        raise
    _directory(RUN)
    _directory(folder)
    for name in (PID, FIFO):
        (folder / name).unlink(missing_ok=True)
    proc = None
    try:
        port = 1701 if fixed else 49152 + secrets.randbelow(16384)
        _write(job, port)
        _guard(_table(path, row), src, dst, reqid if _strict(path, row) else None, port, _anywhere(path, src))
        if _anywhere(path, src):
            _dummy("replace")
        proc = subprocess.Popen([str(BIN), "-D", "-c", str(folder / CONF), "-s", str(folder / AUTH),
                                 "-C", str(folder / FIFO), "-p", str(folder / PID)], start_new_session=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                umask=0o077, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
        start = Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        for _ in range(50):
            if proc.poll() is not None or (folder / FIFO).is_fifo():
                break
            time.sleep(.05)
        if proc.poll() is not None or not (folder / FIFO).is_fifo():
            raise ValueError("The L2TP program does not start. Another program may have UDP port 1701")
        net.atomic(folder / OWNER, json.dumps({"pid": proc.pid, "start": start, "reqid": reqid, "src": src, "dst": dst,
                                              "path": path, ".id": row[".id"], "port": port}))
    except Exception:
        if proc and proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=8)
        _stop(path, row, others)
        raise


def _settings(job):
    return [{key: value for key, value in job[1].items() if key != "comment"}, *job[2:4],
            job[4] if not isinstance(job[4], ValueError) else None]


def _apply(tables, old):
    accounts = access._load()["tables"]
    for path in (SERVER, CLIENT):
        for row in tables[path]:
            profile_lines(row, server=path == SERVER, local=row.get("local-address"), tables=accounts)
    before, after = ({(job[0], job[1][".id"]): job for job in _jobs(rows)} for rows in (old, tables))
    jobs = list(after.values())
    changed = {key for key in before.keys() & after.keys() if _settings(before[key]) != _settings(after[key])}
    for key in before.keys() & after.keys() - changed:
        owner = _owned(_folder(key[0], after[key][1]))
        if owner and owner["port"] == 1701 and not _fixed(after[key], jobs):
            changed.add(key)
    for key in before.keys() - after.keys() | changed:
        _stop(*before[key][:2], [job for other, job in after.items() if other not in changed])
        names.tell(_item(before[key]))
    for key, job in after.items():
        if key not in before or key in changed:
            try:
                _start(job, jobs)
            except NoWay:
                pass  # follow() starts it.


def _item(job):
    return "l2tp server" if job[0] == SERVER else "l2tp " + job[1]["name"]


def called():
    """The name of the server of a client that is on, for openros_names."""
    return [(row["connect-to"], 4) for row in DB.load()[CLIENT] if not row["disabled"] and names.is_name(row["connect-to"])]


# {client: since when it has no call}
_quiet = {}


def _silent(row, folder):
    """Whether a client has had no call for a while. pppd runs from the start of a call."""
    options = os.fsencode(folder / OPTIONS)
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if (proc / "comm").read_text().strip() == "pppd" and options in (proc / "cmdline").read_bytes().split(b"\0"):
                _quiet.pop(row[".id"], None)
                return False
        except OSError:
            continue
    return time.monotonic() - _quiet.setdefault(row[".id"], time.monotonic()) > SILENCE


def follow():
    """Start what ended, a client whose server cannot be reached until now, and one again when the way there begins at
    another address or the name of the server has another one."""
    if not DB.path.is_file():
        return
    from openros_safemode import consistent
    failed = None
    with consistent(), provider.locked(DB.name):
        jobs = _jobs(DB.load())
        for job in jobs:
            path, row = job[:2]
            folder = _folder(path, row)
            owner = _owned(folder)
            try:
                placed = _placed(job)
                if (owner and (path == SERVER or owner.get("dst") == placed[3] and owner.get("src") == placed[2]
                               and not _silent(row, folder))):
                    # A changed PPP profile counts from the next call on.
                    options = _options(path, row, placed[3])
                    if options != (folder / OPTIONS).read_text():
                        net.atomic(folder / OPTIONS, options)
                    names.tell(_item(job))
                    continue
            except NoWay:
                continue  # The program calls again by itself when the way is back.
            except ValueError as exc:
                names.failed(_item(job), exc)
                failed = exc
                continue
            try:
                if owner:
                    _stop(path, row, [other for other in jobs if other[1] is not row])
                _start(job, jobs)
                names.tell(_item(job))
            except NoWay:
                pass
            except ValueError as exc:
                names.failed(_item(job), exc)
                failed = exc
    if failed:
        raise failed


def read(path):
    with provider.locked(DB.name):
        tables = DB.load()
        rows = [DB.public(path, row) for row in tables[path]]
        jobs = {job[1][".id"]: job for job in _jobs(tables) if job[0] == path or path == SECRET}
        if path == SECRET:
            using = {job[-1][".id"]: job for job in jobs.values() if isinstance(job[-1], dict)}
            return [{"disabled": False, **r, "secret-set": True, "in-use": r[".id"] in using,
                     "matched-host": names.current(using[r[".id"]][3]) if r[".id"] in using else ""} for r in rows]
        private = {row[".id"] for row in tables[path] if row.get("ipsec-secret")}
        for row in rows:
            row["has-ipsec-secret"] = row[".id"] in private
            enabled = row["enabled"] if path == SERVER else not row["disabled"]
            owner = _owned(_folder(path, row)) if enabled else None
            running = bool(owner)
            if running:
                row["source-port"] = owner.get("port", 1701)
                if isinstance(jobs[row[".id"]][-1], dict):
                    row["challenge-prefix"] = str(_prefix(jobs[row[".id"]][-1]["address"]))
            waits = names.why(row.get("connect-to"), 4, _item((path, row)))
            state = ("disabled" if not enabled else waits if waits else
                     "stopped" if path == SERVER or row.get("src-address") else "no way to the server")
            if path == CLIENT:
                row["password-set"] = True
                if running:
                    dev = _interface(row)
                    connected = (Path("/sys/class/net")/dev/"ifindex").exists()
                    state = "interface present" if connected else "dialing"
                    if connected:
                        row["actual-interface"] = dev
                        if size := mru(_folder(path, row)):
                            row["mru"] = size
                        for direction in ("rx", "tx"):
                            try:
                                f = Path("/sys/class/net") / dev / "statistics" / (direction + "_bytes")
                                row[direction + "-bytes"] = int(f.read_text())
                            except (OSError, ValueError):
                                pass
            else:
                row["protocol"] = "l2tpv2"
                if running:
                    from openros_ppp_tunnels import _pppd_rows
                    row["active-sessions"] = sum(1 for _ in _pppd_rows("l2tp"))
                    state = "listening"
            row.update({"running": running, "status": state, "l2tp-protocol-version": "l2tpv2",
                        "authentication": row.get("allow", "mschap2")})
        return rows


def change(path, verb, attrs):
    if path == CLIENT and verb == "add":
        attrs = {"profile": "default-encryption", **attrs}
    return DB.change(path, verb, attrs, apply=_apply)


def check_detach(devices, *, port_only=False):
    if DB.path.exists() and not port_only:
        for row in DB.load()[CLIENT]:
            if not row["disabled"] and _interface(row) in devices:
                raise ValueError("Disable the L2TP client before removing this interface")


def boot():
    if DB.path.is_file():
        with provider.locked(DB.name):
            jobs, failed = _jobs(DB.load()), None
            for job in jobs:
                if not _owned(_folder(*job[:2])):
                    try:
                        _start(job, jobs)
                    except NoWay:
                        pass  # An address or a route can come later. follow() starts it then.
                    except ValueError as exc:
                        names.failed(_item(job), exc)
                        failed = exc
            if failed:
                raise failed
