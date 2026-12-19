# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""One dedicated xl2tpd LAC or LNS inside a managed IKEv2 host-to-host policy."""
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
import openros_provider as provider
import openros_storage as storage
from openros_ppp_options import options as ppp_options, profile_lines

CLIENT = "interface/l2tp-client"
SERVER = "interface/l2tp-server/server"
SECRET = "interface/l2tp-server/l2tp-secret"
COMMON = ("#max-mtu #max-mru #mrru #keepalive-timeout ?use-ipsec ipsec-peer ?challenge "
          "!running !status !authentication !l2tp-protocol-version !source-port !challenge-prefix")
SCHEMAS = {
    SERVER: ("set", "?enabled listen-address remote-address local-address ?one-session-per-host default-profile "
             "!active-sessions !protocol " + COMMON),
    CLIENT: (provider.EDIT, "*name *connect-to *src-address *user *password ?disabled ?add-default-route "
             "#default-route-distance ?use-peer-dns ?random-source-port allow profile comment !password-set "
             "!rx-bytes !tx-bytes !actual-interface " + COMMON),
    SECRET: (provider.EDIT, "*address *local-name *remote-name *secret !secret-set ?disabled !in-use !matched-host comment"),
}
SINGLE = {SERVER}
SECRET_FIELDS = {CLIENT: {"password"}, SECRET: {"secret"}}
HINTS = {
    SERVER: "One fixed IPv4 LAC inside a managed IPsec tunnel. Set listen-address and remote-address to its "
            "local/remote host selectors, and local-address for the PPP endpoint. Configure local L2TP subscribers "
            "with fixed addresses first. Keep disabled while editing.",
    CLIENT: "One active L2TPv2 client or server. Select a managed IPsec peer protecting src-address and connect-to "
            "with exact /32 selectors. Optional random source port. Peer DNS goes to pppd only.",
    SECRET: "Optional second L2TP tunnel challenge. A host or /24 to /32 subnet matches the protected peer, longest prefix first. Match both xl2tpd hostnames "
            "and use the same private 32–64 character key at both ends. Enable challenge on the peer to use it.",
}
DEFAULT = {"max-mtu": 1360, "max-mru": 1360, "keepalive-timeout": 15, "use-ipsec": True, "challenge": False}
DEFAULTS = {
    SERVER: {**DEFAULT, "enabled": False},
    CLIENT: {**DEFAULT, "disabled": True, "use-peer-dns": False, "add-default-route": False},
    SECRET: {},
}
RUN = Path("/run/openros-l2tpv2")
OWNER = RUN / "owner"
BIN = Path("/usr/sbin/xl2tpd")
TABLE = "openros_l2tpv2"
OPTIONS, CONF, AUTH, FIFO, PID = [RUN/name for name in ("ppp.options", "xl2tpd.conf", "secrets", "control", "pid")]


def _host(value):
    addr = ip.IPv4Address(value)
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast or addr.is_link_local or addr.is_reserved:
        raise ValueError("Choose a unicast L2TP IPv4 endpoint")
    return str(addr)


def _prefix(value):
    net = ip.IPv4Network(value)
    if net.prefixlen < 24:
        raise ValueError("Set an exact L2TP tunnel host or /24 to /32 range")
    _host(str(net.network_address))
    _host(str(net.broadcast_address))
    return net


def _active(tables):
    active = [(SERVER, r) for r in tables[SERVER] if r["enabled"]]
    active += [(CLIENT, r) for r in tables[CLIENT] if not r["disabled"]]
    if len(active) > 1:
        raise ValueError("Select one L2TP client or server on UDP 1701")
    if not active:
        return None
    path, row = active[0]
    local, remote = (("listen-address", "remote-address") if path == SERVER else ("src-address", "connect-to"))
    src, dst = _host(row.get(local, "")), _host(row.get(remote, ""))
    if src == dst or path == SERVER and _host(row.get("local-address", "")) in (src, dst):
        raise ValueError("Use separate transport and PPP endpoint addresses")
    provider.label(row.get("ipsec-peer"))
    challenge = None
    if row["challenge"]:
        choices = [s for s in tables[SECRET] if ip.IPv4Address(dst) in _prefix(s["address"])]
        challenge = max(choices, key=lambda s: _prefix(s["address"]).prefixlen, default=None)
        if challenge and challenge.get("disabled"):
            raise ValueError("The most specific L2TP challenge key is disabled")
        if not challenge:
            raise ValueError("Add an L2TP tunnel secret for this peer first")
    return path, row, src, dst, challenge


def _validate(tables):
    if len(tables[CLIENT]) > 32 or len(tables[SECRET]) > 64:
        raise ValueError("Limit L2TP to 32 client definitions and 64 tunnel secrets")
    seen = set()
    for r in tables[SECRET]:
        if _prefix(r["address"]) in seen:
            raise ValueError("Address already has a tunnel secret")
        seen.add(_prefix(r["address"]))
        for field in ("local-name", "remote-name"):
            if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,30}", r[field]):
                raise ValueError("Use short, literal L2TP hostnames")
        if len(access._credential(r["secret"], 32)) > 64:
            raise ValueError("L2TP challenge keys may contain up to 64 characters")
    for path in (SERVER, CLIENT):
        for r in tables[path]:
            for key in ("max-mtu", "max-mru"):
                net.number(r[key], 576, 1460)
            net.number(r["keepalive-timeout"], 5, 300)
            ppp_options(r)
            if not r["use-ipsec"]:
                raise ValueError("This provider requires IPsec traffic protection")
            if r.get("ipsec-peer"):
                provider.label(r["ipsec-peer"])
            for key in ("profile", "default-profile"):
                if r.get(key):
                    access._label(r[key])
            for key in ("listen-address", "remote-address", "local-address", "src-address", "connect-to"):
                if key in r:
                    _host(r[key])
            if path == CLIENT:
                if r.get("allow", "mschap2") not in ("mschap2", "chap", "chap,mschap2", "mschap2,chap"):
                    raise ValueError("Choose MS-CHAPv2, CHAP or both within the protected transport")
                access._label(r["user"])
                access._credential(r["password"], 12)
    _active(tables)


DB = provider.Database("routing-l2tp", SCHEMAS, DEFAULTS, SINGLE, _validate, secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def _reqid(row, src, dst):
    with ipsec._locked() as data:
        peer = next((p for p in data["tables"][ipsec.PEER] if p["name"] == row["ipsec-peer"]), None)
        if (not data.get("enabled") or not ipsec.ike.running() or not peer or peer["disabled"]
                or ip.ip_network(peer["local-ts"]) != ip.ip_network(src)
                or ip.ip_network(peer["remote-ts"]) != ip.ip_network(dst)):
            raise ValueError("Use an enabled managed IKEv2 peer with matching /32 traffic selectors")
        return ipsec.ike.reqid(peer)


def _guard(src=None, dst=None, reqid=None, port=1701):
    """Refuse cleartext even if the operator later stops the IPsec service."""
    tables = json.loads(net.command("nft", "-j", "list", "tables", "inet"))["nftables"]
    lines = []
    if any(obj.get("table", {}).get("name") == TABLE for obj in tables):
        entries = json.loads(net.command("nft", "-j", "list", "table", "inet", TABLE))["nftables"]
        if not any(obj.get("chain", {}).get("name") == "openros_l2tpv2_v1" for obj in entries):
            raise ValueError("L2TP protection table already in use")
        handle = net.number(next(x["table"]["handle"] for x in entries if "table" in x), 1, 2**64-1)
        lines.append(f"delete table inet handle {handle}")
    if src:
        lines += [f"create table inet {TABLE}", f"add chain inet {TABLE} openros_l2tpv2_v1"]
        for hook, match, peer, side in (("input", "daddr", "saddr", "in"),
                                        ("postrouting", "saddr", "daddr", "out")):
            lines.append(f"add chain inet {TABLE} {hook} {{ type filter hook {hook} priority -15; policy accept; }}")
            base = f"add rule inet {TABLE} {hook} ip {match} {src} udp {match[0]}port {port}"
            lines += [f"{base} ip {peer} {dst} ipsec {side} reqid {reqid} return", f"{base} counter drop"]
    if lines:
        net.command("nft", "-f", "-", stdin="\n".join(lines) + "\n")


def _server_accounts(row):
    from openros_ppp_tunnels import pppd_bindings
    with access._locked():
        tables = access._load()["tables"]
        bindings = pppd_bindings()
        if tables[access.AAA][0]["use-radius"]:
            raise ValueError("This L2TP server requires local PPP secrets")
        subscribers = [access._effective(r, tables) for r in tables[access.SECRET]
                       if not r["disabled"] and r["service"] in ("l2tp", "any")
                       and not bindings.get(("l2tp", r["name"]), {}).get("disabled")]
        if not subscribers:
            raise ValueError("Configure at least one enabled PPP secret for service=l2tp")
        used = {row[k] for k in ("local-address", "listen-address", "remote-address")}
        for user in subscribers:
            remote = _host(user.get("remote-address", ""))
            if (user.get("local-address") and user["local-address"] != row["local-address"]) or remote in used:
                raise ValueError("Use one common local PPP address and distinct subscriber addresses")
            used.add(remote)
        access._commit(access._ppp_files(tables))
        secrets = storage._read(access.PPP / "chap-secrets")
        if (not secrets.startswith(access.START) or access.END not in secrets or
                any(s.strip() and not s.lstrip().startswith(b"#") for s in secrets.partition(access.END)[2].splitlines())):
            raise ValueError("Unmanaged CHAP entries conflict with L2TP subscriber authentication")


def _interface(row):
    return "orlt" + row[".id"][1:].lower()


def _write(job, port):
    path, row, src, dst, challenge = job
    lines = ["[global]", f"listen-addr = {src}", f"port = {port}", f"auth file = {AUTH}"]
    options = ["hide-password", "refuse-pap", "refuse-eap", "noipv6", "noipdefault",
               "lcp-echo-failure 3", f"lcp-echo-interval {row['keepalive-timeout']}",
               f"mtu {row['max-mtu']}", f"mru {row['max-mru']}"]
    if path == SERVER:
        _server_accounts(row)
        lines += ["access control = yes", "[lns openros]", f"lac = {dst}", "assign ip = no",
                  f"local ip = {row['local-address']}", "require authentication = yes", "name = openros-l2tp"]
        options += ["call openros-l2tp", "auth", "require-mschap-v2", "nodefaultroute"]
        if row.get("one-session-per-host"):
            lines.append("exclusive = yes")
    else:
        if (Path("/sys/class/net")/_interface(row)).exists():
            raise ValueError("L2TP client device name is occupied")
        lines += ["[lac openros]", f"lns = {dst}:1701", "autodial = yes", "redial = yes", "redial timeout = 30"]
        options += ["noauth", "refuse-mschap", f"ifname {_interface(row)}",
                    f'user "{row["user"]}"', f'password "{row["password"]}"',
                    "defaultroute" if row["add-default-route"] else "nodefaultroute"]
        if row["use-peer-dns"]:
            options.append("usepeerdns")
        if "allow" not in row:
            options.append("refuse-chap")
    auth = ""
    if challenge:
        lines += ["challenge = yes", "hostname = " + challenge["local-name"]]
        auth = "{local-name} {remote-name} {secret}\n".format(**challenge)
    lines += [f"pppoptfile = {OPTIONS}"]
    profile = profile_lines(row, server=path == SERVER, local=row.get("local-address"))
    net.atomic(OPTIONS, "\n".join(options + ppp_options(row) + profile) + "\n")
    net.atomic(AUTH, auth)
    net.atomic(CONF, "\n".join(lines) + "\n")


def _owned():
    try:
        info = json.loads(storage._read(OWNER, 1024))
        pid = net.number(info["pid"], 2, 2**31-1)
        proc = Path("/proc")/str(pid)
        if (proc/"exe").samefile(BIN) and (proc/"stat").read_text().rsplit(")", 1)[1].split()[19] == info["start"]:
            return info
    except (FileNotFoundError, ProcessLookupError):
        pass
    return None


def _stop():
    owner = _owned()
    if owner:
        fd = os.pidfd_open(owner["pid"])
        try:
            if owner != _owned():
                raise ValueError("L2TP daemon ownership changed")
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            if not select.select([fd], [], [], 8)[0]:
                raise ValueError("Waiting for the managed L2TP daemon to stop")
        finally:
            os.close(fd)
    for path in (OWNER, PID, FIFO, AUTH, OPTIONS, CONF):
        path.unlink(missing_ok=True)
    _guard()


def _start(job):
    path, row, src, dst, _ = job
    if _owned():
        raise ValueError("An OpenROS L2TP daemon is already active")
    if not BIN.is_file() or not Path("/usr/sbin/pppd").is_file():
        raise ValueError("The xl2tpd and ppp packages are required")
    reqid = _reqid(row, src, dst)
    RUN.mkdir(mode=0o700, exist_ok=True)
    info = RUN.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("Choose a private root-owned runtime directory for the PPP credentials")
    for file in (PID, FIFO):
        file.unlink(missing_ok=True)
    proc = None
    try:
        port = 49152 + secrets.randbelow(16384) if row.get("random-source-port") else 1701
        _write(job, port)
        _guard(src, dst, reqid, port)
        proc = subprocess.Popen([str(BIN), "-D", "-c", str(CONF), "-s", str(AUTH),
                                 "-C", str(FIFO), "-p", str(PID)], start_new_session=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                umask=0o077, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
        start = Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        for _ in range(50):
            if proc.poll() is not None or FIFO.is_fifo():
                break
            time.sleep(.05)
        if proc.poll() is not None or not FIFO.is_fifo():
            raise ValueError("L2TP startup failed. Check protected local IP and UDP 1701 availability")
        net.atomic(OWNER, json.dumps({"pid": proc.pid, "start": start, "reqid": reqid,
                                     "path": path, ".id": row[".id"], "port": port}))
    except Exception:
        if proc and proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=8)
        _stop()
        raise


def _apply(tables, old):
    accounts = access._load()["tables"]
    for path in (SERVER, CLIENT):
        for row in tables[path]:
            profile_lines(row, server=path == SERVER, local=row.get("local-address"), tables=accounts)
    before, after = _active(old), _active(tables)
    if before and after:
        if before != after:
            raise ValueError("Disable the L2TP endpoint before changing active credentials or settings")
        return
    if after:
        _start(after)
    elif before:
        _stop()


def read(path):
    with provider.locked(DB.name):
        tables = DB.load()
        rows = [DB.public(path, row) for row in tables[path]]
        job = _active(tables)
        if path == SECRET:
            return [{"disabled": False, **r, "secret-set": True,
                     "matched-host": job[3] if job and job[-1] and job[-1][".id"] == r[".id"] else "",
                     "in-use": bool(job and job[-1] and job[-1][".id"] == r[".id"])} for r in rows]
        owner = _owned()
        for row in rows:
            enabled = row["enabled"] if path == SERVER else not row["disabled"]
            running = bool(enabled and owner and owner["path"] == path and owner[".id"] == row[".id"])
            if running:
                row["source-port"] = owner.get("port", 1701)
                if job and job[-1]:
                    row["challenge-prefix"] = str(_prefix(job[-1]["address"]))
            state = "disabled" if not enabled else "stopped"
            if path == CLIENT:
                row["password-set"] = True
                if running:
                    dev = _interface(row)
                    connected = (Path("/sys/class/net")/dev/"ifindex").exists()
                    state = "interface present" if connected else "dialing"
                    if connected:
                        row["actual-interface"] = dev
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
    return DB.change(path, verb, attrs, apply=_apply)


def check_detach(devices, *, port_only=False):
    if DB.path.exists() and not port_only:
        for row in DB.load()[CLIENT]:
            if not row["disabled"] and _interface(row) in devices:
                raise ValueError("Disable the L2TP client before removing this interface")


def boot():
    if DB.path.is_file():
        with provider.locked(DB.name):
            job = _active(DB.load())
            if job and not _owned():
                _start(job)
