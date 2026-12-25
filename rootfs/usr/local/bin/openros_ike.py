# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Exclusive strongSwan process and fail-closed selectors for managed IPsec policies."""
import json
import os
from pathlib import Path
import select
import signal
import socket
import struct
import subprocess
import time

import openros_network as net

# The build that systemd distributions ship runs without systemd as well.
BINARIES = tuple(map(Path, ("/usr/lib/ipsec/charon", "/usr/sbin/charon-systemd")))
VICI = Path("/run/charon.vici")
RUN = Path("/run/openros-ipsec")
OWNER = RUN / "owner"
TABLE = "openros_ike_guard"
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "SWANCTL_DIR": str(RUN)}
MAX_REPLY = 1 << 20


def reqid(row):
    # Keep a dedicated request ID range separate from auto-assigned IDs.
    return 0x30000000 | (int(row[".id"][1:], 16) & 0x0fffffff)


def _binary():
    return next((path for path in BINARIES if path.is_file()), BINARIES[-1])


def _owned():
    try:
        owner = json.loads(OWNER.read_text())
        pid = owner["pid"]
        proc = Path("/proc") / str(pid)
        if (proc/"exe").samefile(_binary()) and (proc/"stat").read_text().split()[21] == owner["birth"]:
            return pid
    except (FileNotFoundError, ProcessLookupError):
        pass
    return None


def running():
    return bool(_owned() and VICI.is_socket())


def _pack(message):
    parts = []
    for key, value in message.items():
        name = key.encode("ascii")
        name = bytes([len(name)]) + name
        if isinstance(value, dict):
            parts += [b"\1", name, _pack(value), b"\2"]
        elif isinstance(value, (list, tuple)):
            parts += [b"\4", name]
            for item in value:
                item = str(item).encode()
                parts += [b"\5", struct.pack("!H", len(item)), item]
            parts.append(b"\6")
        else:
            value = str(value).encode()
            parts += [b"\3", name, struct.pack("!H", len(value)), value]
    return b"".join(parts)


def _unpack(data):
    root, at = {}, 0
    stack, items = [root], None

    def take(size):
        nonlocal at
        if at + size > len(data):
            raise ValueError("Short IPsec service reply")
        at += size
        return data[at - size:at]

    def text(width):
        return take(int.from_bytes(take(width), "big")).decode("utf-8", "replace")
    while at < len(data):
        kind = take(1)[0]
        if kind == 1:
            section = {}
            stack[-1][text(1)] = section
            stack.append(section)
        elif kind == 2 and len(stack) > 1:
            stack.pop()
        elif kind == 3:
            key = text(1)
            stack[-1][key] = text(2)
        elif kind == 4:
            items = stack[-1][text(1)] = []
        elif kind == 5 and items is not None:
            items.append(text(2))
        elif kind == 6:
            items = None
        else:
            raise ValueError("Unexpected IPsec service reply")
    return root


def ask(command, message=None, event=None, timeout=4):
    """One request to our IKE daemon. Returns its reply and the events that it streamed before."""
    if not running():
        raise ValueError("The IPsec service is not running")

    def send(kind, name, body=b""):
        packet = bytes([kind, len(name)]) + name.encode("ascii") + body
        conn.sendall(struct.pack("!I", len(packet)) + packet)

    def receive():
        def exact(size):
            data = bytearray()
            while len(data) < size:
                chunk = conn.recv(size - len(data))
                if not chunk:
                    raise ValueError("The IPsec service closed the connection")
                data += chunk
            return bytes(data)
        size = int.from_bytes(exact(4), "big")
        if not 0 < size <= MAX_REPLY:
            raise ValueError("Unexpected IPsec service reply")
        data = exact(size)
        if data[0] == 7:
            return 7, _unpack(data[2 + data[1]:])
        return data[0], _unpack(data[1:])
    events = []
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(timeout)
            conn.connect(str(VICI))
            if event:
                send(3, event)
                if receive()[0] != 5:
                    raise ValueError("The IPsec service does not support this request")
            send(0, command, _pack(message or {}))
            while True:
                kind, reply = receive()
                if kind == 1:
                    return reply, events
                if kind != 7:
                    raise ValueError("The IPsec service does not support this request")
                events.append(reply)
    except OSError:
        raise ValueError("The IPsec service does not answer") from None


def _stop():
    pid = _owned()
    if pid is not None:
        fd = os.pidfd_open(pid)
        try:
            if pid != _owned():
                raise ValueError("IPsec process ownership changed")
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            poll = select.poll()
            poll.register(fd, select.POLLIN)
            if not poll.poll(5000):
                raise ValueError("Waiting for managed IPsec to stop")
        finally:
            os.close(fd)
    OWNER.unlink(missing_ok=True)


def _load():
    result = subprocess.run(["swanctl", "--load-all", "--clear", "--file", str(RUN / "swanctl.conf"),
                             "--noprompt", "--uri", "unix://" + str(VICI)],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=8, env=ENV)
    if result.returncode or not running():
        raise ValueError("Unable to load the managed IPsec configuration")


def _foreign():
    """Whether a daemon that we did not start answers. One that died leaves its socket behind."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(2)
            conn.connect(str(VICI))
        return True
    except (FileNotFoundError, ConnectionRefusedError):
        VICI.unlink(missing_ok=True)
        return False
    except OSError:
        return True


def _settings(cookies):
    # The servers a tunnel assigns go to openros_ipsec_dns, and not over the router's resolv.conf.
    return ("include /etc/strongswan.conf\ncharon {\n  cookie_threshold = %d\n  plugins {\n    resolve {\n      load = no\n    }\n"
            "    updown {\n      dns_handler = yes\n    }\n  }\n}\n" % cookies)


def _start(cookies):
    if _foreign():
        raise ValueError("Another strongSwan service is running")
    net.atomic(RUN / "strongswan.conf", _settings(cookies))
    proc = subprocess.Popen([str(_binary())], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True, umask=0o077,
                            env={**{key: ENV[key] for key in ("PATH", "LC_ALL")}, "STRONGSWAN_CONF": str(RUN / "strongswan.conf")})
    try:
        birth = Path(f"/proc/{proc.pid}/stat").read_text().split()[21]
        net.atomic(OWNER, json.dumps({"pid": proc.pid, "birth": birth}))
        for _ in range(100):
            if proc.poll() is not None:
                break
            if running():
                break
            time.sleep(.05)
        if not running():
            raise ValueError("The local IPsec daemon did not start")
        _load()
    except BaseException:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)
        OWNER.unlink(missing_ok=True)
        raise


def _match(policy, outbound):
    """nftables terms for the traffic of a policy in one direction."""
    src, dst = (policy["local"], policy["remote"]) if outbound else (policy["remote"], policy["local"])
    family = "ip6" if src.version == 6 else "ip"
    terms = [f"{family} saddr {src} {family} daddr {dst}"]
    if policy["protocol"]:
        terms.append(f"meta l4proto {policy['protocol']}")
    ports = policy["local-port"], policy["remote-port"]
    for word, port in zip(("sport", "dport"), ports if outbound else ports[::-1]):
        if port:
            terms.append(f"th {word} {port}")
    if policy.get("own") and outbound:
        terms.append("fib saddr type local")
    return " ".join(terms)


def protect(policies):
    """Let the traffic of enabled policies pass inside IPsec only, whether or not the daemon runs. An optional policy is that
    of a server which takes clients without IPsec too."""
    if not policies and not (RUN/"guard").exists():
        return
    lines = []
    objects = json.loads(net.command("nft", "-j", "list", "tables", "inet"))["nftables"]
    if any(x.get("table", {}).get("name") == TABLE for x in objects):
        entries = json.loads(net.command("nft", "-j", "list", "table", "inet", TABLE))["nftables"]
        if not any(x.get("chain", {}).get("name") == "openros_ike_v1" for x in entries):
            raise ValueError("Reserved IPsec table already in use")
        handle = net.number(next(x["table"]["handle"] for x in entries if "table" in x), 1, 2**64-1)
        lines.append(f"delete table inet handle {handle}")
    if policies:
        lines.extend([f"create table inet {TABLE}", f"add chain inet {TABLE} openros_ike_v1"])
        translated = [policy for policy in policies if policy.get("translated")]
        for hook in ("postrouting", "input", "forward", *(["translated"] if translated else ())):
            # What gets the address of a tunnel from the source NAT meets its policy after that.
            place, order = ("postrouting", 110) if hook == "translated" else (hook, -10)
            lines.append(f"add chain inet {TABLE} {hook} {{ type filter hook {place} priority {order}; policy accept; }}")
            outbound = place == "postrouting"
            rule = f"add rule inet {TABLE} {hook}"
            groups, needed = {}, set()
            for policy in translated if hook == "translated" else policies:
                if policy.get("own") and hook == "forward":
                    continue  # A server of this router has no part in what others send through it.
                if not policy.get("optional"):
                    needed.add(_match(policy, outbound))
                groups.setdefault(_match(policy, outbound), []).append(reqid(policy))
                # Selectors may include the endpoints themselves. What the daemons
                # exchange, and the sealed packets, are not subject to the policy.
                if hook != "forward" and policy["carrier"]:
                    here, there = policy["carrier"]
                    family = "ip6" if there.version == 6 else "ip"
                    side = [("daddr", there), ("saddr", here)] if outbound else [("saddr", there), ("daddr", here)]
                    ends = " ".join(f"{family} {word} {addr}" for word, addr in side if addr)
                    lines.append(f"{rule} {ends} meta l4proto {{ 50, 51 }} return")
                    lines.append(f"{rule} {ends} udp {'sport' if outbound else 'dport'} {{ 500, 4500 }} return")
            direction = "out" if outbound else "in"
            # Distinct pinned peers sharing one responder VIP pool have the
            # same outer bounds and distinct XFRM request IDs. Check every
            # authorized SA before dropping all unmatched traffic.
            for match, allowed in groups.items():
                for identifier in allowed:
                    lines.append(f"{rule} {match} ipsec {direction} reqid {identifier} return")
                if match in needed:
                    lines.append(f"{rule} {match} counter drop")
            for policy in translated if hook == "forward" else ():
                # The answers have the address of the user again by now.
                lines.append(f"{rule} ip saddr {policy['remote']} ct reply ip daddr {policy['local']} ipsec in reqid {reqid(policy)} return")
            # A dynamic CHILD selector must remain within the configured
            # envelope even when a remote peer declines its proposed VIP.
            for identifiers in groups.values():
                for identifier in identifiers:
                    lines.append(f"{rule} ipsec {direction} reqid {identifier} counter drop")
        net.atomic(RUN/"guard", "1\n")
    if lines:
        net.command("nft", "-f", "-", stdin="\n".join(lines)+"\n")
    if not policies:
        (RUN/"guard").unlink(missing_ok=True)


def apply(policies, connect, changed=True, cookies=20):
    """Guard the policies first, then bring the daemon to the staged configuration. Never stop one launched elsewhere.

    cookies: the half open connections from which on a caller must show with a cookie that its address is real."""
    if not connect:
        _stop()
        protect(policies)
        return
    protect(policies)
    file = RUN / "strongswan.conf"
    # The daemon reads this file only when it starts.
    if running() and file.is_file() and file.read_text() == _settings(cookies):
        if not changed:
            return
        try:
            # Peers that did not change keep their tunnels.
            _load()
            return
        except (ValueError, subprocess.TimeoutExpired):
            _stop()
    else:
        _stop()
    _start(cookies)
