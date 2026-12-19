# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Exclusive strongSwan process and fail-closed selectors for managed IKEv2 peers."""
import json
import ipaddress
import os
from pathlib import Path
import select
import signal
import subprocess
import time

import openros_network as net

CHARON = Path("/usr/lib/ipsec/charon")
VICI = Path("/run/charon.vici")
RUN = Path("/run/openros-ipsec")
OWNER = RUN / "owner"
TABLE = "openros_ike_guard"


def reqid(peer):
    # Keep a dedicated request ID range separate from auto-assigned IDs.
    return 0x30000000 | (int(peer[".id"][1:], 16) & 0x0fffffff)


def _owned():
    try:
        owner = json.loads(OWNER.read_text())
        pid = owner["pid"]
        proc = Path("/proc") / str(pid)
        if (proc/"exe").samefile(CHARON) and (proc/"stat").read_text().split()[21] == owner["birth"]:
            return pid
    except (FileNotFoundError, ProcessLookupError):
        pass
    return None


def running():
    return bool(_owned() and VICI.is_socket())


def _stop():
    pid = _owned()
    if pid is not None:
        fd = os.pidfd_open(pid)
        try:
            if pid != _owned():
                raise ValueError("IKEv2 process ownership changed")
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            poll = select.poll()
            poll.register(fd, select.POLLIN)
            if not poll.poll(5000):
                raise ValueError("Waiting for managed IKEv2 to stop")
        finally:
            os.close(fd)
    OWNER.unlink(missing_ok=True)


def _start():
    if VICI.exists() or Path("/run/charon.pid").exists():
        raise ValueError("Another strongSwan service or socket is present")
    proc = subprocess.Popen([str(CHARON)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, start_new_session=True, umask=0o077,
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    try:
        birth = Path(f"/proc/{proc.pid}/stat").read_text().split()[21]
        net.atomic(OWNER, json.dumps({"pid": proc.pid, "birth": birth}))
        for _ in range(60):
            if proc.poll() is not None:
                break
            if running():
                break
            time.sleep(.05)
        if not running():
            raise ValueError("The local IKEv2 daemon did not start")
        result = subprocess.run(["swanctl", "--load-all", "--file", str(RUN / "swanctl.conf"),
                                 "--noprompt", "--uri", "unix://" + str(VICI)],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=8)
        if result.returncode or not running():
            raise ValueError("Unable to load the managed IKEv2 configuration")
    except BaseException:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)
        OWNER.unlink(missing_ok=True)
        raise


def _peers(data):
    return [r for r in data["tables"]["ip/ipsec/peer"] if not r["disabled"]] if data.get("enabled") else []


def protect(data):
    peers = _peers(data)
    if not peers and not (RUN/"guard").exists():
        return
    lines = []
    objects = json.loads(net.command("nft", "-j", "list", "tables", "inet"))["nftables"]
    if any(x.get("table", {}).get("name") == TABLE for x in objects):
        entries = json.loads(net.command("nft", "-j", "list", "table", "inet", TABLE))["nftables"]
        if not any(x.get("chain", {}).get("name") == "openros_ike_v1" for x in entries):
            raise ValueError("Reserved IKEv2 table already in use")
        handle = net.number(next(x["table"]["handle"] for x in entries if "table" in x), 1, 2**64-1)
        lines.append(f"delete table inet handle {handle}")
    if peers:
        lines.extend([f"create table inet {TABLE}", f"add chain inet {TABLE} openros_ike_v1"])
        for hook in ("postrouting", "input", "forward"):
            lines.append(f"add chain inet {TABLE} {hook} {{ type filter hook {hook} priority -10; policy accept; }}")
            outbound = hook == "postrouting"
            pairs = {}
            for peer in peers:
                pair = tuple(str(ipaddress.ip_network(peer[k])) for k in ("local-ts", "remote-ts"))
                pairs.setdefault(pair, []).append(reqid(peer))
            # Distinct pinned peers sharing one responder VIP pool have the
            # same outer bounds and distinct XFRM request IDs. Check every
            # authorized SA before dropping all unmatched traffic.
            for (local, remote), allowed in pairs.items():
                src, dst = (local, remote) if outbound else (remote, local)
                family = "ip6" if ":" in src else "ip"
                direction = "out" if outbound else "in"
                match = f"add rule inet {TABLE} {hook} {family} saddr {src} {family} daddr {dst}"
                for identifier in allowed:
                    lines.append(f"{match} ipsec {direction} reqid {identifier} return")
                lines.append(f"{match} counter drop")
            # A dynamic CHILD selector must remain within the configured
            # envelope even when a remote peer declines its proposed VIP.
            for identifiers in pairs.values():
                for identifier in identifiers:
                    lines.append(f"add rule inet {TABLE} {hook} ipsec {direction} reqid {identifier} counter drop")
        net.atomic(RUN/"guard", "1\n")
    if lines:
        net.command("nft", "-f", "-", stdin="\n".join(lines)+"\n")
    if not peers:
        (RUN/"guard").unlink(missing_ok=True)


def apply(data):
    # Retain guards through a reload. Never stop a daemon launched elsewhere.
    if _peers(data):
        protect(data)
        _stop()
        _start()
    else:
        _stop()
        protect(data)
