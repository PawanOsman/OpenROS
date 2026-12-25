#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Boot two images that are wired to each other and let them work together.

    python3 oss/tests/test_pair_iso.py [--iso path/to/openros.iso] [--uefi]

Both get the lines that tools/reference_live.py gives two reference routers: addresses, OSPF, BGP, IS-IS, RIP, BFD, LDP,
PIM, tunnels, sign-ins, a hotspot and more. Then every session has to be up, also after both have started again, and each
menu has to list the properties that the reference lists for it.
"""
import argparse
import base64
import json
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
import zlib

from test_iso import CheckFailed, boot, default_iso, passed
from test_management_iso import upload

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import reference_live as live

# Secrets have a minimum length here.
WORD = "pair-only-1-pair-only-1-pair-only-1-pair"
# Where a line of the reference gets another one, and why.
OTHER = {
    # ldpd has no signaling with a VPLS ID.
    "vpls-id=1:1": "cisco-static-id=11",
    "vpls-id=7:7": "cisco-static-id=77",
    # The user of the L2TP session may have one session at a time.
    "eap-methods=eap-mschapv2 identity=um1": "eap-methods=eap-mschapv2 identity=um2",
}
# What a new OpenROS keeps closed until somebody says who may use it.
OPENED = f"""a /user-manager user add name=um2 password={WORD}
a /ip socks users add name=lab password={WORD}
a /ip socks access add src-address=10.0.0.0/8 action=allow
a /tool bandwidth-server set enabled=yes allowed-addresses4=10.0.0.0/8
ab /ip neighbor discovery-settings set discover-interface-list=all protocol=cdp,lldp,mndp"""
# Lines that this version refuses, with a part of the reason it gives.
REFUSED = {
    "/radius add service=login": "administrators sign in with the accounts of this router",
}
# No listing of OpenROS has a value of these.
SECRETS = {"password", "secret", "ipsec-secret", "auth-key", "enc-key", "shared-secret", "otp-secret", "private-key", "preshared-key"}
FAILED = []
# What has to be true: the router, a name, an expression.
SESSIONS = [line.split(" ", 2) for line in """
ab ospf :put ([:len [/routing/ospf/neighbor/find where state="Full"]] = 2)
ab bgp :put ([:len [/routing/bgp/session/find where established]] = 1)
ab isis :put ([:len [/routing/isis/neighbor/find where state="up"]] > 0)
ab rip :put ([:len [/routing/rip/neighbor/find]] = 1)
ab pim :put ([:len [/routing/pimsm/neighbor/find]] = 1)
ab bfd :put ([:len [/routing/bfd/session/find where state="up"]] > 0)
ab ldp :put ([:len [/mpls/ldp/neighbor/find where operational]] = 1)
ab ipsec :put ([:len [/ip/ipsec/active-peers/find where state="established"]] > 1)
a ppp :put ([:len [/ppp/active/find]] = 5)
b dhcp :put ([/ip/dhcp-client/get [find interface=ether3] status] = "bound")
b dhcpv6 :put ([:len [/ipv6/dhcp-client/find where status="bound"]] = 1)
ab vrrp :put ([:len [/interface/vrrp/find where name="vr1" (running or backup)]] = 1)
a names :put ([:resolve a.lab] = 10.9.0.2)
a loopbacks :put ([/ping 2.2.2.2 src-address=1.1.1.1 count=1] = 1)
a wireguard :put ([/ping 10.4.0.2 count=1] = 1)
a mesh :put ([/ping 10.5.0.2 count=1] = 1)
a vxlan :put ([/ping 10.6.0.2 count=1] = 1)
a dot1x :put ([:len [/interface/dot1x/server/active/find]] = 1)
""".strip().splitlines()]
PROGRAM = r'''import base64, json, os, secrets, subprocess, sys, time, zlib
sys.path.insert(0, "/usr/local/bin")
CLI, job = "/usr/local/bin/openros", json.load(open("/run/pair.json"))
environment = {**os.environ, "OPENROS_SAFE_OWNER": secrets.token_hex(32)}


def run(line, limit=60):
    try:
        done = subprocess.run([CLI, "script-eval", "--stdin"], input=line, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, errors="replace", timeout=limit, env=environment)
    except subprocess.TimeoutExpired:
        return False, "no answer within a minute"
    return done.returncode == 0, done.stdout.strip()


answer = {}
if job.get("lines"):
    answer["lines"] = [[line, *run(line)] for line in job["lines"]]
if job.get("wait"):
    open_, until = dict(job["wait"]), time.monotonic() + job["limit"]
    while open_ and time.monotonic() < until:
        for name, line in list(open_.items()):
            if run(line)[1].splitlines()[-1:] == ["true"]:
                del open_[name]
        time.sleep(1)
    answer["wait"] = sorted(open_)
for line, words in job.get("rules", ()):
    # A matcher that is refused is missing in the listing afterwards.
    worked, said = run(line + " ".join(words))
    while not worked and (refused := [word for word in words if word.split("=")[0] in said.replace("(", " ").split() or word in said]):
        words.remove(refused[0])
        worked, said = run(line + " ".join(words))
    answer.setdefault("rules", []).append([line, worked, said])
if job.get("copies"):
    import openros_engine
    for name in job["copies"]:
        spec = openros_engine.menus().get(name, {})
        if "disabled" not in spec.get("add", ()) or name.split("/")[0] in ("user", "system"):
            continue
        own = [row for row in openros_engine.live().table(name, True) if "true" not in (row.get("dynamic"), row.get("builtin"))]
        if own:
            # Some menus take no second item of the kind.
            run(f"/{name} add copy-from={own[0]['.id']} disabled=yes" + (" name=copy" if "name" in spec["add"] else ""))
if job.get("menus"):
    import openros_engine
    router, answer["menus"] = openros_engine.live(), {}
    for name in job["menus"]:
        try:
            answer["menus"][name] = router.table(name, True)
        except Exception as exc:
            answer["menus"][name] = f"{type(exc).__name__}: {exc}"
print("PAIR-BEGIN")
print(base64.b64encode(zlib.compress(json.dumps(answer, default=str).encode())).decode())
print("PAIR-END")
'''


def ask(guest, label, timeout=900, **job):
    upload(guest, "pair.json", json.dumps(job).encode())
    output = guest.check(label, "python3 -B /run/pair.py", timeout=timeout)
    found = re.search(r"PAIR-BEGIN\n(.*?)\nPAIR-END", output, re.S)
    if not found:
        raise CheckFailed(f"{label}: no answer")
    return json.loads(zlib.decompress(base64.b64decode(found[1])))


def spoken(text, name):
    """The lines of one router out of a text in which each line starts with the names of those it is for."""
    text = text.replace(live.WORD, WORD)
    for theirs, ours in OTHER.items():
        text = text.replace(theirs, ours)
    return [line.split(" ", 1)[1] for line in text.splitlines() if name in line.split(" ", 1)[0]]


def give(guests, label, text):
    faults = []
    for name, guest in guests.items():
        lines = spoken(text, name)
        for line, worked, said in ask(guest, label, lines=lines)["lines"] if lines else ():
            expected = next((part for start, part in REFUSED.items() if line.startswith(start)), None)
            if worked == (expected is not None) or expected and expected not in said:
                faults.append(f"{name}: {line.replace(WORD, 'WORD')}: {said.replace(WORD, 'WORD')[-200:] or 'was accepted'}")
    if faults:
        raise CheckFailed(f"{label}\n" + "\n".join(faults))
    passed(label)


def keys(guests):
    """Each end of the WireGuard tunnel gets the public key of the other."""
    found = {name: ask(guest, "public keys", lines=[":put [/interface/wireguard/get wg1 public-key]"])["lines"][0][2]
             for name, guest in guests.items()}
    for name, other, at in (("a", "b", 2), ("b", "a", 1)):
        ask(guests[name], "tunnel peer", lines=[
            f'/interface/wireguard/peers/add interface=wg1 public-key="{found[other]}" allowed-address=10.4.0.{at}/32 '
            f"endpoint-address=10.9.0.{at} endpoint-port=13231"])


def sessions(guests, when):
    waiting = {name: ask(guest, "sessions " + when, limit=150, wait=[[label, line] for names, label, line in SESSIONS if name in names])["wait"]
               for name, guest in guests.items()}
    if any(waiting.values()):
        raise CheckFailed(f"not up {when}: " + "; ".join(f"{name}: {' '.join(labels)}" for name, labels in waiting.items() if labels))
    passed(f"Every session is up {when}")


def properties(rows):
    return {key for row in rows for key in row if not key.startswith(("_", "."))} - SECRETS


def recording():
    return json.loads((ROOT / "docs/reference/live-7.24.8.json").read_text(encoding="utf-8"))["menus"]


def like_the_recording(guests):
    """The rules with every matcher that the reference took, and a disabled copy of an item in each menu."""
    lines, menus = [], recording()
    for name in (f"{family}/firewall/{table}" for family in ("ip", "ipv6") for table in ("filter", "nat", "mangle", "raw")):
        for at, matchers in enumerate(live.MATCHERS):
            took = next((row for row in menus.get(name, {}).get("a+", {}).get("rows", ()) if row.get("comment") == f"many{at}"), None)
            if took:
                if name.startswith("ipv6"):
                    matchers = matchers.replace("1.1.1.1", "fd01::1").replace("2.2.2.2", "fd01::2")
                lines.append([f"/{name.replace('/', ' ')} add chain=xy action=accept protocol=tcp comment=many{at} ",
                              [word for word in matchers.split() if word.split("=")[0] in took]])
    refused = [f"{line}: {said}" for line, worked, said in ask(guests["a"], "rules", rules=lines)["rules"] if not worked]
    for name, guest in guests.items():
        ask(guest, "copies", copies=[menu for menu, routers in sorted(menus.items()) if name in routers])
    if refused:
        raise CheckFailed("rules with every matcher\n" + "\n".join(refused))
    passed("Rules with every matcher, and a disabled copy in each menu")


def listings(guests):
    """Compare the names of the properties. Their values are those of another router."""
    recorded = recording()
    allowed = json.loads((Path(__file__).parent / "pair_differences.json").read_text(encoding="utf-8"))
    ours = {name: ask(guest, "listings", menus=sorted(recorded))["menus"] for name, guest in guests.items()}
    faults = []
    for menu, routers in sorted(recorded.items()):
        broken = [rows[menu] for rows in ours.values() if isinstance(rows[menu], str)]
        found = [row for rows in ours.values() if isinstance(rows[menu], list) for row in rows[menu]]
        wanted = [row for router in routers.values() for row in router["rows"]]
        known = allowed.get(menu, {})
        if broken:
            faults.append(f"{menu}: {broken[0]}")
        elif not found:
            if "empty" not in known:
                faults.append(f"{menu}: lists nothing")
        else:
            missing = properties(wanted) - properties(found) - set(known.get("missing", ()))
            # The copies above are disabled and have a name. The reference had none in some menus.
            more = properties(found) - properties(wanted) - {"disabled", "name"} - set(known.get("more", ()))
            if missing or more:
                faults.append(f"{menu}: " + " ".join([*sorted("-" + key for key in missing), *sorted("+" + key for key in more)]))
    if faults:
        raise CheckFailed("other properties than the reference lists\n" + "\n".join(faults))
    passed(f"{len(recorded)} menus list the properties of the reference")


def attempt(step, *args):
    """A step that fails leaves something to say for the ones after it."""
    try:
        step(*args)
    except CheckFailed as exc:
        FAILED.append(exc)
        print("FAIL", exc, file=sys.stderr, flush=True)


def free(count):
    held = [socket.create_server(("127.0.0.1", 0)) for _ in range(count)]
    ports = [link.getsockname()[1] for link in held]
    for link in held:
        link.close()
    return ports


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--iso", type=Path, default=default_iso(), help="defaults to the configured release")
    parser.add_argument("--uefi", action="store_true", help="boot with OVMF instead of BIOS")
    args = parser.parse_args()
    if not args.iso.is_file():
        parser.error("--iso must be a regular file")
    ports = free(len(live.LINKS))
    try:
        with (boot(args.iso.resolve(), args.uefi, wires=[("listen", port) for port in ports]) as a,
              boot(args.iso.resolve(), args.uefi, wires=[("connect", port) for port in ports]) as b):
            guests = {"a": a, "b": b}
            for guest in guests.values():
                upload(guest, "pair.py", PROGRAM.encode())
            attempt(give, guests, "Services that are closed on a new router", OPENED)
            for number, phase in enumerate(live.PHASES, 1):
                attempt(give, guests, f"Setup, part {number}", phase)
            attempt(keys, guests)
            attempt(sessions, guests, "after the setup")
            attempt(give, guests, "Further items, some of them disabled", live.MIXED)
            attempt(like_the_recording, guests)
            # The capture needs a TCP connection of its own. On a slow machine the sessions are quiet for these seconds.
            traffic = live.TRAFFIC.replace("a :delay 3s", 'a :do {/tool fetch url="http://10.9.0.2:8899/" keep-result=no} on-error={}\na :delay 1s')
            for name, guest in guests.items():
                ask(guest, "traffic", lines=spoken(traffic, name))
            attempt(listings, guests)
            attempt(give, guests, "The port of the 802.1X session is on again", "a /interface ethernet enable ether4")
            for guest in guests.values():
                guest.reboot()
                upload(guest, "pair.py", PROGRAM.encode())
            attempt(sessions, guests, "after both started again")
    except (CheckFailed, OSError, subprocess.CalledProcessError) as exc:
        FAILED.append(exc)
        print("FAIL", exc, file=sys.stderr)
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
