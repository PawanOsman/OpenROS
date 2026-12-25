# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What a packet looked like when it arrived: the port of a bridge, and its priority on the wire.

Neither is left when the rules of the IP firewall see the packet, and the marks of a packet belong to the user. Two other
places are free. A packet that has reached the router does not need the destination in its Ethernet header any more, so the
answer is written there. A frame that only passes the bridge needs that address, but nobody looks at its priority on the
way, so there it is a part of the priority, until the frame leaves.

A frame that passes the bridge comes to the IP firewall only with use-ip-firewall of the bridge settings, as on the original.
One for the router itself always does. Nothing of this is in the kernel while no rule asks for it."""
from contextlib import contextmanager
import fcntl
import json
from pathlib import Path
import re
import subprocess

import openros_firewall_rules as rules

STATE = Path("/run/openros-firewall-ports.json")
CALLED, TAGGED = (Path("/proc/sys/net/bridge") / name for name in ("bridge-nf-call-iptables", "bridge-nf-filter-vlan-tagged"))
LINKS, VLANS = Path("/sys/class/net"), Path("/proc/net/vlan")
BRIDGE, INET = "bridge openros_ports", "inet openros_ports"
# The address reads 02:4f, the port, the priority, 52:53. The priority reads 5a, the port in, the port out, the priority.
FRAME, OURS = 0x5A000000, 0xFF000000


def address(port, priority):
    return f"02:4f:{port:02x}:{priority:02x}:52:53"


def _on(path):
    try:
        return path.read_text().strip() == "1"
    except OSError:
        return False


@contextmanager
def _locked():
    """The rules of the two address families are written under locks of their own."""
    with STATE.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _saved():
    try:
        found = json.loads(STATE.read_text())
        return found if isinstance(found, dict) else {}
    except (OSError, ValueError):
        return {}


def tables(numbers, priority):
    """The two tables. numbers: the number of each port a rule names. priority: whether a rule looks at the priority."""
    lines = [f"destroy table {BRIDGE}", f"destroy table {INET}"]
    if not priority and not numbers:
        return lines
    marked, called = f"meta priority & {OURS:#x}", _on(CALLED)
    kinds = "ip, ip6, vlan" if _on(TAGGED) else "ip, ip6"
    codes = ", ".join(f"{FRAME | port << 16 | n:#x} : {address(port, n)}" for port in (0, *sorted(numbers.values())) for n in range(8))
    lines += _written(BRIDGE, {
        "come { type filter hook prerouting priority -10; }": [
            "ether type != { ip, ip6, vlan, 0x8864 } accept",
            *([f"vlan pcp {n} meta priority set 0:{n}" for n in range(1, 8)] if priority else []),
            *(f'iifname "{name}" ether type {{ {kinds} }} meta priority set meta priority & 0x7 | {FRAME | port << 16:#x} accept'
              for name, port in sorted(numbers.items())),
            f"meta priority set meta priority & 0x7 | {FRAME:#x}"],
        "up { type filter hook input priority -10; }": [
            f"{marked} != {FRAME:#x} accept",
            # A device above the bridge with an address of its own finds its frames by that address.
            f"meta pkttype {{ {_kept()} }} ether daddr set meta priority map {{ {codes} }}",
            "meta priority set meta priority & 0x7"],
        "through { type filter hook forward priority -10; }": [
            f'{marked} == {FRAME:#x} oifname "{name}" meta priority set meta priority & 0xffff00ff | {port << 8:#x} accept'
            for name, port in sorted(numbers.items()) if called],
        # With the setting the IP firewall still looks at a frame that leaves, and gives the priority back after that.
        **({} if called else {"away { type filter hook postrouting priority 300; }": [f"{marked} == {FRAME:#x} meta priority set meta priority & 0x7"]})})
    codes = ", ".join(f"0:{n:x} : {address(0, n)}" for n in range(64))
    chains = {"arrived { type filter hook prerouting priority -400; }": [
                  f"{marked} == {FRAME:#x} accept", 'iifname "lo" accept', "ether daddr & ff:ff:00:00:ff:ff == 02:4f:00:00:52:53 accept",
                  f"ether daddr set meta priority map {{ {codes} }}", 'meta iifkind "vlan" meta priority set 0:0'],
              "leaving { type filter hook postrouting priority 110; }": [f"{marked} == {FRAME:#x} meta priority set meta priority & 0x7"]}
    return lines + _written(INET, chains)


def _kept():
    """The frames whose address can go. The copies of a broadcast for the devices above a bridge still need it."""
    above = any("macvlan" in (path / "uevent").read_text() for path in LINKS.glob("*/upper_*") if (path / "uevent").exists())
    return "host" if above else "host, broadcast, multicast"


def _written(table, chains):
    return [f"add table {table}", *(f"add chain {table} {head}" for head in chains),
            *(f"add rule {table} {head.partition(' ')[0]} {text}" for head, texts in chains.items() for text in texts)]


def follow(family, plan):
    """Keep what the rules of one address family ask for."""
    wanted, nothing = {"ports": sorted(plan.ports), "priority": plan.priority}, {"ports": [], "priority": False}
    if wanted == nothing and not STATE.exists():
        return
    with _locked():
        saved = _saved()
        if saved.get(str(family), nothing) != wanted:
            saved[str(family)] = wanted
            _load(saved)


def refresh():
    """Follow the settings of the bridges and new VLAN interfaces."""
    if STATE.exists():
        with _locked():
            _load(_saved())


def _load(saved):
    parts = [saved.get(family, {}) for family in ("4", "6")]
    names = sorted({name for part in parts for name in part.get("ports", ())})
    priority = any(part.get("priority") for part in parts)
    lines = tables(rules.port_numbers(names), priority)
    if saved.get("tables") != lines:
        done = subprocess.run(["nft", "-f", "-"], input="\n".join(lines) + "\n", capture_output=True, text=True)
        if done.returncode:
            raise ValueError("the kernel rejected the rules for bridge ports: " + done.stderr.strip()[:200])
        saved["tables"] = lines
    if priority or saved.get("vlans"):
        _tagged(priority)
        saved["vlans"] = priority
    staged = STATE.with_suffix(".tmp")
    staged.write_text(json.dumps(saved))
    staged.replace(STATE)


def _tagged(keep):
    """A VLAN interface forgets the priority of a tag unless it is told to keep it."""
    for path in VLANS.glob("*"):
        if path.name != "config" and ("1:1 " in re.sub(r"(?s).*INGRESS([^\n]*).*", r"\1 ", path.read_text())) != keep:
            pairs = [f"{n}:{n if keep else 0}" for n in range(1, 8)]
            subprocess.run(["ip", "link", "set", "dev", path.name, "type", "vlan", "ingress-qos-map", *pairs], capture_output=True)


# A packet that is not on its way through a bridge, and has an Ethernet header. One without, from another kind of device or
# from the router itself. And one on its way through a bridge.
WIRED = ["meta iiftype 1", f"meta priority & {OURS:#x} != {FRAME:#x}"]
ELSEWHERE = [["meta iiftype != 1"], ["meta iif 0", WIRED[1]]]
PASSING = f"meta priority & {OURS:#x} == {FRAME:#x}"


def came(plan, ports, inverted):
    """The matches for packets that came in by one of some ports: the ways to match, one of which is enough."""
    numbers = sorted(plan.port(name) for name in ports)
    if not numbers:
        return [[]] if inverted else [["iifname " + plan.group("none")]]
    routed = "{ " + ", ".join(f"0x024f{port:02x}005253" for port in numbers) + " }"
    passing = "{ " + ", ".join(f"{FRAME | port << 16:#x}" for port in numbers) + " }"
    head, frame = "@ll,0,48 & 0xffffff00ffff", "meta priority & 0xffff0000"
    if not inverted:
        return [[f"{head} {routed}"], [f"{frame} {passing}"]]
    return [[*WIRED, f"{head} != {routed}"], [PASSING, f"{frame} != {passing}"], *ELSEWHERE]


def goes(plan, ports, inverted):
    """The same for frames that leave the bridge by one of some ports. A routed packet does not know its port yet."""
    numbers = sorted(plan.port(name) for name in ports)
    if not numbers:
        return [[]] if inverted else [["iifname " + plan.group("none")]]
    leaving = "{ " + ", ".join(f"{FRAME | port << 8:#x}" for port in numbers) + " }"
    return [[f"meta priority & 0xff00ff00 {'!= ' if inverted else ''}{leaving}"]]


def priority(plan, number, inverted, hook):
    """The matches for the priority a packet had on the wire."""
    plan.priority = True
    if hook == "output":
        # What the router sends itself came from no wire.
        return [[]] if (number == 0) != inverted else [["iifname " + plan.group("none")]]
    sign = "!=" if inverted else "=="
    parts = [[*WIRED, f"@ll,0,48 & 0xffff00ffffff {sign} 0x024f00{number:02x}5253"], [PASSING, f"meta priority & 0x3f {sign} {number:#x}"]]
    return parts + ELSEWHERE if (number == 0) != inverted else parts
