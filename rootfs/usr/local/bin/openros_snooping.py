# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What a bridge keeps between its ports: DHCP and DHCPv6 snooping, the RA guard, frames with a tag on a port that takes
none, and the reserved group addresses.

Messages of a DHCP server and router advertisements are taken from trusted ports only, also those for the router itself.
Messages of a DHCP client leave through trusted ports only. A port is not trusted until its settings say so, and the rules
name the trusted ones, so a port that joins later is closed. The rules are in a table of their own, loaded in one step.
"""
from __future__ import annotations

from pathlib import Path

import openros_network as net

SYS = Path("/sys/class/net")
# What was loaded last. Nothing is sent to the kernel while it stays the same.
LOADED = Path("/run/openros-snooping.nft")
TABLE = "openros_snooping"
# For each option of a bridge: the option of its ports, the packets of a server or a router, and those of a client.
# The packets are named by their place, since the names would take the tag of a VLAN for another protocol.
DHCP, CLIENT = "meta protocol {} meta l4proto udp @th,0,16 {}", "meta protocol {} meta l4proto udp @th,0,16 != {} @th,16,16 {}"
RULES = {"dhcp-snooping": ("trusted", DHCP.format("ip", 67), CLIENT.format("ip", 67, 67)),
         "dhcpv6-snooping": ("trusted-dhcpv6", DHCP.format("ip6", 547), CLIENT.format("ip6", 547, 547)),
         "ra-guard": ("trusted-ra", "meta protocol ip6 meta l4proto ipv6-icmp @th,0,8 134", None)}
# The groups 01:80:C2:00:00:00 to 0F, but for the one of pause frames, which end at the next device in any case.
RESERVED = 0xFFFD
# A port that takes untagged frames only. One with the number 0 has a priority and no VLAN. The kernel looks at the tag of its
# own type only, so a frame with another one is untagged for the bridge.
UNTAGGED = "admit-only-untagged-and-priority-tagged"
TAGS = {"0x88a8": "8021ad"}
STP = "cannot forward reserved frames with STP mode"


def _text(path):
    try:
        return path.read_text().strip()
    except OSError:
        return ""


def _on(options, name):
    return options.get(name) in ("true", "yes")


def _bridges(config):
    return [(name, link.get("options", {})) for name, link in sorted(config["links"].items()) if link["kind"] == "bridge"]


def _filtering():
    """The bridges that look at VLAN tags. The others take every frame."""
    from openros_sections import _load
    from openros_switching import SETTINGS
    return {row["bridge"] for row in _load()["tables"].get(SETTINGS, []) if row.get("vlan-filtering")}


def script(config, filtering=()):
    """The rules of all bridges. Empty when none has any. filtering: the bridges with VLAN filtering."""
    from openros_interfaces import port_options
    taken, passed = [], []
    for bridge, options in _bridges(config):
        ports = {dev: port_options(config, dev) for dev, master in sorted(config["ports"].items()) if master == bridge}
        closed = ", ".join(f'"{net.name(dev)}"' for dev, own in ports.items() if own.get("frame-types") == UNTAGGED)
        if closed and bridge in filtering:
            taken.append(f'  meta ibrname "{net.name(bridge)}" iifname {{ {closed} }} ether type {TAGS.get(options.get("ether-type"), "8021q")} '
                         "vlan id != 0 drop\n")
        for option, (trust, server, client) in RULES.items():
            if not _on(options, option):
                continue
            trusted = ", ".join(f'"{net.name(dev)}"' for dev, own in ports.items() if _on(own, trust))
            for lines, way, packets in ((taken, "i", server), (passed, "o", client)):
                if packets:
                    lines.append(f'  meta {way}brname "{net.name(bridge)}" ' + (f"{way}ifname != {{ {trusted} }} " if trusted else "")
                                 + packets + " drop\n")
    if not taken:
        return ""
    return (f"table bridge {TABLE} {{\n chain taken {{\n  type filter hook prerouting priority -350; policy accept;\n" + "".join(taken)
            + " }\n chain passed {\n  type filter hook forward priority -350; policy accept;\n" + "".join(passed) + " }\n}\n")


def settle(config, changed=None):
    """Bring the kernel in step with the saved options. changed: {bridge: whether it is about to filter VLANs}."""
    filtering = set()
    if any(options.get("bridge-port", {}).get("options", {}).get("frame-types") == UNTAGGED for options in (
            *config.get("options", {}).values(), *(link.get("options", {}) for link in config["links"].values()))):
        filtering = {name for name, on in {**dict.fromkeys(_filtering(), True), **(changed or {})}.items() if on}
    text = script(config, filtering)
    if text != _text_of(LOADED):
        net.command("nft", "-f", "-", stdin=f"table bridge {TABLE} {{}}\ndelete table bridge {TABLE}\n" + text)
        if text:
            net.atomic(LOADED, text)
        else:
            LOADED.unlink(missing_ok=True)
    for bridge, options in _bridges(config):
        own = RESERVED if _on(options, "forward-reserved") and _text(SYS / bridge / "bridge/stp_state") == "0" else 0
        for port in (SYS / bridge / "brif").iterdir() if (SYS / bridge / "brif").is_dir() else ():
            mask = _text(port / "group_fwd_mask")
            if mask and int(mask, 16) != own:
                net.command("ip", "link", "set", "dev", port.name, "type", "bridge_slave", "group_fwd_mask", hex(own))


def _text_of(path):
    try:
        return path.read_text()
    except OSError:
        return ""


def reserved(config, bridge):
    """Whether a bridge passes the reserved groups on. A spanning tree and that do not go together."""
    return _on(config["links"].get(bridge, {}).get("options", {}), "forward-reserved")
