# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Interface settings beyond name and state, and one live view of every interface.

The network state keeps the links. What the kernel can do with a link beyond that is kept next to
it, under "options", in console form. Options are applied when they change and again at boot. A
device that is not an OpenROS link keeps its options in a table of their own.
"""
from contextlib import contextmanager, suppress
import fcntl
import hashlib
import ipaddress as ip
import json
from pathlib import Path
import re
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time

import openros_fabric
import openros_keepalive
from openros_names import current, is_name, place, tell, why
import openros_network as net
import openros_mvrpd
import openros_rstpd
import openros_snooping
import openros_switching

SYS = Path("/sys/class/net")
PROC = Path("/proc/sys/net")
COUNTERS = Path("/run/openros-interface-counters.json")
CLAMP = Path("/run/openros-tunnel-clamp")
STARTED = Path("/run/openros-interface-start.json")
YES, NO = "true", "false"
ERRORS = (ValueError, KeyError, OSError, subprocess.SubprocessError)

LOOP = {"loop-protect": "default", "loop-protect-send-interval": "5s", "loop-protect-disable-time": "5m"}
ARP = {"arp": "enabled", "arp-timeout": "auto"}
TUNNEL = {"comment": "", "keepalive": "", "dscp": "0", "dont-fragment": "inherit", "clamp-tcp-mss": NO,
          "allow-fast-path": YES}
# IP tunnels by the kernel's name: the IP version they run over, and the MTU that leaves room for their headers.
TUNNELS = {"gre": (4, 1476), "ipip": (4, 1480), "sit": (4, 1480), "ip6gre": (6, 1456), "ip6tnl": (6, 1460)}
# What these are on the wire, for the IPsec policy of a tunnel with a secret.
CARRIED = {"gre": ["gre"], "ipip": ["ip-encap"], "sit": ["ipv6-encap"], "ip6gre": ["gre"], "ip6tnl": ["ip-encap", "ipv6-encap"]}
# Every option of a kind, with what a device has when nobody set it.
OPTIONS = {
    "ethernet": {"comment": "", **ARP, **LOOP},
    # auto-mac says whether admin-mac is in use. Empty: whenever there is one.
    "bridge": {**ARP, "auto-mac": "", "admin-mac": "", "ageing-time": "5m", "max-learned-entries": "auto", "fast-forward": YES,
               "priority": "0x8000", "port-cost-mode": "long", "max-message-age": "20s", "forward-delay": "15s",
               "transmit-hold-count": "6", "max-hops": "20", "region-name": "", "region-revision": "0", "ether-type": "0x8100", "pvid": "1",
               "frame-types": "admit-all", "ingress-filtering": YES, "mvrp": NO, "igmp-version": "2", "mld-version": "1",
               "multicast-router": "temporary-query", "multicast-querier": NO, "querier-uses-bridge-address": NO,
               "startup-query-count": "2", "last-member-query-count": "2", "last-member-interval": "1s",
               "membership-interval": "4m20s", "querier-interval": "4m15s", "query-interval": "2m5s",
               "query-response-interval": "10s", "startup-query-interval": "31s250ms", "dhcp-snooping": NO,
               "dhcpv6-snooping": NO, "ra-guard": NO, "forward-reserved": NO},
    "vlan": {**ARP, **LOOP, "use-service-tag": NO, "mvrp": NO, "l3-hw-offloading": YES},
    "vxlan": {"comment": "", **ARP, **LOOP, "group": "", "dont-fragment": "auto", "max-fdb-size": "4096", "ttl": "auto",
              "vteps-ip-version": "ipv4", "vtep-vrf": "main", "allow-fast-path": YES, "learning": YES, "checksum": NO,
              "rem-csum": "none", "bridge": "", "bridge-pvid": "1", "hw": YES},
    "macvlan": {"comment": "", **ARP, **LOOP},
    "veth": {"comment": "", "address": "", "gateway": "", "gateway6": "", "dhcp": NO, "container-mac-address": ""},
    "gre": TUNNEL, "ipip": TUNNEL, "sit": TUNNEL, **dict.fromkeys(("ip6gre", "ip6tnl"), {**TUNNEL, "dont-fragment": "no"}),
    "bonding": {"comment": "", **ARP, "slaves": "", "forced-mac-address": "", "primary": "none", "link-monitoring": "mii",
                "transmit-hash-policy": "layer-2", "min-links": "0", "down-delay": "0", "up-delay": "0",
                "lacp-rate": "30-s", "lacp-user-key": "0", "lacp-mode": "active", "lacp-system-id": "",
                "lacp-system-priority": "65535", "arp-interval": "100", "arp-ip-targets": "", "mii-interval": "100"},
    "wireguard": {"comment": ""},
}
# Options of the reference that nothing on this system does. Their default is the only value there is.
FIXED = {**dict.fromkeys(LOOP, "Loop protection"), "ingress-filtering": "Turning ingress filtering off", "fast-forward": "Fast forward",
         "vtep-vrf": "A VXLAN endpoint in a VRF",
         "vteps-ip-version": "VXLAN over IPv6", "l3-hw-offloading": "L3 hardware offloading", "hw": "Hardware offloading"}
PORT = {"comment": "", "horizon": "", "learn": "auto", "unknown-unicast-flood": YES, "unknown-multicast-flood": YES,
        "broadcast-flood": YES, "trusted": NO, "trusted-ra": NO, "trusted-dhcpv6": NO, "hw": YES,
        "multicast-router": "temporary-query", "fast-leave": NO, "priority": "0x80", "path-cost": "",
        "internal-path-cost": "", "edge": "auto", "point-to-point": "auto", "auto-isolate": NO, "restricted-role": NO,
        "restricted-tcn": NO, "bpdu-guard": NO, "pvid": "1", "frame-types": "admit-all", "ingress-filtering": YES,
        "tag-stacking": NO, "mvrp-registrar-state": "normal", "mvrp-applicant-state": "normal-participant"}
PORT_FIXED = {"auto-isolate": "Auto isolation",
              "ingress-filtering": "Turning ingress filtering off", "tag-stacking": "Tag stacking"}
# What the menu of each kind sends to the link itself.
LINK = {"vxlan": {"vni": "vni", "port": "port", "interface": "link", "local-address": "local"},
        "macvlan": {"interface": "link", "mode": "mode"}, "bonding": {"mode": "mode"}, "veth": {"peer": "peer"},
        **dict.fromkeys(TUNNELS, {"remote-address": "remote", "local-address": "local", "ipsec-secret": "ipsec-secret"}),
        "wireguard": {"listen-port": "listen-port"}, "vlan": {"vlan-id": "vlan-id", "interface": "link"}, "bridge": {},
        "ethernet": {}}
SETTING = {"mtu", "mac-address", "disabled"}
MODES = ("balance-rr", "active-backup", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb")
MACVLAN = ("bridge", "private", "vepa", "passthru")
HASH = {"layer-2": "layer2", "layer-3-and-4": "layer3+4", "layer-2-and-3": "layer2+3", "encap-2-and-3": "encap2+3",
        "encap-3-and-4": "encap3+4"}
ROUTER = {"disabled": 0, "temporary-query": 1, "permanent": 2}
NO_MAC = "00:00:00:00:00:00"
MAC = re.compile(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}")
# Devices that come with the kernel's drivers. They are no interfaces of the router until somebody uses them.
FALLBACK = {"bond0", "dummy0", "tunl0", "gre0", "gretap0", "erspan0", "sit0", "ip6tnl0", "ip6gre0", "ip_vti0", "ip6_vti0",
            "ifb0", "ifb1", "teql0"}


# ---- values ----
def seconds(text):
    """5m, 1h30m, 100ms, 00:05:00 or a plain number of seconds."""
    text = str(text).strip().lower()
    clock = re.fullmatch(r"(\d+):(\d\d):(\d\d)", text)
    if clock:
        return int(clock[1]) * 3600 + int(clock[2]) * 60 + int(clock[3])
    if re.fullmatch(r"\d+(\.\d+)?", text):
        return float(text)
    parts = re.findall(r"(\d+(?:\.\d+)?)(ms|[wdhms])", text)
    if not parts or "".join(a + b for a, b in parts) != text:
        raise ValueError("Expected a time such as 5m or 30s")
    unit = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1, "ms": .001}
    return sum(float(count) * unit[name] for count, name in parts)


def span(value):
    """Seconds in the console's form."""
    whole, result = int(value), ""
    for unit, size in (("w", 604800), ("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        count, whole = divmod(whole, size)
        result += f"{count}{unit}" if count else ""
    part = round((value - int(value)) * 1000)
    return result + (f"{part}ms" if part else "") or "0s"


def ticks(text, low, high):
    """Hundredths of a second, as the bridge driver counts."""
    value = round(seconds(text) * 100)
    if not low * 100 <= value <= high * 100:
        raise ValueError(f"Expected a time from {span(low)} to {span(high)}")
    return value


def mac(text):
    text = str(text).upper().replace("-", ":")
    if not MAC.fullmatch(text) or int(text[:2], 16) & 1 or text == "00:00:00:00:00:00":
        raise ValueError("Expected a unicast MAC address")
    return text


def switch(value):
    """on or off for a console boolean."""
    if value not in (YES, NO, "yes", "no"):
        raise ValueError("Expected yes or no")
    return "on" if value in (YES, "yes") else "off"


def bit(value):
    return int(switch(value) == "on")


def number(text, low, high):
    text = str(text)
    value = int(text, 16) if re.fullmatch("0x[0-9a-fA-F]{1,8}", text) else int(text) if text.isdecimal() else -1
    if not low <= value <= high:
        raise ValueError(f"Expected a number from {low} to {high}")
    return value


def pick(value, table, what):
    if value not in table:
        raise ValueError(f"Unknown {what}")
    return table[value] if isinstance(table, dict) else value


def names(text):
    return [net.name(part.strip()) for part in str(text or "").split(",") if part.strip()]


def _text(path, default=""):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return default


def _exists(dev):
    return (SYS / net.name(dev)).exists()


def _ip(*args):
    net.command("ip", "link", "set", "dev", *args)


def _sysctl(name, value):
    try:
        (PROC / name).write_text(f"{value}\n")
    except OSError as exc:
        raise ValueError(f"The kernel refused {Path(name).name}") from exc


# ---- the saved options ----
@contextmanager
def network():
    """The network state under its lock, saved when it changed."""
    with Path("/run/openros-network.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with openros_mvrpd.alone():
            config = net.load()
            before, secured = json.dumps(config), sealed(config)
            try:
                yield config
                openros_snooping.settle(config)
                if json.dumps(config) != before:
                    net.atomic(net.STATE, json.dumps(config, indent=2) + "\n")
                if sealed(config) != secured:
                    attempt(seal, config)
                openros_rstpd.settle(config)
                openros_mvrpd.settle(config)
                openros_keepalive.settle(config)
            except Exception:
                attempt(seal, json.loads(before))
                raise
            finally:
                forget()


def saved(config, dev):
    """Options kept for a device. Empty when it has none."""
    link = config["links"].get(dev)
    return link.get("options", {}) if link is not None else config.get("options", {}).get(dev, {})


def keep(config, dev, options):
    link = config["links"].get(dev)
    if link is not None:
        link["options"] = options
        if not options:
            del link["options"]
        return
    table = config.setdefault("options", {})
    table[dev] = options
    if not options:
        del table[dev]
    if not table:
        del config["options"]


def store(config, dev, kind, values):
    """Merge changed options. One that is back at its default is not kept."""
    options = {**saved(config, dev), **values}
    keep(config, dev, {k: v for k, v in options.items() if k not in OPTIONS[kind] or v != OPTIONS[kind][k]})


def refused(values, defaults, fixed):
    for key, value in values.items():
        if key in fixed and value not in (defaults.get(key), ""):
            raise ValueError(fixed[key] + " is not available on OpenROS yet")


def kind_of(config, dev):
    link = config["links"].get(dev)
    if link is None:
        return "ethernet"
    return link.get("proto", "gre") if link["kind"] == "tunnel" else link["kind"]


# ---- tunnels inside IPsec ----
def off(config, dev):
    return str(config["settings"].get(dev, {}).get("disabled", config["links"][dev].get("disabled", False))).lower() in ("true", "yes")


def sealed(config, every=False):
    """The tunnels that have an ipsec-secret and are on, as openros_ipsec takes them. every: also those that are off."""
    found = {}
    for dev, link in config["links"].items():
        if link.get("ipsec-secret") and link.get("remote") and (every or not off(config, dev)):
            found[dev] = {"secret": link["ipsec-secret"], "remote": link["remote"], "protocols": CARRIED[link.get("proto", "gre")],
                          "port": "any", **({"local": link["local"]} if link.get("local") else {}),
                          **({"family": 6} if TUNNELS[link.get("proto", "gre")][0] == 6 else {})}
    return found


def seal(config, every=False):
    from openros_ipsec import tunnels
    tunnels("ip", sealed(config, every))


def _seal_first(config, dev, kind, attrs):
    """Protect the ends that a tunnel gets before the kernel sees them, so that nothing leaves in the clear."""
    link = {**config["links"].get(dev, {"proto": kind}), **{LINK[kind][key]: value for key, value in attrs.items() if key in LINK[kind]}}
    link.update({key: "" for key in ("remote", "local") if link.get(key) in NOBODY})
    if not link.get("ipsec-secret"):
        return
    if not link.get("remote"):
        raise ValueError("A tunnel with an ipsec-secret needs a remote address")
    if kind in ("gre", "ipip") and attrs.get("allow-fast-path", saved(config, dev).get("allow-fast-path", YES)) != NO:
        raise ValueError("Fast path and IPsec do not go together. Set allow-fast-path=no")
    from openros_ipsec import moving, tunnels
    settings = dict(config["settings"].get(dev, {}))
    if "disabled" in attrs:
        settings["disabled"] = attrs["disabled"]
    tunnels("ip", moving(sealed(config), sealed({"links": {**config["links"], dev: link}, "settings": {**config["settings"], dev: settings}})))
    if settings.get("disabled", link.get("disabled")) not in (YES, "yes", True) and current(link["remote"], TUNNELS[kind][0]) and not way(dev, link)[1]:
        raise ValueError("Another IPsec peer has the address of " + link["remote"])


# ---- tunnels to a name ----
def way(dev, link):
    """(the address of the other end or None, whether the tunnel may come up). One with an ipsec-secret needs its protection first."""
    far = link.get("remote")
    if not is_name(far):
        return far, True
    address = current(far, TUNNELS[link.get("proto", "gre")][0])
    if address and link.get("ipsec-secret"):
        from openros_ipsec import covers
        return address, covers("ip", dev)
    return address, address is not None


def own_end(link):
    """This end of a tunnel over IPv6 that was given none. The kernel sends nothing through one without it, so it gets the
    address that the way to the other end starts from. None: there is no way yet."""
    far = current(link.get("remote"), 6) if not link.get("local") and TUNNELS[link.get("proto", "gre")][0] == 6 else None
    try:
        return openros_keepalive.source(6, far) if far else None
    except OSError:
        return None


def called():
    """The names of the tunnels that are on, for openros_names."""
    config = net.load()
    return [(link["remote"], TUNNELS[link.get("proto", "gre")][0]) for dev, link in config["links"].items()
            if link["kind"] == "tunnel" and is_name(link.get("remote")) and not off(config, dev)]


# Seconds until the next look at the way to the other ends.
REDIAL = 10


def _followed(config):
    """The tunnels whose addresses depend on something outside the settings."""
    return [(dev, link) for dev, link in config["links"].items() if link["kind"] == "tunnel" and not off(config, dev)
            and (is_name(link.get("remote")) or own_end(link)) and _exists(dev)]


def _ends(dev, link):
    """(whether the device is up, whether it may be, whether that or an address of it has to change)"""
    address, ready = way(dev, link)
    device = json.loads(net.command("ip", "-d", "-j", "link", "show", "dev", dev))[0]
    up, info = "UP" in device.get("flags", []), device.get("linkinfo", {}).get("info_data", {})
    near = own_end(link)
    return up, ready, up != ready or ready and (info.get("remote") != str(ip.ip_address(address))
                                                or near is not None and info.get("local") != near)


def _settled(dev, link):
    """Whether a tunnel is where it should be. One that waits for its protection tells so."""
    _, ready, stray = _ends(dev, link)
    if not stray:
        address = None if ready else way(dev, link)[0]
        tell("ip " + dev, address and f"another IPsec peer has the address {address}")
    return not stray


def follow():
    """Take the tunnels to the addresses that their names have now, and those over IPv6 to the address that this router has."""
    if all([_settled(dev, link) for dev, link in _followed(net.load())]):
        return
    with network() as config:
        moved = False
        for dev, link in _followed(config):
            try:
                if _settled(dev, link):
                    continue
                moved |= _arrive(config, dev)
                _settled(dev, link)
            except ERRORS:
                # It must not go on to the former address, which the name does not have any more.
                attempt(_ip, dev, "down")
                tell("ip " + dev, f"the kernel does not take the address {way(dev, link)[0]}. Another tunnel may have it")
        if moved:
            clamp(config)


def _arrive(config, dev):
    """Bring a tunnel to the addresses it needs now. The answer is whether it can be used."""
    link = config["links"][dev]
    up, ready, _ = _ends(dev, link)
    if not ready:
        _ip(dev, "down")
        return False
    _tunnel(config, dev, {"remote": link["remote"]})
    if not up:
        net.set_link(dev, {"disabled": "no"}, config)
        net.settle_addresses(config, dev)
        net.settle_routes(config)
    return True


# ---- applying options ----
def set_arp(dev, values):
    if "arp" in values:
        mode = pick(values["arp"], ("disabled", "enabled", "proxy-arp", "local-proxy-arp", "reply-only"), "ARP mode")
        if mode == "reply-only":
            raise ValueError("The reply-only ARP mode is not available on OpenROS yet")
        _ip(dev, "arp", "off" if mode == "disabled" else "on")
        _sysctl(f"ipv4/conf/{dev}/proxy_arp", int(mode in ("proxy-arp", "local-proxy-arp")))
        _sysctl(f"ipv4/conf/{dev}/proxy_arp_pvlan", int(mode == "local-proxy-arp"))
    if "arp-timeout" in values:
        wanted = values["arp-timeout"]
        _sysctl(f"ipv4/neigh/{dev}/gc_stale_time", 60 if wanted == "auto" else number(int(seconds(wanted)), 1, 604800))


def _ethernet(config, dev, values):
    set_arp(dev, values)


BRIDGE = {"ageing-time": ("ageing_time", lambda v: ticks(v, 10, 1000000)),
          "forward-delay": ("forward_delay", lambda v: ticks(v, 4, 30)),
          "max-message-age": ("max_age", lambda v: ticks(v, 6, 40)),
          "priority": ("priority", lambda v: number(v, 0, 65535)),
          "ether-type": ("vlan_protocol", lambda v: pick(v, {"0x8100": "802.1Q", "0x88a8": "802.1ad"}, "EtherType")),
          "igmp-version": ("mcast_igmp_version", lambda v: number(v, 2, 3)),
          "mld-version": ("mcast_mld_version", lambda v: number(v, 1, 2)),
          "multicast-router": ("mcast_router", lambda v: pick(v, ROUTER, "multicast router mode")),
          "multicast-querier": ("mcast_querier", bit),
          "querier-uses-bridge-address": ("mcast_query_use_ifaddr", bit),
          "startup-query-count": ("mcast_startup_query_count", lambda v: number(v, 0, 4294967295)),
          "last-member-query-count": ("mcast_last_member_count", lambda v: number(v, 0, 4294967295)),
          "last-member-interval": ("mcast_last_member_interval", lambda v: ticks(v, 1, 1000000)),
          "membership-interval": ("mcast_membership_interval", lambda v: ticks(v, 1, 1000000)),
          "querier-interval": ("mcast_querier_interval", lambda v: ticks(v, 1, 1000000)),
          "query-interval": ("mcast_query_interval", lambda v: ticks(v, 1, 1000000)),
          "query-response-interval": ("mcast_query_response_interval", lambda v: ticks(v, 1, 1000000)),
          "startup-query-interval": ("mcast_startup_query_interval", lambda v: ticks(v, 1, 1000000)),
          "max-learned-entries": ("fdb_max_learned", lambda v: 0 if v in ("auto", "unlimited") else number(v, 1, 4294967295))}


def _bridge(config, dev, values):
    switch(values.get("mvrp", NO))
    number(values.get("transmit-hold-count", 6), 1, 10)
    pick(values.get("port-cost-mode", "long"), ("long", "short"), "port cost mode")
    number(values.get("max-hops", 20), 6, 40)
    number(values.get("region-revision", 0), 0, 65535)
    region = values.get("region-name", "")
    if len(region.encode()) > 32 or not region.isprintable():
        raise ValueError("region name too long" if region.isprintable() else "Expected a region name of printable characters")
    for key in ("dhcp-snooping", "dhcpv6-snooping", "ra-guard", "forward-reserved"):
        switch(values.get(key, NO))
    if values.get("forward-reserved") == YES and _text(SYS / dev / "bridge/stp_state") != "0":
        raise ValueError(openros_snooping.STP)
    _known(dev, {key: value for key, value in values.items() if key in RAPID and value != OPTIONS["bridge"][key]})
    args = [part for key, (name, form) in BRIDGE.items() if key in values for part in (name, str(form(values[key])))]
    if args:
        _ip(dev, "type", "bridge", *args)
    current = {**saved(config, dev), **values}
    if values.get("admin-mac"):
        mac(values["admin-mac"])
    if {"admin-mac", "auto-mac"} & values.keys() and not _chosen(current):
        # Without an address of its own the bridge keeps the one it has.
        _ip(dev, "address", mac(current.get("admin-mac") or _text(SYS / dev / "address")))
    elif {"admin-mac", "auto-mac"} & values.keys():
        # What the kernel would have chosen: the lowest address of the ports.
        found = [_text(SYS / port / "address") for port, bridge in config["ports"].items() if bridge == dev and _exists(port)]
        if found:
            _ip(dev, "address", min(found))
    if {"pvid", "frame-types"} & values.keys():
        frames, vid = pick(current.get("frame-types", "admit-all"), FRAMES, "frame type"), number(current.get("pvid", 1), 1, 4094)
        if frames == openros_snooping.UNTAGGED:
            raise ValueError("The bridge itself cannot refuse tagged frames of this router. Its ports can")
        # Without a PVID the untagged frames of the router do not enter the bridge.
        _pvid(config, dev, 0 if frames == "admit-only-vlan-tagged" else vid)
    set_arp(dev, values)


def _chosen(options):
    """Whether a bridge with these options takes its address from its ports."""
    return options.get("auto-mac") == YES or not options.get("auto-mac") and not options.get("admin-mac")


def _membership(bridge, vid, dev):
    """How the VLAN table wants a member of a VLAN, or None."""
    from openros_sections import _load
    from openros_switching import VLANS, _ports, _vids
    for row in _load()["tables"].get(VLANS, []):
        if row["bridge"] == bridge and int(vid) in _vids(row) and not row.get("disabled"):
            return _ports(row).get(dev)
    return None


def _pvid(config, dev, vid):
    """Change the VLAN that untagged frames of a port, or of the bridge itself, belong to. 0 drops them."""
    bridge = config["ports"].get(dev, dev)
    target = ["self"] if bridge == dev else []
    for item in json.loads(net.command("bridge", "-j", "vlan", "show", "dev", dev) or "[]"):
        for row in item.get("vlans", []):
            if "PVID" in row.get("flags", []) and row["vlan"] != vid:
                mode = _membership(bridge, row["vlan"], dev)
                net.command("bridge", "vlan", "del", "dev", dev, "vid", row["vlan"], *target)
                if mode:
                    net.command("bridge", "vlan", "add", "dev", dev, "vid", row["vlan"],
                                *(["untagged"] if mode == "untagged" else []), *target)
    if vid:
        tagged = _membership(bridge, vid, dev) == "tagged"
        net.command("bridge", "vlan", "add", "dev", dev, "vid", vid, "pvid", *([] if tagged else ["untagged"]), *target)


def _tunnel(config, dev, values):
    link = config["links"][dev]
    kind, args = link.get("proto", "gre"), []
    version, size = TUNNELS[kind]
    if version == 6:
        # The kernel adds an option header that the other side does not expect and that costs eight bytes.
        args += ["encaplimit", "none"]
    if "dscp" in values:
        args += ["tos" if version == 4 else "tclass", "inherit" if values["dscp"] == "inherit" else hex(number(values["dscp"], 0, 63) << 2)]
    if values.get("keepalive"):
        openros_keepalive.timer(values["keepalive"])
    if "dont-fragment" in values:
        fragment = pick(values["dont-fragment"], ("no", "inherit"), "fragment mode")
        # The kernel copies the bit of the packet inside unless it does path MTU discovery itself.
        if version == 6:
            if fragment != "no":
                raise ValueError("IPv6 packets have no bit against fragmentation to copy")
        elif kind == "gre":
            args += ["nopmtudisc", "ignore-df" if fragment == "no" else "noignore-df"]
        elif kind == "sit":
            # Routers may not fragment the IPv6 packets inside, so the bit is always on when it is taken from them.
            args += ["nopmtudisc" if fragment == "no" else "pmtudisc"]
        else:
            # clamp() clears the bit afterwards where it is not wanted.
            args += ["nopmtudisc"]
    if {"remote", "local"} & values.keys():
        args += ["remote", place(dev, link["remote"], version) if link.get("remote") else "any", "local",
                 link.get("local") or own_end(link) or "any"]
    if args:
        _ip(dev, "type", kind, *args)
    if version == 6 or link.get("ipsec-secret") or is_name(link.get("remote")):
        # The kernel works the MTU out again after a change. It gets it wrong while IPsec holds back the way to the other end,
        # and for an address that only stands for a name.
        _ip(dev, "mtu", config["settings"].get(dev, {}).get("mtu") or size)


def _create(link, options, index=None):
    """The kernel fixes these properties when it makes a device, so they all go into the add command."""
    kind, dev, args = link["kind"], net.name(link["name"]), []
    parent = net.name(link["link"]) if link.get("link") else None
    if kind == "vlan":
        args = ["protocol", "802.1ad" if switch(options.get("use-service-tag", NO)) == "on" else "802.1Q",
                "id", str(net.number(link["vlan-id"], 1, 4094)), "mvrp", switch(options.get("mvrp", NO))]
    elif kind == "macvlan":
        args = ["mode", pick(link.get("mode", "bridge"), MACVLAN, "MACVLAN mode")]
    elif kind == "vxlan":
        args = ["id", str(net.number(link["vni"], 1, 16777215)), "dstport", str(net.number(link.get("port", 4789), 1, 65535))]
        group = options.get("group")
        if group:
            address = ip.ip_address(group)
            if not address.is_multicast or not parent:
                raise ValueError("A VXLAN group is a multicast address and needs an interface")
            args += ["group", str(address)]
        if parent:
            args += ["dev", parent]
        if link.get("local"):
            args += ["local", str(ip.ip_address(link["local"]))]
        args += ["ttl", "auto" if options.get("ttl", "auto") in ("auto", "0") else str(number(options["ttl"], 1, 255)),
                 "df", pick(options.get("dont-fragment", "auto"), {"disabled": "unset", "auto": "unset", "enabled": "set"},
                            "fragment mode"),
                 "maxaddress", str(number(options.get("max-fdb-size", "4096"), 1, 65535)),
                 "learning" if switch(options.get("learning", YES)) == "on" else "nolearning",
                 "udpcsum" if switch(options.get("checksum", NO)) == "on" else "noudpcsum"]
        remote = pick(options.get("rem-csum", "none"), ("none", "rx", "tx", "both"), "checksum mode")
        args += ["remcsumtx" if remote in ("tx", "both") else "noremcsumtx",
                 "remcsumrx" if remote in ("rx", "both") else "noremcsumrx"]
        parent = None
    elif kind == "tunnel":
        kind = link["proto"]
        args = [part for key in ("remote", "local") if link.get(key) for part in (key, place(dev, link[key], TUNNELS[kind][0]))]
        if near := own_end(link):
            args += ["local", near]
    net.command("ip", "link", "add", *(["link", parent] if parent else []), "name", dev,
                *(["index", str(index)] if index else []), "type", kind, *args)
    net.own_link_local(link)


def remake(config, dev, link, options):
    """Make a device again with other fixed properties, under its name and number."""
    old, before = config["links"][dev], {**OPTIONS[kind_of(config, dev)], **saved(config, dev)}
    index = int(_text(SYS / dev / "ifindex", "0")) or None
    address = _text(SYS / dev / "address") if link["kind"] not in ("vlan", "tunnel") else ""
    net.check_features({dev})
    if any(other.get("link") == dev for other in config["links"].values()):
        raise ValueError("Remove the interfaces made on this one first")
    net.check_clients(config, {dev})
    if link.get("link") and not _exists(link["link"]):
        raise ValueError("No such parent interface")
    if _exists(dev):
        net.command("ip", "link", "del", "dev", dev)

    def make(definition, wanted):
        _create(definition, wanted, index)
        if address:
            _ip(dev, "address", address)
        if not definition.get("disabled"):
            _ip(dev, "up")

    try:
        make(link, options)
    except Exception:
        make(old, before)
        net.restore_link(config, dev)
        raise
    config["links"][dev] = link
    net.restore_link(config, dev)
    _port(config, dev, port_options(config, dev))


def _vlan(config, dev, values):
    live = _detail(dev).get("info_data", {})
    options = {**OPTIONS["vlan"], **saved(config, dev), **values}
    wanted = "802.1ad" if switch(options["use-service-tag"]) == "on" else "802.1Q"
    if live.get("protocol", "802.1Q").lower() != wanted.lower():
        remake(config, dev, config["links"][dev], options)
    elif "mvrp" in values:
        _ip(dev, "type", "vlan", "mvrp", switch(values["mvrp"]))
    set_arp(dev, options if "use-service-tag" in values else values)


# What the port of a VXLAN has that is in its bridge by its own setting.
LENT = {"edge": "yes", "point-to-point": "yes"}


def lent(config, dev):
    """Whether a VXLAN is in its bridge by its own setting, without an entry for that."""
    own = saved(config, dev).get("bridge")
    return bool(own) and config["ports"].get(dev) == own and not port_record(config, dev).get("entry")


def _vxlan(config, dev, values):
    fixed = {"group", "ttl", "dont-fragment", "max-fdb-size", "learning", "checksum", "rem-csum"}
    if values.keys() & fixed:
        remake(config, dev, config["links"][dev], {**OPTIONS["vxlan"], **saved(config, dev), **values})
    set_arp(dev, values)
    if "bridge" in values or "bridge-pvid" in values:
        options, record = {**saved(config, dev), **values}, port_record(config, dev)
        if record.get("disabled") or dev in config["ports"] and not lent(config, dev):
            # An entry of its own goes before the setting.
            if config["ports"].get(dev) == options.get("bridge"):
                _keep_port(config, dev, {**record, "bridge": config["ports"][dev], "entry": True})
            return
        _keep_port(config, dev, None)
        if config["ports"].get(dev) and config["ports"][dev] != options.get("bridge"):
            detach(config, dev)
        if options.get("bridge"):
            attach(config, dev, options["bridge"], {**LENT, "pvid": options.get("bridge-pvid", "1")})


def _macvlan(config, dev, values):
    set_arp(dev, values)


def _veth(config, dev, values):
    """The addresses and gateways are those of the container that gets the far end. The router itself does not use them."""
    for part in filter(None, values.get("address", "").split(",")):
        ip.ip_interface(part)
    for key, version in (("gateway", 4), ("gateway6", 6)):
        if values.get(key) and ip.ip_address(values[key]).version != version:
            raise ValueError(f"Expected an IPv{version} address as the {key}")
    if "dhcp" in values:
        switch(values["dhcp"])
    peer = config["links"][dev].get("peer", "")
    if peer and _exists(peer) and values.get("container-mac-address"):
        _ip(peer, "address", mac(values["container-mac-address"]))


def _bonding(config, dev, values):
    """Set a bond up from its options. Most of them can only change while it has no members."""
    set_arp(dev, values)
    if not values.keys() - {*ARP, "comment"}:
        return
    link = config["links"][dev]
    options = {**OPTIONS["bonding"], **saved(config, dev), **values}
    if "primary" not in values and options["primary"] not in names(options["slaves"]):
        options["primary"] = "none"
    mode = pick(link.get("mode", "802.3ad"), MODES, "bonding mode")
    members, monitor = names(options["slaves"]), pick(options["link-monitoring"], ("none", "arp", "mii"), "link monitoring")
    for member in members:
        if not _exists(member) or member == dev:
            raise ValueError(f"No interface {member} for this bond")
        if member in config["ports"]:
            raise ValueError(f"Remove {member} from its bridge first")
        if any(row is not link and member in names(row.get("options", {}).get("slaves")) for row in config["links"].values()):
            raise ValueError(f"{member} already belongs to another bond")
    if monitor == "arp" and mode in ("802.3ad", "balance-tlb", "balance-alb"):
        raise ValueError(f"ARP link monitoring does not work with {mode}")
    preferring = mode in ("active-backup", "balance-tlb", "balance-alb")
    if preferring and options["primary"] not in ("none", "", *members):
        raise ValueError("The primary interface must be one of the slaves")
    args = ["mode", mode, "min_links", str(number(options["min-links"], 0, 64))]
    if mode in ("802.3ad", "balance-xor", "balance-tlb"):
        args += ["xmit_hash_policy", pick(options["transmit-hash-policy"], HASH, "hash policy")]
    if mode == "802.3ad":
        args += ["lacp_rate", pick(options["lacp-rate"], {"30-s": "slow", "1-s": "fast"}, "LACP rate"),
                 "lacp_active", pick(options["lacp-mode"], {"active": "on", "passive": "off"}, "LACP mode"),
                 "ad_actor_sys_prio", str(number(options["lacp-system-priority"], 1, 65535)),
                 "ad_user_port_key", str(number(options["lacp-user-key"] or 0, 0, 1023))]
        if options["lacp-system-id"]:
            args += ["ad_actor_system", mac(options["lacp-system-id"])]
    if monitor == "mii":
        delay = number(options["mii-interval"], 1, 60000)
        args += ["miimon", str(delay)]
        for key, name in (("up-delay", "updelay"), ("down-delay", "downdelay")):
            wait = number(options[key], 0, 3600000)
            if wait % delay:
                raise ValueError("The up and down delays must be multiples of the MII interval")
            args += [name, str(wait)]
    elif monitor == "arp":
        targets = [str(ip.IPv4Address(part)) for part in options["arp-ip-targets"].split(",") if part]
        if not 1 <= len(targets) <= 16:
            raise ValueError("ARP link monitoring needs 1 to 16 target addresses")
        args += ["miimon", "0", "arp_interval", str(number(options["arp-interval"], 1, 60000)), "arp_ip_target", ",".join(targets)]
    up = "UP" in _link(dev).get("flags", ())
    _ip(dev, "down")
    for member in _text(SYS / dev / "bonding/slaves").split():
        _ip(member, "nomaster")
        if member not in members:
            _ip(member, "up")
    _ip(dev, "type", "bond", *args)
    for member in members:
        _ip(member, "down")
        _ip(member, "master", dev)
        _ip(member, "up")
    if options["primary"] in members and preferring:
        _ip(dev, "type", "bond", "primary", options["primary"])
    if options["forced-mac-address"]:
        _ip(dev, "address", mac(options["forced-mac-address"]))
    if up:
        _ip(dev, "up")
        # Addresses stay while a device is down, its IPv6 addresses and its routes do not.
        net.restore_link(config, dev)


def _wireguard(config, dev, values):
    """A WireGuard interface has no kernel options besides its keys and port."""


APPLY = {"ethernet": _ethernet, "bridge": _bridge, "vlan": _vlan, "vxlan": _vxlan, "macvlan": _macvlan, "veth": _veth,
         **dict.fromkeys(TUNNELS, _tunnel), "bonding": _bonding, "wireguard": _wireguard}


def clamp(config, ethernet=None):
    """Limit the TCP segment size on the tunnels that ask for it. ethernet holds the entries of the EoIP menus."""
    if ethernet is None:
        import openros_eoip as eoip
        ethernet = list(eoip._rows(eoip.DB.load()).values()) if eoip.DB.path.is_file() else []
    # What a bridge sends through an Ethernet tunnel passes no routing, so the size comes from the tunnel's MTU.
    bridged = {row["name"]: int(_text(SYS / row["name"] / "mtu", "0")) - 40 for row in ethernet if row.get("clamp-tcp-mss", True)}
    wanted = sorted([dev for dev, link in config["links"].items()
                     if link["kind"] == "tunnel" and link.get("options", {}).get("clamp-tcp-mss") == YES] + list(bridged))
    # An IP tunnel in the kernel copies the bit of the packet inside. Where nobody wants that it is cleared again.
    split_ = [far for link in config["links"].values() if link["kind"] == "tunnel" and link.get("proto") == "ipip"
              and link.get("options", {}).get("dont-fragment") == "no" and link.get("remote") and (far := current(link["remote"]))]
    if not wanted and not split_ and not CLAMP.exists():
        return
    script = "".join(f"table {family} openros_clamp {{}}\ndelete table {family} openros_clamp\n" for family in ("inet", "bridge"))
    if split_:
        script += "table inet openros_clamp {\n chain fragment {\n  type filter hook postrouting priority mangle; policy accept;\n" + "".join(
            f"  ip protocol ipip ip daddr {ip.IPv4Address(far)} ip frag-off & 0x4000 == 0x4000 ip frag-off set 0\n"
            for far in split_) + " }\n}\n"
    if bridged:
        script += "table bridge openros_clamp {\n chain forward {\n  type filter hook forward priority 0; policy accept;\n" + "".join(
            f'  {way}ifname "{net.name(dev)}" tcp flags & (syn|rst) == syn tcp option maxseg size > {size} '
            f"tcp option maxseg size set {size}\n" for dev, size in sorted(bridged.items()) if size > 0 for way in "oi") + " }\n}\n"
    if wanted:
        rule = "ifname { %s } tcp flags & (syn|rst) == syn tcp option maxseg size set rt mtu" % ", ".join(
            f'"{net.name(dev)}"' for dev in wanted)
        script += ("table inet openros_clamp {\n chain forward {\n  type filter hook forward priority mangle; policy accept;\n"
                   f"  o{rule}\n  i{rule}\n }}\n}}\n")
    net.command("nft", "-f", "-", stdin=script)
    CLAMP.touch()


# ---- changes ----
def split(kind, attrs):
    """Sort properties of a menu into those of the link, the common settings and the options."""
    link = {LINK[kind][k]: v for k, v in attrs.items() if k in LINK[kind]}
    settings = {k: v for k, v in attrs.items() if k in SETTING}
    options = {k: v for k, v in attrs.items() if k in OPTIONS[kind]}
    if kind == "ethernet":
        # The reference takes this for a port whose driver has no such number, and lists none.
        attrs = {k: v for k, v in attrs.items() if k != "l2mtu"}
    other = attrs.keys() - LINK[kind].keys() - SETTING - OPTIONS[kind].keys() - {"name", "private-key"}
    if other:
        raise ValueError(sorted(other)[0] + " is not available on this interface")
    refused(options, OPTIONS[kind], FIXED)
    return link, settings, options


def set_options(config, dev, kind, values):
    """Apply and save options. The old ones come back when the kernel refuses the new ones."""
    before = {**OPTIONS[kind], **saved(config, dev)}
    values = {k: v if v != "" else OPTIONS[kind].get(k, "") for k, v in values.items()}
    changed = {k: v for k, v in values.items() if before.get(k) != v}
    if not changed:
        return
    try:
        APPLY[kind](config, dev, changed)
    except Exception:
        try:
            APPLY[kind](config, dev, {k: before[k] for k in changed if k in before})
        except ERRORS:
            pass
        raise
    store(config, dev, kind, changed)
    if {"clamp-tcp-mss", "dont-fragment"} & changed.keys():
        clamp(config)


def options(kind, dev, values):
    """Options of an interface whose link another menu keeps, such as a bridge or a VLAN."""
    link, settings, values = split(kind, values)
    if settings:
        raise ValueError(sorted(settings)[0] + " is no option of the interface")
    if kind == "bridge" and "admin-mac" in values:
        values = {"auto-mac": "", **values}
    with network() as config:
        if link:
            relink(config, dev, kind, link)
        elif kind == "vlan" and saved(config, dev):
            # The menu can make the device again, and then it starts without its options.
            _vlan(config, dev, {k: v for k, v in saved(config, dev).items() if k in OPTIONS[kind]})
        set_options(config, dev, kind, values)


# What stands for no address.
NOBODY = ("", "0.0.0.0", "::", None)


def endpoint(value, version=None):
    try:
        address = ip.ip_address(value)
    except ValueError:
        raise ValueError(f"{value} is neither an address nor a DNS name") from None
    if (address.is_multicast or address.is_unspecified or address.is_loopback or version and address.version != version
            or address.version == 6 and address.is_link_local):
        raise ValueError("Expected a unicast tunnel endpoint" + (f" for IPv{version}" if version else ""))
    return str(address)


def ends(kind, link):
    """The checked addresses of a tunnel. The other end can have a name instead."""
    found = {key: link[key] if key == "remote" and is_name(link[key]) else endpoint(link[key], TUNNELS[kind][0])
             for key in ("remote", "local") if link.get(key) not in NOBODY}
    if "remote" not in found and kind != "sit":
        raise ValueError("A tunnel needs a remote address")
    if not found:
        raise ValueError("A 6to4 tunnel without a remote address needs the local address")
    return found


def add(config, kind, attrs):
    dev = net.name(attrs.get("name"))
    link, settings, extra = split(kind, attrs)
    link = {k: v for k, v in link.items() if v not in NOBODY}
    values = {**{k: v for k, v in link.items() if k != "link"}, "name": dev,
              "disabled": "yes" if settings.get("disabled") in (YES, "yes") else "no"}
    if kind in TUNNELS:
        values.update(ends(kind, link), proto=kind)
        if kind == "ip6tnl":
            values["mode"] = "any"
    if link.get("link"):
        values["interface"] = net.name(link["link"])
    elif kind == "macvlan":
        raise ValueError("A MACVLAN interface needs a parent interface")
    if kind == "vxlan" and "local" in values:
        values["local-address"] = endpoint(values.pop("local"), 4)
    if kind == "bonding":
        values["mode"] = pick(values.get("mode", "802.3ad"), MODES, "bonding mode")
    if kind == "macvlan":
        values["mode"] = pick(values.get("mode", "bridge"), MACVLAN, "MACVLAN mode")
    if kind == "veth" and "peer" not in values:
        # The far end is the kernel's, so its name is made from the name of this one.
        base = net.name(("p-" + dev)[:15])
        values["peer"] = next(name for name in (base, *(f"{base[:12]}-{n}" for n in range(1, 100))) if not _exists(name))
    if kind in ("veth", "vxlan", "macvlan"):
        # The kernel would give the device another address at every start.
        settings["mac-address"] = settings.get("mac-address") or "FE:" + secrets.token_bytes(5).hex(":").upper()
    if kind == "wireguard":
        if values.get("listen-port", "0") == "0":
            values["listen-port"] = _free_port()
        if attrs.get("private-key"):
            values["private-key"] = net.key(attrs["private-key"])
    net.edit(config, ["interface", "add", "tunnel" if kind in TUNNELS else kind], values)
    try:
        if kind in TUNNELS and link.get("ipsec-secret"):
            config["links"][dev]["ipsec-secret"] = link["ipsec-secret"]
        if kind == "bonding" or extra or kind in TUNNELS:
            # A bond is set up in full, since the kernel starts it without link monitoring.
            APPLY[kind](config, dev, {**(OPTIONS[kind] if kind == "bonding" else {}), **extra})
            store(config, dev, kind, extra)
            if kind in TUNNELS:
                clamp(config)
        rest = {k: v for k, v in settings.items() if k != "disabled" and v not in ("", "0")}
        if "mac-address" in rest:
            rest["mac-address"] = mac(rest["mac-address"])
        if rest:
            net.edit(config, ["interface", "set", dev], rest)
    except Exception:
        keep(config, dev, {})
        net.edit(config, ["interface", "remove", dev], {})
        raise
    return dev


def _free_port():
    used = {int(part) for part in re.findall(r"listening port: (\d+)", net.command("wg", "show", "all"))}
    # The first interface has the usual port, and every other one a port that nobody guesses.
    return str(13231 if 13231 not in used else next(port for port in iter(lambda: 32768 + secrets.randbelow(28232), None) if port not in used))


def lasting(config, dev):
    """Whether a device is there at every start. A setting saved for another one would stop the replay at boot."""
    return dev == "lo" or dev in config["links"] or (SYS / dev / "device").exists()


def change(kind, verb, dev, attrs):
    """One change of an interface from a menu or a window. dev is None for a new one."""
    if verb == "set" and attrs.get("name", dev) != dev:
        from openros_rename import follow
        row = next((row for row in view()[0] if row["name"] == dev), {"name": dev})
        return follow(row, attrs, lambda others: change(kind, verb, dev, others))
    if kind in TUNNELS and attrs.get("keepalive"):
        wait, count = openros_keepalive.timer(attrs["keepalive"])
        attrs = {**attrs, "keepalive": f"{span(wait)},{count}"}
    with network() as config:
        if (verb in ("enable", "disable") or verb == "set" and SETTING & attrs.keys()) and not lasting(config, dev):
            raise ValueError(f"{dev} belongs to another service. Change it in the menu of that service")
        if kind in TUNNELS and verb in ("add", "set", "enable"):
            _seal_first(config, dev or attrs.get("name"), kind, {**attrs, **({"disabled": NO} if verb == "enable" else {})})
        if verb == "add":
            return add(config, kind, attrs)
        if verb == "remove":
            remove(config, dev, kind)
        elif verb in ("enable", "disable"):
            net.edit(config, ["interface", "set", dev], {"disabled": "yes" if verb == "disable" else "no"})
        elif verb == "set":
            return modify(config, dev, kind, attrs)
        else:
            raise ValueError("Unsupported interface operation")
    return dev


def remove(config, dev, kind):
    if dev not in config["links"]:
        raise ValueError("This interface belongs to the hardware or to another service")
    members = names(saved(config, dev).get("slaves")) if kind == "bonding" else []
    if any(dev in names(row.get("options", {}).get("slaves")) for row in config["links"].values()):
        raise ValueError("Remove this interface from its bond first")
    peers_ = [key for key, peer in config["peers"].items() if peer["interface"] == dev]
    peers_ += [dev + "/" + public for public in saved(config, dev).get("peers-off", {})]
    if dev in config["ports"]:
        detach(config, dev)
    clamped = {"clamp-tcp-mss", "dont-fragment"} & saved(config, dev).keys()
    net.edit(config, ["interface", "remove", dev], {})
    for key in peers_:
        drop_secrets(*key.split("/", 1))
    for member in members:
        if _exists(member):
            _ip(member, "up")
    if clamped:
        clamp(config)


def modify(config, dev, kind, attrs):
    link, settings, extra = split(kind, attrs)
    if kind != "ethernet" and dev not in config["links"]:
        raise ValueError("Change this interface from the menu that made it")
    if attrs.get("private-key"):
        rekey(dev, attrs["private-key"])
    if link:
        relink(config, dev, kind, link)
    if extra:
        set_options(config, dev, kind, extra)
    values = {k: v for k, v in settings.items() if v != ""}
    if settings.get("mtu") in ("0", ""):
        config["settings"].get(dev, {}).pop("mtu", None)
        values.pop("mtu", None)
        automatic(dev, kind)
    if "mac-address" in values:
        values["mac-address"] = mac(values["mac-address"])
    if "disabled" in values:
        values["disabled"] = "yes" if values["disabled"] in (YES, "yes") else "no"
    if values:
        net.edit(config, ["interface", "set", dev], values)
    return dev


def automatic(dev, kind):
    """The MTU a device has when nobody set one."""
    size = 1500 if kind == "bridge" else TUNNELS.get(kind, (0, 0))[1]
    if size:
        _ip(dev, "mtu", str(size))


def relink(config, dev, kind, values):
    old = config["links"][dev]
    link = {**old, **values}
    if kind == "veth":
        raise ValueError("The peer of a veth interface is fixed. Add a new one")
    if kind in TUNNELS:
        link = {**{k: v for k, v in link.items() if k not in ("remote", "local") and (k != "ipsec-secret" or v)}, **ends(kind, link)}
        if kind == "sit" and ("remote" in link) != ("remote" in old):
            # The kernel does not turn a tunnel to one place into one to many, nor back.
            remake(config, dev, link, {})
            values = {**OPTIONS[kind], **saved(config, dev)}
        config["links"][dev] = link
        try:
            if not way(dev, link)[1]:
                _ip(dev, "down")
            _tunnel(config, dev, values)
            if is_name(old.get("remote")) and not off(config, dev):
                # It may have waited for the address of the former name.
                net.set_link(dev, {"disabled": "no"}, config)
                net.settle_addresses(config, dev)
                net.settle_routes(config)
            clamp(config)
        except Exception:
            config["links"][dev] = old
            raise
    elif kind == "wireguard":
        port = net.number(values["listen-port"] or "0", 0, 65535) or int(_free_port())
        net.command("wg", "set", dev, "listen-port", port)
        link["listen-port"] = port
        config["links"][dev] = link
    elif kind == "bonding":
        config["links"][dev] = link
        current = {**OPTIONS[kind], **saved(config, dev)}
        if current["primary"] not in names(current["slaves"]):
            # It left the bond while the mode had no use for it.
            current["primary"] = "none"
        try:
            _bonding(config, dev, current)
        except Exception:
            config["links"][dev] = old
            _bonding(config, dev, current)
            raise
    elif kind in ("vxlan", "macvlan", "vlan"):
        for key in ("link", "local"):
            if link.get(key) in ("", None):
                link.pop(key, None)
        if kind == "vxlan":
            link["vni"], link["port"] = net.number(link["vni"], 1, 16777215), net.number(link["port"], 1, 65535)
            if link.get("local"):
                link["local"] = endpoint(link["local"], 4)
        elif not link.get("link") or link["link"] == dev:
            raise ValueError("Choose another interface as the parent")
        remake(config, dev, link, {**OPTIONS[kind], **saved(config, dev)})
        set_arp(dev, {**ARP, **{k: v for k, v in saved(config, dev).items() if k in ARP}})


# ---- bridge ports ----
def attach(config, dev, bridge, values):
    if config["links"].get(bridge, {}).get("kind") != "bridge":
        raise ValueError("Select a bridge that OpenROS made")
    if any(dev in names(row.get("options", {}).get("slaves")) for row in config["links"].values()):
        raise ValueError("Remove this interface from its bond first")
    if config["ports"].get(dev) != bridge:
        if _exists(dev):
            net.edit(config, ["interface", "bridge", "port", "add"], {"interface": dev, "bridge": bridge})
        else:
            # A wire of /interface/vpls joins its bridge whenever it gets a device.
            config["ports"][dev] = bridge
        openros_fabric.bridged(dev, config)
    _port(config, dev, values)


def detach(config, dev):
    if dev in config["ports"] and not _exists(dev):
        # The interface went away. There is only the entry left.
        del config["ports"][dev]
    elif dev in config["ports"]:
        net.edit(config, ["interface", "bridge", "port", "remove"], {"interface": dev})
        openros_fabric.bridged(dev, config)


PORT_ARGS = {"unknown-unicast-flood": ("flood", switch), "unknown-multicast-flood": ("mcast_flood", switch),
             "broadcast-flood": ("bcast_flood", switch), "fast-leave": ("fastleave", switch), "bpdu-guard": ("guard", switch),
             "restricted-role": ("root_block", switch),
             "learn": ("learning", lambda v: pick(v, {"auto": "on", "yes": "on", "no": "off"}, "learning mode")),
             "multicast-router": ("mcast_router", lambda v: pick(v, ROUTER, "multicast router mode")),
             "horizon": ("isolated", lambda v: "on" if v and number(v, 0, 4294967295) else "off"),
             # The kernel keeps the upper six bits of the port identifier.
             "priority": ("priority", lambda v: number(v, 0, 240) // 4)}


FRAMES = ("admit-all", "admit-only-vlan-tagged", openros_snooping.UNTAGGED)


# What only the rapid spanning tree of openros_rstpd knows. The protocol of the kernel is the one before it.
RAPID = ("transmit-hold-count", "port-cost-mode", "edge", "point-to-point", "restricted-tcn")
EDGES = ("auto", "no", "no-discover", "yes", "yes-discover")


def _rapid(options):
    """The options of a port that the protocol of the kernel does not know."""
    cost = options.get("path-cost") or 0
    return [key for key in RAPID if options.get(key, PORT.get(key)) != PORT.get(key)] + (["path-cost over 65535"] if int(cost) > 65535 else [])


def _known(bridge, found):
    if found and _text(SYS / bridge / "bridge/stp_state") == "1":
        raise ValueError("Only protocol-mode=rstp and mstp know " + ", ".join(found))


def only_rapid(config, bridge):
    """The options of a bridge and its ports that the protocol of the kernel does not know."""
    found = [key for key in RAPID if key in OPTIONS["bridge"] and saved(config, bridge).get(key, OPTIONS["bridge"][key]) != OPTIONS["bridge"][key]]
    return found + [f"{key} of {dev}" for dev, master in config["ports"].items() if master == bridge for key in _rapid(port_options(config, dev))]


def _port(config, dev, values):
    """Settings of a bridge member. Only those that differ from a fresh port are sent."""
    refused(values, PORT, PORT_FIXED)
    pick(values.get("edge", "auto"), EDGES, "edge setting")
    pick(values.get("point-to-point", "auto"), ("auto", "yes", "no"), "point to point setting")
    pick(values.get("mvrp-registrar-state", "normal"), ("normal", "fixed"), "registrar state")
    pick(values.get("mvrp-applicant-state", "normal-participant"), ("normal-participant", "non-participant"), "applicant state")
    for key in ("restricted-tcn", "trusted", "trusted-ra", "trusted-dhcpv6"):
        switch(values.get(key, NO))
    if values.get("path-cost"):
        number(values["path-cost"], 1, 200000000)
    bridge = config["ports"].get(dev)
    if not values or not bridge:
        return
    if values.get("horizon", "") not in ("", "0"):
        groups = {port_options(config, name).get("horizon") for name, other in config["ports"].items()
                  if other == bridge and name != dev}
        if groups - {values["horizon"], None, "", "0"}:
            raise ValueError("The kernel has one split horizon group per bridge. Use the number of the other ports")
    _known(bridge, _rapid(values))
    given = [(name, str(form(values[key]))) for key, (name, form) in PORT_ARGS.items() if key in values]
    current, frames = {**PORT, **port_options(config, dev), **values}, ""
    if {"pvid", "frame-types"} & values.keys():
        frames = pick(current["frame-types"], FRAMES, "frame type")
        number(current["pvid"], 1, 4094)
    if not _exists(dev):
        return
    for name, value in given:
        _ip(dev, "type", "bridge_slave", name, value)
    if "path-cost" in values:
        # The kernel has room for the short costs only. The rapid spanning tree gets all of it from the saved options.
        _ip(dev, "type", "bridge_slave", "cost", str(min(int(values["path-cost"] or 100), 65535)))
    if frames:
        # Without a PVID the port drops untagged frames.
        _pvid(config, dev, 0 if frames == "admit-only-vlan-tagged" else number(current["pvid"], 1, 4094))


def port_record(config, dev):
    return saved(config, dev).get("bridge-port", {})


def port_options(config, dev):
    if lent(config, dev):
        vlan = saved(config, dev).get("bridge-pvid", "1")
        return {**LENT, **({} if vlan == "1" else {"pvid": vlan})}
    record = port_record(config, dev)
    return record.get("options", {}) if record.get("bridge") == config["ports"].get(dev, record.get("bridge")) else {}


def _keep_port(config, dev, record):
    rest = {k: v for k, v in saved(config, dev).items() if k != "bridge-port"}
    keep(config, dev, {**rest, "bridge-port": record} if record else rest)


TAKEN = "device already added as bridge port"


def wires():
    """The wires of /interface/vpls by name. One has a device only while both of its ends agree on the labels."""
    from openros_mpls_vpls import _configured
    try:
        return {row["name"]: row for row in _configured()}
    except (OSError, ValueError):
        # Settings of the routing daemons that cannot be read are for their own menus to report.
        return {}


def _wired(dev):
    """Whether a wire is in the bridge that its own settings, or those of its BGP service, name."""
    return bool(wires().get(dev, {}).get("bridge")) or (_text(SYS / dev / "ifalias").startswith(PSEUDOWIRE) and (SYS / dev / "master").exists())


def is_port(dev):
    """Whether /interface/bridge/port has an entry for this interface, also one that is off."""
    config = net.load()
    return dev in config["ports"] or bool(port_record(config, dev).get("disabled"))


def join(dev):
    """Put a wire that has just got its device into the bridge it is saved in. The caller has the network lock."""
    config = net.load()
    bridge = config["ports"].get(dev)
    if not bridge or not _exists(bridge) or not _exists(dev):
        return
    net.command("ip", "link", "set", "dev", dev, "master", bridge)
    if not (SYS / bridge / "bridge").is_dir():
        return  # A VRF. It has no settings for a port.
    _port(config, dev, {k: v for k, v in port_options(config, dev).items() if k != "comment"})
    openros_switching.rejoin(config, dev)
    openros_snooping.settle(config)
    # Without its program a spanning tree keeps the port closed.
    attempt(openros_rstpd.settle, config)
    attempt(openros_mvrpd.settle, config)


def equip(dev):
    """Put what is kept for a wire on the device that it has just got. The caller has the network lock."""
    config = net.load()
    own = [cidr for named, cidr in config["addresses"] if named == dev]
    if dev not in config["ports"]:
        attempt((Path("/proc/sys/net/ipv6/conf") / dev / "disable_ipv6").write_text, "0\n")
    for cidr in own:
        attempt(net.address, dev, cidr, False, False, net.peer_of(config, dev, cidr))
    if own or any(row.get("interface") == dev for row in config["routes"]):
        net.settle_routes(config)
    if config["dhcp"].get(dev):
        attempt(net.dhcp_client, dev, True, config)
    for queue in config["queues"].values():
        if queue["target"] == dev:
            attempt(net.shape, queue)
    if dev in config["servers"]:
        attempt(net.restart_dns, config)


def follow_ports(names):
    """names: {interface: its new name, or None when it is gone}. The caller has the network lock."""
    config = net.load()
    before = json.dumps(config)
    for table in ("ports", "options"):
        rows = {names.get(dev, dev): row for dev, row in config.get(table, {}).items() if names.get(dev, dev)}
        if rows or table in config:
            config[table] = rows
    if json.dumps(config) != before:
        net.atomic(net.STATE, json.dumps(config, indent=2) + "\n")


def change_port(verb, dev, attrs):
    """Add, change or remove a bridge port. A port that is off is kept here and not in the network state's list."""
    with network() as config:
        record = port_record(config, dev) if dev else {}
        have = port_options(config, dev) if dev else {}
        if dev and dev not in config["ports"] and not record and _wired(dev):
            raise ValueError("The wire is in this bridge by its own settings. Change its bridge there")
        if dev and lent(config, dev):
            raise ValueError("The VXLAN is in this bridge by its own setting. Change its bridge there")
        if verb == "remove":
            detach(config, dev)
            _keep_port(config, dev, None)
            if kind_of(config, dev) == "vxlan" and saved(config, dev).get("bridge"):
                _vxlan(config, dev, {"bridge": saved(config, dev)["bridge"]})
            return dev
        given = {k: v if v != "" else PORT[k] for k, v in attrs.items() if k in PORT}
        wanted = {k: v for k, v in {**have, **given}.items() if v != PORT[k]}
        bridge = attrs.get("bridge") or config["ports"].get(dev) or record.get("bridge", "")
        target = net.name(attrs.get("interface") or dev)
        off = {"enable": False, "disable": True}.get(verb, record.get("disabled", False))
        if "disabled" in attrs:
            off = attrs["disabled"] in (YES, "yes")
        if target != dev and (target in config["ports"] or port_record(config, target).get("disabled") or _wired(target)):
            raise ValueError(TAKEN)
        if not _exists(target) and target not in wires():
            raise ValueError("No such interface")
        if config["links"].get(bridge, {}).get("kind") != "bridge" or target == bridge:
            raise ValueError("Select a bridge that OpenROS made and another interface")
        refused(wanted, PORT, PORT_FIXED)
        if dev and target != dev:
            detach(config, dev)
            _keep_port(config, dev, None)
        if off:
            detach(config, target)
        else:
            fresh = config["ports"].get(target) != bridge
            try:
                attach(config, target, bridge, wanted if fresh else given)
            except Exception:
                if verb == "add":
                    detach(config, target)
                elif not fresh:
                    _port(config, target, {**{k: PORT[k] for k in given}, **have})
                raise
        # A VXLAN whose own setting names the same bridge.
        entry = saved(config, target).get("bridge") == bridge
        kept = {"bridge": bridge, **({"disabled": True} if off else {}), **({"options": wanted} if wanted else {}), **({"entry": True} if entry else {})}
        _keep_port(config, target, kept if off or wanted or entry else None)
        return target


# ---- the instances of MSTP ----
def _table(config, dev, name):
    return saved(config, dev).get(name, {})


def _put(config, dev, name, table):
    keep(config, dev, {**{key: value for key, value in saved(config, dev).items() if key != name}, **({name: table} if table else {})})


def _active(table):
    return {msti: row for msti, row in table.items() if row.get("disabled") != YES}


def instances(config, bridge):
    """The region and the instances of a bridge, as openros_rstpd takes them."""
    own, table = {**OPTIONS["bridge"], **saved(config, bridge)}, _active(_table(config, bridge, "msti"))
    spans = [(span.partition("-"), int(msti)) for msti, row in table.items() for span in row["vlan-mapping"].split(",")]
    return {"name": own["region-name"], "revision": int(own["region-revision"]), "hops": int(own["max-hops"]),
            "vlans": sorted([int(first), int(last or first), msti] for (first, _, last), msti in spans),
            "instances": {msti: int(row["priority"], 16) for msti, row in table.items()}}


def overrides(config, dev):
    """{instance: [priority, cost]} of a port that has its own for some."""
    return {msti: [int(row["priority"], 16), int(row.get("internal-path-cost") or 0)] for msti, row in _active(_table(config, dev, "mst")).items()}


def _ref(*parts):
    return "*" + hashlib.sha256("/".join(parts).encode()).hexdigest()[:7].upper()


def _several(rows):
    """{bridge: what the program says about it, or None} of the bridges that run MSTP."""
    return {row["name"]: openros_rstpd.status(_text(SYS / row["name"] / "ifindex")) for row in rows
            if row["kind"] == "bridge" and row["protocol-mode"] == "mstp"}


def msti_rows():
    """The instances of all bridges. The CIST has the VLANs that are in none."""
    rows, config = view()
    result, live = [], _several(rows)
    for row in rows:
        name = row["name"]
        table = _table(config, name, "msti") if row["kind"] == "bridge" else {}
        on = live.get(name) if not row["disabled"] else None
        if name in live:
            taken = set().union(*(openros_switching._vids({"vlan-ids": item["vlan-mapping"]}) for item in _active(table).values()))
            result.append({".id": _ref("msti", name, "0"), "bridge": name, "identifier": "0", "priority": row["priority"], "disabled": False,
                           "vlan-mapping": ",".join(openros_switching._spans(set(range(1, 4095)) - taken)), "dynamic": True, "used": True, "tree": on and {
                               "identifier": on["identifier"], "root": on["regional"], "cost": on["root-cost"], "port": on["root-port"]}})
        for msti, item in table.items():
            result.append({".id": _ref("msti", name, msti), "bridge": name, "identifier": msti, "dynamic": False, "priority": item["priority"],
                           "vlan-mapping": item["vlan-mapping"], "disabled": item.get("disabled") == YES, "comment": item.get("comment", ""),
                           "used": name in live, "tree": on["trees"].get(msti) if on and item.get("disabled") != YES else None})
    return result


def _entered(table, old, new, row):
    """A table with a changed entry in its old place, or with a new one at the end."""
    return {**{new if name == old else name: row if name == old else item for name, item in table.items()}, new: row}


def change_msti(verb, key, attrs):
    """Add, change or remove an instance of a bridge."""
    old = next((row for row in msti_rows() if row[".id"] == key), None) if key else {}
    if old is None:
        raise ValueError("no such item")
    if old.get("dynamic"):
        raise ValueError("The CIST is there as long as the bridge runs MSTP. Its priority is that of the bridge")
    with network() as config:
        bridge, msti = attrs.get("bridge") or old["bridge"], str(number(attrs.get("identifier") or old["identifier"], 1, 31))
        if verb == "remove" or old and bridge != old["bridge"]:
            _put(config, old["bridge"], "msti", {name: row for name, row in _table(config, old["bridge"], "msti").items() if name != old["identifier"]})
        if verb == "remove":
            return key
        if config["links"].get(bridge, {}).get("kind") != "bridge":
            raise ValueError("input does not match any value of bridge")
        given = {**{name: old[name] for name in ("priority", "vlan-mapping", "comment") if name in old}, "disabled": YES if old.get("disabled") else NO, **attrs}
        priority, vids = number(given.get("priority") or "0x8000", 0, 65535), openros_switching._vids({"vlan-ids": given.get("vlan-mapping", "")})
        table = _table(config, bridge, "msti")
        others = {name: row for name, row in table.items() if (bridge, name) != (old.get("bridge"), old.get("identifier"))}
        if priority & 0xFFF:
            raise ValueError("only 4 highest bits can be used in priority")
        if msti in others:
            raise ValueError("msti already exists")
        if any(vids & openros_switching._vids({"vlan-ids": row["vlan-mapping"]}) for row in others.values()):
            raise ValueError("vlan is already assigned to an msti")
        _put(config, bridge, "msti", _entered(table, old.get("identifier"), msti, {
            "priority": f"0x{priority:04x}", "vlan-mapping": ",".join(openros_switching._spans(vids)),
            **({"disabled": YES} if given["disabled"] in (YES, "yes") else {}), **({"comment": given["comment"]} if given.get("comment") else {})}))
        return _ref("msti", bridge, msti)


def override_rows():
    """What the ports have of their own in an instance, and the usual values of the other ports of a bridge with MSTP."""
    rows, config = view()
    found, live = [], _several(rows)
    known, mstis = {row["name"]: row for row in rows}, {bridge: sorted(_active(_table(config, bridge, "msti")), key=int) for bridge in live}
    for dev in dict.fromkeys([*config["ports"], *config["links"], *config.get("options", {})]):
        table, bridge = _table(config, dev, "mst"), config["ports"].get(dev)
        own = _own(live.get(bridge), dev)
        for msti in dict.fromkeys([*table, *mstis.get(bridge, ())]):
            item = table.get(msti, {})
            on = item.get("disabled") != YES and known.get(dev, {}).get("running") and own.get("trees", {}).get(msti)
            found.append({".id": _ref("mst", dev, msti), "interface": dev, "identifier": msti, "priority": item.get("priority", "0x80"),
                          "internal-path-cost": item.get("internal-path-cost", ""), "disabled": item.get("disabled") == YES, "dynamic": not item,
                          "comment": item.get("comment", ""), "used": msti in mstis.get(bridge, ()), "port": own, "tree": on or None,
                          "root-cost": ((live.get(bridge) or {}).get("trees", {}).get(msti) or {}).get("cost", 0)})
    return found


def _own(found, dev):
    return (found or {"ports": {}})["ports"].get(_text(SYS / dev / "ifindex"), {})


def tree_ports(bridge, msti):
    """{port: what the program says about it in one instance, and its number} of a bridge with MSTP."""
    found = openros_rstpd.status(_text(SYS / bridge / "ifindex")) or {"ports": {}}
    reports = {dev: (index, found["ports"][index]) for dev, home in net.load()["ports"].items()
               if home == bridge and (index := _text(SYS / dev / "ifindex")) in found["ports"]}
    return {dev: {**(port if msti == "0" else port["trees"].get(msti, {"role": "disabled"})), "index": int(index)} for dev, (index, port) in reports.items()}


def change_override(verb, key, attrs):
    """Give a port another priority or cost in an instance."""
    old = next((row for row in override_rows() if row[".id"] == key), None) if key else {}
    if old is None:
        raise ValueError("no such item")
    if old.get("dynamic"):
        raise ValueError("The port has its usual values in this instance. Add an entry to give it others")
    modes = {row["name"]: row.get("protocol-mode") for row in view()[0]}
    with network() as config:
        dev, msti = net.name(attrs.get("interface") or old["interface"]), str(number(attrs.get("identifier") or old["identifier"], 1, 31))
        if verb == "remove" or old and dev != old["interface"]:
            _put(config, old["interface"], "mst", {name: row for name, row in _table(config, old["interface"], "mst").items() if name != old["identifier"]})
        if verb == "remove":
            return key
        if dev != old.get("interface"):
            if dev not in config["ports"]:
                raise ValueError("no such port")
            if modes.get(config["ports"][dev]) != "mstp":
                raise ValueError("not an mstp bridge")
        table = _table(config, dev, "mst")
        if msti in table and (dev, msti) != (old.get("interface"), old.get("identifier")):
            raise ValueError("already added")
        given = {**{name: old[name] for name in ("priority", "internal-path-cost", "comment") if name in old}, "disabled": YES if old.get("disabled") else NO, **attrs}
        priority, cost = number(given.get("priority") or "0x80", 0, 240), given.get("internal-path-cost") or ""
        if priority % 16:
            raise ValueError("Use a port priority in steps of 16")
        if cost:
            number(cost, 1, 200000000)
        _put(config, dev, "mst", _entered(table, old.get("identifier"), msti, {
            "priority": f"0x{priority:02x}", **({"internal-path-cost": cost} if cost else {}), **({"disabled": YES} if given["disabled"] in (YES, "yes") else {}),
            **({"comment": given["comment"]} if given.get("comment") else {})}))
        return _ref("mst", dev, msti)


# ---- WireGuard ----
def _secrets(dev, public):
    tag = hashlib.sha256(f"{dev}/{public}".encode()).hexdigest()[:12]
    return {"preshared-key": net.KEYS / (tag + ".psk"), "private-key": net.KEYS / (tag + ".key")}


def drop_secrets(dev, public):
    for file in _secrets(dev, public).values():
        file.unlink(missing_ok=True)


def rekey(dev, private):
    private, file = net.key(private), net.KEYS / (net.name(dev) + ".key")
    old = file.read_text()
    net.command("wg", "pubkey", stdin=private + "\n")
    net.atomic(file, private + "\n")
    try:
        net.command("wg", "set", dev, "private-key", file)
    except ValueError:
        net.atomic(file, old)
        raise


CLIENT = {"client-address", "client-dns", "client-endpoint", "client-keepalive", "client-listen-port", "client-allowed-address"}
PEER = {"name", "comment", "responder", *CLIENT}


def peers(config, live=True):
    """Every peer with its state, the disabled ones too."""
    state_ = {}
    if live and any(link["kind"] == "wireguard" for link in config["links"].values()):
        for line in net.command("wg", "show", "all", "dump").splitlines():
            parts = line.split("\t")
            if len(parts) == 9:
                state_[parts[0], parts[1]] = parts[2:]
    rows = [(peer, False) for peer in config["peers"].values()]
    for link in config["links"].values():
        rows += [(peer, True) for peer in link.get("options", {}).get("peers-off", {}).values()]
    taken = set()
    for peer, off in rows:
        dev, public = peer["interface"], peer["public-key"]
        host, _, port = peer.get("endpoint", "").rpartition(":")
        own = {(dev, cidr) for cidr in net.allowed(peer)} if not off else set()
        covered = bool(own & taken)
        taken |= own
        row = {**peer, ".id": peer_id(dev, public), "disabled": off, "endpoint-address": host.strip("[]"), "endpoint-port": port,
               "persistent-keepalive": span(peer["persistent-keepalive"]) if peer.get("persistent-keepalive") else ""}
        if covered:
            row["about"] = "an earlier peer has one of these addresses and keeps it"
        for key, file in _secrets(dev, public).items():
            row[key] = _text(file)
        state = state_.get((dev, public))
        if state:
            host, _, port = state[1].rpartition(":") if state[1] != "(none)" else ("", "", "")
            row.update({"current-endpoint-address": host.strip("[]"), "current-endpoint-port": port, "rx": state[4], "tx": state[5]})
            if int(state[3]):
                row["last-handshake"] = span(max(0, int(time.time()) - int(state[3])))
        yield row


def peer_id(dev, public):
    return "*" + hashlib.sha256(f"{dev}/{public}".encode()).hexdigest()[:7].upper()


def peer_spec(attrs):
    """A peer as the network state keeps it, with the names and client settings next to it."""
    values = {k: v for k, v in attrs.items() if v != ""}
    if not re.fullmatch(r"[A-Za-z0-9+/]{43}=", str(values.get("public-key", ""))):
        raise ValueError("Enter the public key of the peer, 44 characters in base64")
    if values.get("persistent-keepalive"):
        values["persistent-keepalive"] = str(int(seconds(values["persistent-keepalive"])))
    if values.get("endpoint-port") == "0":
        del values["endpoint-port"]
    if values.get("endpoint-address") and not values.get("endpoint-port"):
        raise ValueError("Specify the endpoint port too")
    peer = net.peer_spec({k: v for k, v in values.items() if k != "endpoint"})
    if peer.get("persistent-keepalive") == 0:
        del peer["persistent-keepalive"]
    peer.update({k: values[k] for k in PEER if values.get(k) not in (None, "", NO)})
    for key in ("client-address", "client-allowed-address"):
        for part in filter(None, peer.get(key, "").split(",")):
            ip.ip_interface(part)
    for part in filter(None, peer.get("client-dns", "").split(",")):
        ip.ip_address(part)
    if peer.get("client-endpoint") and not re.fullmatch(r"[0-9A-Za-z.:-]{1,253}", peer["client-endpoint"]):
        raise ValueError("Expected an address or a host name as the client's endpoint")
    if peer.get("client-listen-port"):
        net.number(peer["client-listen-port"], 0, 65535)
    if peer.get("client-keepalive"):
        seconds(peer["client-keepalive"])
    return peer


def _put_peer(config, peer, off):
    dev, public = peer["interface"], peer["public-key"]
    kept = saved(config, dev)
    disabled = {k: v for k, v in kept.get("peers-off", {}).items() if k != public}
    if off:
        if old := config["peers"].pop(dev + "/" + public, None):
            net.command("wg", "set", dev, "peer", public, "remove")
            net.settle_peers(config, dev, net.allowed(old))
        disabled[public] = peer
    else:
        plain = dict(peer)
        if plain.get("responder") == YES:
            # A responder waits for the other side, so the kernel does not get an address to call.
            plain = {k: v for k, v in plain.items() if k not in ("endpoint", "persistent-keepalive")}
        net.set_peer(config, plain)
        config["peers"][dev + "/" + public] = peer
        psk = _secrets(dev, public)["preshared-key"]
        net.command("wg", "set", dev, "peer", public, "preshared-key", psk if psk.exists() else "/dev/null",
                    *([] if "persistent-keepalive" in plain else ["persistent-keepalive", "0"]))
    keep(config, dev, {**{k: v for k, v in kept.items() if k != "peers-off"}, **({"peers-off": disabled} if disabled else {})})


def change_peer(verb, ident, attrs):
    from openros_serial_access import check_detach
    attrs = dict(attrs)
    with network() as config:
        old = None
        if ident:
            old = next((r for r in peers(config) if r[".id"] == ident), None)
            if old is None:
                raise ValueError("This peer is gone")
        if verb == "remove":
            check_detach({old["interface"]}, public=old["public-key"])
            _drop_peer(config, old)
            drop_secrets(old["interface"], old["public-key"])
            return old[".id"]
        secret = {}
        for key, make in (("private-key", "genkey"), ("preshared-key", "genpsk")):
            value = attrs.pop(key, None)
            if value is not None:
                secret[key] = "" if value in ("", "none") else net.command("wg", make) if value == "auto" else net.key(value)
        if secret.get("private-key"):
            attrs["public-key"] = net.command("wg", "pubkey", stdin=secret["private-key"] + "\n")
        fields = {k: str(old[k]) for k in ("interface", "public-key", "allowed-address", "endpoint-address", "endpoint-port",
                                           "persistent-keepalive", *PEER) if old and k in old}
        off = attrs.pop("disabled", str(old["disabled"]).lower() if old else NO) in (YES, "yes")
        off = {"enable": False, "disable": True}.get(verb, off)
        peer = peer_spec({**fields, **attrs})
        dev, public = peer["interface"], peer["public-key"]
        if config["links"].get(dev, {}).get("kind") != "wireguard":
            raise ValueError("Select a WireGuard interface")
        known = {r[".id"] for r in peers(config, False)} - ({old[".id"]} if old else set())
        if peer_id(dev, public) in known:
            raise ValueError("This interface already has a peer with that public key")
        if verb == "add" and "name" not in peer:
            taken = {r.get("name") for r in peers(config, False)}
            peer["name"] = next(f"peer{n}" for n in range(1, 100000) if f"peer{n}" not in taken)
        moved = old and (old["interface"], old["public-key"]) != (dev, public)
        # A new peer starts without keys, also when an earlier one with this public key left some behind.
        kept = {key: old.get(key, "") if old else "" for key in ("private-key", "preshared-key")}
        if moved and old["public-key"] != public and "private-key" not in secret:
            kept["private-key"] = ""
        files, before = _secrets(dev, public), {}
        for key, value in {**kept, **secret}.items():
            before[key] = files[key].read_text() if files[key].exists() else None
            if value:
                net.atomic(files[key], value + "\n")
            else:
                files[key].unlink(missing_ok=True)
        try:
            if moved:
                _drop_peer(config, old)
            elif old and not old["disabled"] and not off:
                # The kernel keeps an endpoint that the new settings no longer name.
                net.command("wg", "set", dev, "peer", public, "remove")
            _put_peer(config, peer, off)
        except Exception:
            for key, value in before.items():
                if value is None:
                    files[key].unlink(missing_ok=True)
                else:
                    net.atomic(files[key], value)
            if old:
                _put_peer(config, peer_spec(fields), old["disabled"])
            raise
        if moved:
            drop_secrets(old["interface"], old["public-key"])
        return peer_id(dev, public)


def _drop_peer(config, row):
    dev, public = row["interface"], row["public-key"]
    if old := config["peers"].pop(dev + "/" + public, None):
        net.command("wg", "set", dev, "peer", public, "remove")
        net.settle_peers(config, dev, net.allowed(old))
    kept = saved(config, dev)
    disabled = {k: v for k, v in kept.get("peers-off", {}).items() if k != public}
    keep(config, dev, {**{k: v for k, v in kept.items() if k != "peers-off"}, **({"peers-off": disabled} if disabled else {})})


def client_config(config, row):
    """A wg-quick file for the other side of a peer, or "" while its private key is not known here."""
    if not row.get("private-key"):
        return ""
    link = config["links"].get(row["interface"], {})
    lines = ["[Interface]", "ListenPort = " + str(row.get("client-listen-port") or 51820), "PrivateKey = " + row["private-key"]]
    if row.get("client-address"):
        lines.append("Address = " + row["client-address"])
    if row.get("client-dns"):
        lines.append("DNS = " + row["client-dns"])
    lines += ["", "[Peer]", "PublicKey = " + _public(row["interface"])]
    lines.append("AllowedIPs = " + (row.get("client-allowed-address") or "0.0.0.0/0,::/0").replace(",", ", "))
    host = row.get("client-endpoint")
    if host:
        lines.append(f"Endpoint = {'[' + host + ']' if ':' in host else host}:{link.get('listen-port', 0)}")
    if row.get("preshared-key"):
        lines.append("PresharedKey = " + row["preshared-key"])
    if row.get("client-keepalive"):
        lines.append("PersistentKeepalive = " + str(int(seconds(row["client-keepalive"]))))
    return "\n".join(lines) + "\n"


def export_config(dev):
    """A WireGuard interface and its enabled peers as a wg-quick file."""
    config = net.load()
    if config["links"].get(dev, {}).get("kind") != "wireguard":
        raise ValueError("Select a WireGuard interface")
    lines = ["[Interface]", "PrivateKey = " + (net.KEYS / (dev + ".key")).read_text().strip(),
             "ListenPort = " + str(config["links"][dev]["listen-port"])]
    lines += ["Address = " + address for name, address in config["addresses"] if name == dev]
    for peer in peers(config, False):
        if peer["interface"] != dev or peer["disabled"]:
            continue
        lines += ["", "[Peer]", "PublicKey = " + peer["public-key"]]
        if peer.get("preshared-key"):
            lines.append("PresharedKey = " + peer["preshared-key"])
        if peer["allowed-address"]:
            lines.append("AllowedIPs = " + peer["allowed-address"].replace(",", ", "))
        if peer.get("endpoint"):
            lines.append("Endpoint = " + peer["endpoint"])
        if peer.get("persistent-keepalive"):
            lines.append("PersistentKeepalive = " + str(int(seconds(peer["persistent-keepalive"]))))
    return "\n".join(lines) + "\n"


def parse_config(text):
    """The interface section and the peers of a wg-quick file."""
    if len(text) > 65536:
        raise ValueError("The file is too large for a WireGuard configuration")
    interface, found, current = {}, [], None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.lower() == "[interface]":
            current = interface
        elif line.lower() == "[peer]":
            current = {}
            found.append(current)
        elif "=" in line and current is not None:
            key, value = (part.strip() for part in line.split("=", 1))
            key = key.lower()
            current[key] = current[key] + "," + value if key in ("address", "allowedips") and key in current else value
        else:
            raise ValueError("This is no WireGuard configuration")
    if "privatekey" not in interface:
        raise ValueError("The file has no private key for the interface")
    return interface, found


def import_config(text, name):
    """Make an interface and its peers from a wg-quick file."""
    interface, found = parse_config(text)
    attrs = {"name": name, "private-key": interface["privatekey"]}
    for source, target in (("listenport", "listen-port"), ("mtu", "mtu")):
        if interface.get(source):
            attrs[target] = interface[source]
    dev = change("wireguard", "add", None, attrs)
    try:
        for row in found:
            values = {"interface": dev, "public-key": row.get("publickey", ""), "allowed-address": row.get("allowedips", "").replace(" ", ""),
                      "persistent-keepalive": row.get("persistentkeepalive", ""), "preshared-key": row.get("presharedkey", "none")}
            if row.get("endpoint"):
                host, _, port = row["endpoint"].rpartition(":")
                values.update({"endpoint-address": host.strip("[]"), "endpoint-port": port})
            change_peer("add", None, values)
        with network() as config:
            for address in filter(None, interface.get("address", "").replace(" ", "").split(",")):
                item = net.address(dev, address)
                if item not in config["addresses"]:
                    config["addresses"].append(item)
    except Exception:
        change("wireguard", "remove", dev, {})
        raise
    return dev


# ---- live view ----
def _links():
    return json.loads(net.command("ip", "-s", "-d", "-j", "link", "show"))


def _queued(links):
    """Add the frames that the queue of each link dropped. They are not among the counters of the link."""
    try:
        drops = {row["dev"]: row.get("drops", 0) for row in json.loads(net.command("tc", "-j", "-s", "qdisc", "show", "root") or "[]")
                 if row.get("root")}
    except (*ERRORS, TypeError, KeyError):
        drops = {}
    for link in links:
        link["queue-drops"] = drops.get(link["ifname"], 0)
    return links


def _link(dev):
    return json.loads(net.command("ip", "-d", "-j", "link", "show", "dev", dev))[0]


def _detail(dev):
    return _link(dev).get("linkinfo", {})


_lock, _cache, _meter, _seen, _running = threading.RLock(), {}, {}, {}, {}


def forget():
    """The next view is read from the kernel."""
    _cache.clear()


def rates(index, counters, now):
    """Bits and packets per second since the last sample at least half a second ago."""
    past = _meter.get(index)
    if past is None or any(counters[key] < past[1][key] for key in counters):
        _meter[index] = (now, counters, dict.fromkeys(counters, 0))
        return _meter[index][2]
    elapsed = now - past[0]
    if elapsed < .5:
        return past[2]
    result = {key: round((counters[key] - past[1][key]) * (8 if key.endswith("bytes") else 1) / elapsed) for key in counters}
    if elapsed > 30:
        # Nobody looked for a while. An average over that time is no current rate.
        result = dict.fromkeys(counters, 0)
    _meter[index] = (now, counters, result)
    return result


def _uptime():
    return float(_text("/proc/uptime", "0").split()[0])


def _started():
    """What note_start() found: the number of carrier changes and the uptime by interface number."""
    try:
        return json.loads(STARTED.read_text())
    except (OSError, ValueError):
        return {}


def note_start():
    """Remember which links are up when the router has started. Later changes are seen as they happen."""
    net.atomic(STARTED, json.dumps({link["ifindex"]: [_text(SYS / link["ifname"] / "carrier_changes"), _uptime()]
                                    for link in _links() if "LOWER_UP" in link.get("flags", [])}))


def _listen():
    """Note when links come up and go down, from the kernel's own messages."""
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as sock:
            sock.bind((0, 1))
            for base in SYS.iterdir():
                if _text(base / "ifindex"):
                    _running.setdefault(int(_text(base / "ifindex")), _text(base / "carrier") == "1")
            while True:
                data = sock.recv(65536)
                while len(data) >= 16:
                    size, kind = struct.unpack_from("=IH", data)
                    if size < 16:
                        break
                    if kind == 16 and size >= 32:
                        index, flags = struct.unpack_from("=iI", data, 20)
                        # A link, and not dormant: a tunnel whose far end is silent keeps its carrier.
                        up = flags & 0x10040 == 0x10040
                        if _running.get(index, False) != up:
                            _seen.setdefault(index, {})["up" if up else "down"] = _uptime()
                        _running[index] = up
                    elif kind == 17:
                        _running.pop(struct.unpack_from("=i", data, 20)[0], None)
                    data = data[(size + 3) & ~3:]
    except OSError:
        _cache.pop("listener", None)


def _base():
    try:
        return json.loads(COUNTERS.read_text())
    except (OSError, ValueError):
        return {}


def reset_counters(dev=None):
    """Count from zero again. The kernel keeps its counters, so the view starts from these values."""
    found = _base()
    for link in _queued(_links()):
        if dev in (None, link["ifname"]):
            found[str(link["ifindex"])] = _counters(link)
    net.atomic(COUNTERS, json.dumps(found))
    forget()


def _counters(link):
    stats = link.get("stats64", link.get("stats", {}))
    found = {f"{side}-{name}": stats.get(side, {}).get(key, 0) for side in ("rx", "tx")
             for name, key in (("bytes", "bytes"), ("packets", "packets"), ("drops", "dropped"), ("errors", "errors"))}
    return {**found, "tx-queue-drops": link.get("queue-drops", 0)}


# What the pseudowires of /interface/vpls call both ends of their veth pair. The near end is the interface.
PSEUDOWIRE = "OpenROS-pw-"


def kind(link, config, tunnels=()):
    """Which menu an interface belongs to."""
    name, info = link["ifname"], link.get("linkinfo", {}).get("info_kind")
    if name in config["links"]:
        return kind_of(config, name)
    if name in tunnels:
        return tunnels[name][0]
    if link.get("ifalias", "").startswith(PSEUDOWIRE):
        return "vpls"
    if info:
        return {"bond": "bonding", "batadv": "mesh"}.get(info, info)
    if (SYS / name / "mesh").is_dir():
        return "mesh"
    if _text(SYS / name / "tun_flags"):
        return "tun"
    if (SYS / name / "phy80211").exists():
        return "wifi"
    return {"loopback": "loopback", "ppp": "ppp"}.get(link.get("link_type"), "ethernet")


def unused(link, config, far):
    """A device of the kernel itself, or the far end of a veth pair, that nobody configured."""
    name = link["ifname"]
    if (link.get("ifalias", "").startswith(PSEUDOWIRE) and re.fullmatch("or(?:pw|vd|bp)[0-9a-f]{1,8}", name)
            or link.get("link_type") == "pimreg"):
        return True
    if name not in FALLBACK and name not in far or name in config["links"]:
        return False
    return not (name in config["ports"] or name in config["settings"] or link.get("master") or name in config["dhcp"]
                or any(dev == name for dev, _ in config["addresses"]))


def shown(links):
    """The entries of an "ip -j" listing without the devices that no menu lists."""
    config = net.load()
    far = {row.get("peer") for row in config["links"].values() if row["kind"] == "veth"}
    return [link for link in links if not unused(link, config, far)]


_watcher = []


def view():
    """All interfaces, read at most once a second."""
    with _lock:
        if not _watcher:
            _watcher.append(threading.Thread(target=_listen, daemon=True))
            _watcher[0].start()
        now = time.monotonic()
        if _cache and now - _cache["time"] < .9:
            return _cache["rows"], _cache["config"]
        config, links = net.load(), _queued(_links())
        from openros_eoip import V4, V6, DB
        ethernet = DB.load() if DB.path.is_file() else {}
        tunnels = {row["name"]: (what, row["mtu"]) for path, what in ((V4, "eoip"), (V6, "eoipv6")) for row in ethernet.get(path, [])}
        import openros_vrrp
        # keepalived makes these as MACVLAN devices.
        tunnels.update({row["name"]: ("vrrp", "1500") for row in openros_vrrp.rows() if openros_vrrp.own(row)})
        far = {row.get("peer") for row in config["links"].values() if row["kind"] == "veth"}
        base, uptime, rows = _base(), _uptime(), []
        vrf = {link["ifname"] for link in links if link.get("linkinfo", {}).get("info_kind") == "vrf"}
        from openros_ports import defaults
        first = defaults()
        for link in links:
            if unused(link, config, far):
                continue
            row = _row(link, config, tunnels, base, uptime, now)
            if row["kind"] == "ethernet":
                row["default-name"] = first.get(row["name"], row["name"])
            if link.get("master") in vrf:
                row["vrf"], row["slave"] = link["master"], False
            rows.append(row)
        _twins(rows)
        _cache.update(time=now, rows=rows, config=config)
        return rows, config


# These have an address of their own. A bridge, a VLAN and the ports of a bond share one with others as a rule.
OWN_ADDRESS = {"ethernet", "eoip", "eoipv6", "mesh", "veth", "vxlan", "vpls", "wifi", "tun"}


def _twins(rows):
    """Tell each interface that is on which others have its MAC address, since their neighbours cannot tell them apart."""
    found = {}
    for row in rows:
        bonded = row["device"].get("linkinfo", {}).get("info_slave_kind") == "bond"
        if row["kind"] in OWN_ADDRESS and row.get("mac-address", NO_MAC) != NO_MAC and not bonded:
            found.setdefault(row["mac-address"], []).append(row)
    for same in found.values():
        for row in same if len(same) > 1 else ():
            if not row["disabled"]:
                row["twins"] = sorted(other["name"] for other in same if other is not row)


def _row(link, config, tunnels, base, uptime, now):
    name, index, flags = link["ifname"], link["ifindex"], link.get("flags", [])
    what, info = kind(link, config, tunnels), link.get("linkinfo", {}).get("info_data", {})
    up, counters = "UP" in flags, _counters(link)
    running = up and ("LOWER_UP" in flags or link.get("operstate") == "UNKNOWN")
    since = base.get(str(index), {})
    if any(counters[key] < since.get(key, 0) for key in counters):
        since = {}
    speed, seen = rates(index, counters, now), _seen.get(index, {})
    row = {"name": name, "ifindex": index, "kind": what, "device": link, "info": info, "mtu": str(link["mtu"]),
           "actual-mtu": str(link["mtu"]), "disabled": not up, "running": running, "vrf": "main",
           "slave": "master" in link, "master": link.get("master", ""), "answer-time": int(uptime),
           "link-downs": _text(SYS / name / "carrier_down_count", "0")}
    if link.get("address", "").count(":") == 5:
        row["mac-address"] = link["address"].upper()
    # A radio takes the settings of a port, in the windows of its own menu.
    if what in OPTIONS or what == "wifi":
        row.update(OPTIONS["ethernet" if what == "wifi" else what])
        row.update({k: v for k, v in saved(config, name).items() if isinstance(v, str)})
    for side in ("up", "down"):
        if side in seen:
            row["last-link-" + side] = seen[side]
    if "up" not in seen and "LOWER_UP" in flags:
        # It is up since the start, unless the kernel has counted a change that nobody watched.
        changes, moment = _started().get(str(index), (None, None))
        if changes == _text(SYS / name / "carrier_changes"):
            row["last-link-up"] = moment
    for key, value in counters.items():
        row[key] = value - since.get(key, 0)
        row[key + "-rate"] = speed[key]
    if name in tunnels:
        row["mtu"] = str(tunnels[name][1])
    if what in DETAIL:
        DETAIL[what](row, config["links"].get(name, {}), info, config)
    return row


def _tick(info, key):
    return span(int(info[key]) / 100)


def _identity(text):
    """8000.52:54:0:12:34:56 as priority and address, with every part of the address in two digits."""
    priority, _, address = str(text).partition(".")
    parts = address.split(":") if ":" in address else [address[i:i + 2] for i in range(0, 12, 2)]
    return priority.upper(), ":".join(part.rjust(2, "0") for part in parts).upper()


def _bridge_row(row, link, info, config):
    rapid = "mstp" if info.get("mst_enabled") else "rstp"
    row["protocol-mode"] = {0: "none", 1: "stp"}.get(info.get("stp_state"), rapid)
    if row["protocol-mode"] != rapid and (wanted := openros_switching.unserved(row["name"])):
        # What the bridge is set to. The note of its row says what it does.
        row["stp-missing"], row["protocol-mode"] = row["protocol-mode"], wanted
    row["vlan-filtering"], row["igmp-snooping"] = bool(info.get("vlan_filtering")), bool(info.get("mcast_snooping"))
    row["mtu"] = str(config["settings"].get(row["name"], {}).get("mtu", "0"))
    # An address that is not in use yet is only remembered.
    row["auto-mac"], row["admin-mac"] = (YES, "") if _chosen(row) else (NO, row["admin-mac"])
    row["max-learned-entries"] = str(info.get("fdb_max_learned") or row["max-learned-entries"])
    row["priority"] = "0x%04x" % info.get("priority", 32768)
    row["ether-type"] = {"802.1ad": "0x88a8"}.get(info.get("vlan_protocol"), "0x8100")
    row["multicast-router"] = {v: k for k, v in ROUTER.items()}.get(info.get("mcast_router"), "temporary-query")
    for key, name in (("igmp-version", "mcast_igmp_version"), ("mld-version", "mcast_mld_version"),
                      ("startup-query-count", "mcast_startup_query_cnt"), ("last-member-query-count", "mcast_last_member_cnt")):
        row[key] = str(info.get(name, row[key]))
    for key, name in (("multicast-querier", "mcast_querier"), ("querier-uses-bridge-address", "mcast_query_use_ifaddr")):
        row[key] = YES if info.get(name) else NO
    for key, name in (("ageing-time", "ageing_time"), ("forward-delay", "forward_delay"), ("max-message-age", "max_age"),
                      ("last-member-interval", "mcast_last_member_intvl"), ("membership-interval", "mcast_membership_intvl"),
                      ("querier-interval", "mcast_querier_intvl"), ("query-interval", "mcast_query_intvl"),
                      ("query-response-interval", "mcast_query_response_intvl"),
                      ("startup-query-interval", "mcast_startup_query_intvl")):
        if name in info:
            row[key] = _tick(info, name)
    row["status"] = "" if row["disabled"] else "3" if info.get("stp_state") else "2"
    if info.get("stp_state") == 2:
        _rapid_bridge(row, link, info, config)
    elif info.get("bridge_id"):
        row["bridge-priority"], row["bridge-mac"] = _identity(info["bridge_id"])
        row["root-priority"], row["root-mac"] = _identity(info["root_id"])
        row["root-bridge"], row["root-path-cost"] = info["bridge_id"] == info["root_id"], info.get("root_path_cost", 0)
        ports_ = [port for port, bridge in config["ports"].items() if bridge == row["name"] and _exists(port)]
        numbers = {_text(SYS / port / "brport/port_no"): port for port in ports_}
        row["root-port"] = numbers.get(hex(info["root_port"])) if info.get("root_port") else None
        row["port-count"] = len(ports_)
        own = _text(SYS / row["name"] / "bridge/bridge_id")
        row["designated-port-count"] = sum(_text(SYS / port / "brport/designated_bridge") == own for port in ports_)
    if info.get("bridge_id"):
        if row["bridge-mac"] == NO_MAC:
            # The kernel gives a bridge a number of its own with the first port only.
            row.update({"bridge-mac": row.get("mac-address", NO_MAC), "root-mac": row.get("mac-address", NO_MAC),
                        "root-priority": row["bridge-priority"], "root-bridge": True, "root-path-cost": 0, "root-port": None})
            if "regional-root" in row:
                row["regional-root"] = f"0x{row['bridge-priority']}.{row['bridge-mac']}"
        for family, key in (("ipv4", "igmp-querier"), ("ipv6", "mld-querier")):
            state = info.get("mcast_querier_state_" + family, {})
            address = state.get(f"mcast_querier_{family}_addr", "")
            if address and not ip.ip_address(address).is_unspecified:
                row[key] = address
                with suppress(OSError):
                    row[key + "-port"] = socket.if_indextoname(state.get(f"mcast_querier_{family}_port") or 0)
        row["multicast-router-now"] = info.get("mcast_router") == 2 or row["multicast-querier"] == YES


def _named(identifier):
    """The priority and the address of a bridge from its number."""
    text = f"{identifier:016X}"
    return text[:4], ":".join(text[at:at + 2] for at in range(4, 16, 2))


def named(identifier, usual=NO_MAC):
    """An identifier in one word. usual: the address of a bridge that has none for the protocol yet."""
    priority, mac = _named(identifier)
    return f"0x{priority}.{usual if mac == NO_MAC else mac}"


def _rapid_bridge(row, link, info, config):
    """What the program of the rapid spanning tree says about a bridge. While it says nothing, the ports are closed."""
    row["bridge-priority"], row["bridge-mac"] = _identity(info["bridge_id"])
    ports_ = {str(_text(SYS / port / "ifindex")): port for port, bridge in config["ports"].items() if bridge == row["name"] and _exists(port)}
    row["port-count"], found = len(ports_), openros_rstpd.status(_text(SYS / row["name"] / "ifindex"))
    # A bridge without ports has none that are closed, and a new one is not known to the program for its first second.
    row["stp-silent"] = found is None and bool(ports_)
    if found is None:
        found = {"root": 0, "root-cost": 0, "root-port": 0, "identifier": 1, "regional": 0, "internal-cost": 0, "digest": "", "ports": {}}
    row["root-priority"], row["root-mac"] = _named(found["root"])
    row["root-bridge"], row["root-path-cost"] = found["root"] == found["identifier"], found["root-cost"]
    row["root-port"] = ports_.get(str(found["root-port"]))
    if row["protocol-mode"] == "mstp":
        row["regional-root"], row["mst-config-digest"] = named(found["regional"]), found["digest"]
    row["designated-port-count"] = sum(port["role"] == "designated" and port["enabled"] for port in found["ports"].values())


def tree_facts(tree):
    """The counters and the ages of a port from the program of the rapid spanning tree, by their names in the menu."""
    age, most, _, _, _ = tree["times"]
    return {**{name: str(tree[key]) for name, key in (("tx-bpdu", "tx"), ("rx-bpdu", "rx"), ("tx-tc", "tx-tc"), ("rx-tc", "rx-tc"),
                                                      ("discard-transitions", "discards"), ("forward-transitions", "forwards"))},
            "designated-message-age": span(age), "designated-max-age": span(most),
            **({} if tree["changed"] is None else {"last-topology-change": span(tree["changed"])})}


def end_of(number_):
    """The priority and the number in the identifier of a port."""
    return f"0x{number_ >> 10 << 2:02x}.{number_ & 1023}"


def instance_facts(row):
    """What the spanning tree says about an instance, a row of msti_rows(). Nothing while it does not run."""
    found, bridge = row["tree"], next(item for item in view()[0] if item["name"] == row["bridge"])
    if not found:
        return {}
    ports_, mac = tree_ports(row["bridge"], row["identifier"]), bridge["mac-address"]
    return {"current-mac-address": mac,
            # The root shows the number of the instance in its priority. The bridge does not for itself.
            "bridge-id": named(found["identifier"] - (int(row["identifier"]) << 48), mac),
            "root-bridge": found["root"] == found["identifier"], "regional-root-bridge-id": named(found["root"], mac), "root-path-cost": found["cost"],
            "root-port": next((dev for dev, port in ports_.items() if port["index"] == found["port"]), "none"), "port-count": len(ports_),
            "designated-port-count": sum(port["role"] == "designated" for port in ports_.values())}


def override_facts(row):
    """The same for a port in an instance, a row of override_rows()."""
    tree, port, cost = row["tree"], row["port"], row["root-cost"]
    if not tree:
        return {}
    _, inner, designated, number_ = tree["vector"]
    return {"port-id": end_of(tree["id"]), "role": tree["role"], "learning": tree["state"] != "discarding", "forwarding": tree["state"] == "forwarding",
            "internal-root-path-cost": str(cost) if tree["role"] == openros_rstpd.rstp.ROOT else None, "designated-bridge-id": named(designated),
            "designated-internal-cost": str(inner), "designated-port-id": end_of(number_), "designated-remaining-hops": str(tree["hops"]),
            "tx-bpdu": str(port["tx"]), "rx-bpdu": str(port["rx"]), "discard-transitions": str(tree["discards"]), "forward-transitions": str(tree["forwards"]),
            "tx-tc": str(port["tx-tc"]), "rx-tc": str(port["rx-tc"]), "topology-changes": str(tree["changes"]),
            "last-topology-change": None if tree["changed"] is None else span(tree["changed"])}


def inside(port):
    """The variables of the state machines of a port, the way the reference writes them."""
    found = port["inside"]
    bits = {name: int(value) for name, value in {**found["flags"], "edge": port["edge"], "sendRSTP": port["rstp"], "infoInternal": port["internal"] and found["info"] == "received"}.items()}

    def listed(*names_):
        return " ".join(f"{name} {bits[name]}" for name in names_)
    lines = [f"prio {end_of(port['id']).split('.')[0]} num {port['id'] & 1023}",
             f"role:{port['role'].capitalize()} ({found['heard'].capitalize()}) pathcost {port['cost']} {port['internal-cost']} {listed('learn', 'forward')} "
             f"infoIs {'Rcvd' if found['info'] == 'received' else found['info'].capitalize()} {listed('edge', 'sendRSTP', 'isolate')}",
             listed("proposing", "agreed", "agree", "synced", "sync", "newInfo", "disputed", "infoInternal", "tcProp"),
             f"migration:{found['migration']} tc:{found['topology'].capitalize()}"]
    for letter, (root, cost, regional, inner, bridge, near, far, age, most, hello, delay, hops) in zip("mpd", found["said"]):
        times = " ".join(f"{name}: {value}({value // 256})" for name, value in (
            ("messageAge", age), ("maxAge", most), ("forwardDelay", delay), ("helloTime", hello)))
        lines += [f"{letter}times: {times} remainingHops: {hops}",
                  f"{letter}prio: RootId: {_plain(root)} extRPC: {cost} RRootId: {_plain(regional)} intRPC: {inner} dsgnBrId: {_plain(bridge)} "
                  f"tP: 0x{near:x} rP: 0x{far:x}"]
    lines.append("timers: " + " ".join(f"{name}: {value}" for name, value in found["timers"].items()))
    return "".join(f" {line}\n" for line in lines).rstrip("\n")


def _plain(identifier):
    return f"{identifier >> 48:04x}:{identifier & (1 << 48) - 1:012x}"


def _vlan_row(row, link, info, config):
    row["vlan-id"], row["interface"] = str(info.get("id", "")), row["device"].get("link") or ""
    row["use-service-tag"] = YES if info.get("protocol", "").lower() == "802.1ad" else NO
    row["mvrp"] = YES if "MVRP" in info.get("flags", []) else NO


def _vxlan_row(row, link, info, config):
    row.update({"vni": str(info.get("id", "")), "port": str(info.get("port", "")), "interface": info.get("link") or "",
                "local-address": info.get("local", info.get("local6", "")), "group": info.get("group", info.get("group6", "")),
                "learning": YES if info.get("learning") else NO, "checksum": YES if info.get("udp_csum") else NO,
                "bridge": saved(config, row["name"]).get("bridge", "")})
    if row["bridge"]:
        row["bridge-pvid"] = saved(config, row["name"]).get("bridge-pvid", "1")


def _macvlan_row(row, link, info, config):
    row["mode"], row["interface"] = info.get("mode", ""), row["device"].get("link") or ""


def _veth_row(row, link, info, config):
    peer = link.get("peer", "")
    row["peer"] = peer
    if peer and _exists(peer):
        row["container-mac-address"] = _text(SYS / peer / "address").upper()


def _tunnel_row(row, link, info, config):
    row["has-ipsec-secret"] = bool(config["links"].get(row["name"], {}).get("ipsec-secret"))
    for key in ("remote", "local"):
        row[key + "-address"] = "" if info.get(key) in ("any", "::", None) else info[key]
    if link.get("proto") and not link.get("local"):
        # The kernel has the one that own_end() found.
        row["local-address"] = ""
    if is_name(link.get("remote")):
        version = TUNNELS[link.get("proto", "gre")][0]
        row.update({"remote-address": link["remote"], "disabled": off(config, row["name"])})
        row["about"] = why(link["remote"], version, "ip " + row["name"]) if not row["disabled"] else None
    # The lowest bit of the kernel's value stands for a copy of what the packet inside has.
    bits = int(str(info.get("tos", info.get("tclass", 0))), 0)
    row["dscp"] = "inherit" if bits & 1 or info.get("ip6_tnl_f_use_orig_tclass") else str(bits >> 2)
    row["mtu"] = str(config["settings"].get(row["name"], {}).get("mtu", "0"))
    if row.get("keepalive"):
        far = openros_keepalive.states().get(row["name"], {})
        row["running"], row["link-downs"] = row["running"] and far.get("up", False), str(far.get("downs", 0))
        for side in ("up", "down"):
            row.pop("last-link-" + side, None)
            if side in far.get("seen", ()):
                row["last-link-" + side] = far["seen"][side]
    if row["kind"] == "gre":
        row["dont-fragment"] = "no" if info.get("ignore_df") else "inherit"
    elif row["kind"] == "sit":
        row["dont-fragment"] = "inherit" if info.get("pmtudisc") else "no"
    row.pop("mac-address", None)


def _bond_row(row, link, info, config):
    row.update({"mode": info.get("mode", ""), "min-links": str(info.get("min_links", 0)),
                "slaves": ",".join(_text(SYS / row["name"] / "bonding/slaves").split()),
                "link-monitoring": "mii" if info.get("miimon") else "arp" if info.get("arp_interval") else "none",
                "transmit-hash-policy": {v: k for k, v in HASH.items()}.get(info.get("xmit_hash_policy"), "layer-2"),
                "up-delay": str(info.get("updelay", 0)), "down-delay": str(info.get("downdelay", 0)),
                "primary": info.get("primary") or "none"})
    if info.get("miimon"):
        row["mii-interval"] = str(info["miimon"])
    if info.get("arp_interval"):
        row["arp-interval"], row["arp-ip-targets"] = str(info["arp_interval"]), ",".join(filter(None, info.get("arp_ip_target") or []))


def _wireguard_row(row, link, info, config):
    row["listen-port"] = str(link.get("listen-port", ""))
    row.pop("mac-address", None)
    row["public-key"] = _public(row["name"])


_keys = {}


def _public(dev):
    file = net.KEYS / (dev + ".key")
    try:
        stamp = file.stat().st_mtime_ns
    except OSError:
        return ""
    if _keys.get(dev, (0,))[0] != stamp:
        _keys[dev] = stamp, net.command("wg", "pubkey", stdin=file.read_text())
    return _keys[dev][1]


DETAIL = {"bridge": _bridge_row, "vlan": _vlan_row, "vxlan": _vxlan_row, "macvlan": _macvlan_row, "veth": _veth_row,
          **dict.fromkeys(TUNNELS, _tunnel_row), "bonding": _bond_row, "wireguard": _wireguard_row}


def _mvrp(row):
    """Whether a bridge speaks MVRP. It takes VLAN filtering, as on the reference."""
    return row["kind"] == "bridge" and bool(row.get("vlan-filtering")) and row.get("mvrp") in (YES, "yes")


def mvrp_facts(bridge, dev, said):
    """The VLANs that a port or the bridge itself declares, and those that are registered there."""
    declared, registered = said.get(dev, ((), ()))
    return {"declared-vlan-ids": openros_switching._spans(declared), "registered-vlan-ids": openros_switching._spans(registered)}


def mvrp_rows():
    """(bridge, port, VLAN ID, registrar, applicant, last event), the ports in their order and then the bridge itself."""
    result = []
    for row in view()[0]:
        if _mvrp(row):
            found = openros_mvrpd.attributes(row["name"])
            place = {dev: int(_text(SYS / dev / "brport/port_no", "0x0"), 16) for dev in {each[0] for each in found} - {row["name"]}}
            result += [(row["name"], *each) for each in sorted(found, key=lambda each: (place.get(each[0], 1 << 16), each[1]))]
    return result


def ports():
    """Bridge ports with their settings and spanning tree state."""
    rows, config = view()
    known = {row["name"]: row for row in rows}
    off = {dev: port_record(config, dev)["bridge"] for dev in [*config["links"], *config.get("options", {})]
           if port_record(config, dev).get("disabled") and dev not in config["ports"]}
    own = _own_ports(rows, {**config["ports"], **off})
    result = [_port_row(dev, bridge, dev in off, known, config) for dev, bridge in {**config["ports"], **off}.items()] + [
        {**_port_row(dev, bridge, False, known, config), **values, "dynamic": True} for dev, (bridge, values) in own.items()]
    for bridge in {row["bridge"] for row in result if row["bridge"] in known and _mvrp(known[row["bridge"]])}:
        said = openros_mvrpd.lists(bridge)
        for row in result:
            if row["bridge"] == bridge and not row["inactive"] and not row["disabled"]:
                row.update(mvrp_facts(bridge, row["interface"], said))
    return result


def _own_ports(rows, taken):
    """{wire: (bridge, settings)} of the wires that are in a bridge without an entry for that."""
    found = {}
    for name, row in wires().items():
        if name not in taken and row.get("bridge") and not row["disabled"]:
            found[name] = row["bridge"], {"path-cost": str(row.get("bridge-cost") or ""), "pvid": str(row["bridge-pvid"] or 1),
                                          "horizon": str(row.get("bridge-horizon", 1) or "")}
    for row in rows:
        name, master = row["name"], (SYS / row["name"] / "master").resolve().name
        if row["kind"] == "vpls" and name not in taken and name not in found and (SYS / master / "bridge").is_dir():
            from openros_mpls_pw import _port_state
            state = _port_state({"name": name, "bridge": master})
            found[name] = master, {"horizon": "1" if state["isolated"] else "", "pvid": str(state["actual-pvid"] or 1)}
    # What the reference lists for a port that it made itself.
    return {name: (bridge, {**values, "learn": "yes", "point-to-point": "yes"}) for name, (bridge, values) in found.items()}


def _port_row(dev, bridge, off, known, config):
    row = {**PORT, **port_options(config, dev), "interface": dev, "kind": known.get(dev, {}).get("kind"), "bridge": bridge, "disabled": off, "dynamic": lent(config, dev),
           ".id": "*" + hashlib.sha256(("port/" + dev).encode()).hexdigest()[:7].upper()}
    base = SYS / dev / "brport"
    live = not off and base.is_dir() and known.get(dev, {}).get("running")
    stp = known.get(bridge, {}).get("protocol-mode") not in ("none", None)
    row["inactive"] = not live and not off
    row["status"] = "4" if off else "1" if not live else "3" if stp else "2"
    if live:
        state, own = int(_text(base / "state", "0")), _text(SYS / bridge / "bridge/bridge_id")
        row.update({"learning": state in (2, 3), "forwarding": state == 3, "external-fdb": False,
                    "multicast-router-now": _text(base / "multicast_router") == "2",
                    "actual-path-cost": _text(base / "path_cost"), "port-number": int(_text(base / "port_no", "0x0"), 16),
                    "root-path-cost": _text(SYS / bridge / "bridge/root_path_cost"),
                    "designated-bridge": _identity(_text(base / "designated_bridge")),
                    "designated-cost": _text(base / "designated_cost"),
                    "designated-port": int(_text(base / "designated_port", "0"))})
        root = _text(SYS / bridge / "bridge/root_port")
        row["role"] = ("root port" if root == str(row["port-number"]) else "designated port"
                       if _text(base / "designated_bridge") == own else "alternate port")
        if known.get(bridge, {}).get("protocol-mode") in ("rstp", "mstp"):
            found = openros_rstpd.status(_text(SYS / bridge / "ifindex"))
            port = (found or {"ports": {}})["ports"].get(_text(SYS / dev / "ifindex"))
            row["rapid"] = port
            row["role"] = "" if port is None else "disabled port" if port["guarded"] else port["role"] + " port"
            if port:
                _, cost, _, inner, designated, number_, _ = port["vector"]
                row.update({"actual-path-cost": str(port["cost"]), "root-path-cost": str(found["root-cost"]), "designated-cost": str(cost),
                            "designated-bridge": _named(designated), "designated-port": number_, "internal-root-path-cost": str(found["internal-cost"]),
                            "designated-internal-cost": str(inner)})
    return row


# ---- bridged frames in the IP firewall ----
NF = Path("/proc/sys/net/bridge")
FIREWALL = {"use-ip-firewall": ("bridge-nf-call-iptables", "bridge-nf-call-ip6tables"),
            "use-ip-firewall-for-vlan": ("bridge-nf-filter-vlan-tagged",), "use-ip-firewall-for-pppoe": ("bridge-nf-filter-pppoe-tagged",)}
# Kept beside the options of the devices, under a name no device can have.
FIREWALL_KEY = "bridge/firewall"


def bridge_firewall(changes=None):
    """Whether bridged frames also pass the IP firewall, as the kernel has it. Changes stay after a restart."""
    if changes:
        if changes.keys() - FIREWALL.keys() or any(value not in (YES, NO) for value in changes.values()):
            raise ValueError("Expected use-ip-firewall and its options to be true or false")
        with network() as config:
            _bridge_firewall(changes)
            config.setdefault("options", {}).setdefault(FIREWALL_KEY, {}).update(changes)
    return {key: _text(NF / files[0]) == "1" for key, files in FIREWALL.items()}


def _bridge_firewall(values):
    for key, value in values.items():
        for file in FIREWALL[key]:
            (NF / file).write_text("1" if value == YES else "0")
    # Rules that name a port of a bridge count only with the setting.
    from openros_firewall_ports import refresh
    refresh()


# ---- boot ----
def attempt(work, *args):
    try:
        work(*args)
    except ERRORS as exc:
        print("OpenROS interface options:", exc, file=sys.stderr)


# ---- Ethernet ports that nobody configured ----
ADVERTS = Path("/proc/sys/net/ipv6/conf")
# The numbers of the ports that this process has seen.
_ports = None


def _advertised():
    """Whether somebody chose which interfaces learn from router advertisements. openros_ipv6 applies that to all."""
    from openros_ipv6 import saved as tables
    return any(key.startswith("accept-router-advertisements") for row in tables().get("ipv6/settings", ())[:1] for key in row)


def hear(dev, on=True):
    """Let an interface learn from router advertisements like any other, or keep it from that."""
    path = ADVERTS / net.name(dev) / "accept_ra"
    if path.exists() and not _advertised():
        path.write_text((ADVERTS / "default/accept_ra").read_text() if on else "0\n")


def _taken(dev):
    """Whether something else turns this port on: access control once its guard is there, or the modem it belongs to.
    PPPoE, MACsec and Open vSwitch want a port that is on already."""
    from openros_wifi_ports import guarded, reserved
    return reserved(dev) or guarded(dev) or (SYS / dev / "device/driver").resolve().name == "cdc_mbim"


def raise_ports(config, only=None, clients=()):
    """Turn on every Ethernet port, as on the reference, unless somebody turned it off or a service has it for itself.
    A port that nobody configured gets no address by that, also not from router advertisements.
    only: these ports. clients: those with a DHCP client, which turns its port on itself. The caller has the network lock."""
    from openros_ports import ports as hardware
    for _, dev in hardware():
        settings = config["settings"].get(dev, {})
        if only is not None and dev not in only or net.yes(settings.get("disabled", "no")) or int(_text(SYS / dev / "flags") or "0", 16) & 1:
            continue
        try:
            if _taken(dev):
                continue
            if "disabled" not in settings and dev not in clients:
                hear(dev, False)
            net.command("ip", "link", "set", "dev", dev, "up")
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            # A card that does not start must not keep the others from working.
            print(f"OpenROS: {dev} does not turn on: {error}", file=sys.stderr)


def new_ports():
    """Turn on the ports of a card that came while the router runs. Called when the kernel tells about a link."""
    global _ports
    from openros_ports import ports as hardware
    now = {dev: _text(SYS / dev / "ifindex") for _, dev in hardware()}
    came = {dev for dev, index in now.items() if _ports is not None and index not in _ports}
    if came:
        with network() as config:
            raise_ports(config, came, [dev for dev, on in config["dhcp"].items() if on])
    _ports = {*now.values()}
    # Not every change of a bridge or of a name passes network().
    openros_snooping.settle(net.load())


def boot():
    """Apply every saved option when openros_network has made the links and their bridge ports, and before it gives them
    addresses. One that fails does not keep the others from the kernel. Only the firewall of the bridges has to work."""
    with network() as config:
        for dev in [*config["links"], *config.get("options", {})]:
            # The settings of the bridge firewall are kept here too.
            if dev == FIREWALL_KEY or not _exists(dev):
                continue
            what = kind_of(config, dev)
            values = {k: v for k, v in saved(config, dev).items() if k in OPTIONS.get(what, ()) and k != "comment"}
            if what == "bonding":
                values = {**OPTIONS[what], **values}
            elif what == "vxlan":
                # The bridge port itself is in the network state.
                values = {k: v for k, v in values.items() if k not in ("bridge", "bridge-pvid")}
            if values or what in TUNNELS:
                attempt(APPLY[what], config, dev, values)
        for dev in config["ports"]:
            attempt(_port, config, dev, {k: v for k, v in port_options(config, dev).items() if k != "comment"})
        attempt(clamp, config)
        attempt(seal, config)
        # The kernel starts with the first of them on. A router that nobody told otherwise has them all off.
        _bridge_firewall({**dict.fromkeys(FIREWALL, NO), **config.get("options", {}).get(FIREWALL_KEY, {})})


def boot_peers():
    """What openros_network does not know about the WireGuard peers it has just started."""
    with network() as config:
        for peer in [*config["peers"].values()]:
            psk = _secrets(peer["interface"], peer["public-key"])["preshared-key"]
            if psk.exists():
                attempt(net.command, "wg", "set", peer["interface"], "peer", peer["public-key"], "preshared-key", psk)
            if peer.get("responder") == YES and peer.get("endpoint"):
                # The network state was applied without knowing that this peer is not to be called.
                attempt(net.command, "wg", "set", peer["interface"], "peer", peer["public-key"], "remove")
                attempt(_put_peer, config, peer, False)
