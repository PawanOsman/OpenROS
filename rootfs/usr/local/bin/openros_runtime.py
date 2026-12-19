# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Explicit Linux providers for the extended OpenROS section catalog."""
from contextlib import suppress
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

import openros_network as net
import openros_routing as routing
import openros_routing_detect as detect
import openros_extras as extras
import openros_ipv6 as ipv6
import openros_access as access
import openros_wifi as wifi
import openros_dhcp6 as dhcp6
import openros_time as clock
import openros_switching as switching
import openros_ipsec as ipsec
import openros_admin as admin
import openros_dhcp_edge as edge
import openros_redundancy as redundancy
import openros_hotspot as hotspot
import openros_cwmp as cwmp
import openros_containers as containers
import openros_qos as qos
import openros_mqtt as mqtt
import openros_snmp as snmp
import openros_peripherals as peripherals
import openros_logging as logging_service
import openros_radius as radius
import openros_dude as dude
import openros_pppoe as pppoe
import openros_eoip as eoip
import openros_capsman as capsman
import openros_hardware as hardware
import openros_discovery as discovery
import openros_switch_chip as switch_chip
import openros_switch_dcb as switch_dcb
import openros_switch_mirror as switch_mirror
import openros_switch_devlink as switch_devlink
import openros_switch_buffer as switch_buffer
import openros_disks as disks
import openros_l2tp as l2tp
import openros_ptp as ptp
import openros_mpls_mangle as mpls_mangle
import openros_rsvp as rsvp
import openros_routerboard as board
import openros_board_peer as board_peer
import openros_script_events as events
import openros_observer as observer
import openros_site as site_settings
import openros_resolver as resolver
import openros_policy as policy
import openros_iot as iot
import openros_lines as lines
import openros_quick as quick
import openros_apps as apps
import openros_flow as flow
import openros_switch_rules as switch_rules
import openros_lte as lte
import openros_exchange as exchange
import openros_fabric as fabric
import openros_shares as shares
import openros_display as display
import openros_reverse as reverse
import openros_ovpn as ovpn
import openros_crl as crl
import openros_gateway as gateway
import openros_media as media
import openros_mail as mail
import openros_figman as figman
import openros_presentation as presentation
import openros_link_measure as link_measure
import openros_socks as socks
import openros_traces as traces
import openros_instruments as instruments
import openros_lab as lab
import openros_keymat as keymat
import openros_serial_access as serial_access
import openros_wireless_status as wireless_status
import openros_ppp_tunnels as ppp_tunnels
import openros_cellular as cellular
import openros_scep as scep
import openros_client_keys as client_keys
import openros_routing_sstp as routing_sstp
import openros_home as home
import openros_volumes as volumes
import openros_fans as fans
import openros_webcache as webcache
import openros_routing_switch as routing_switch
import openros_routing_l2tp as routing_l2tp
import openros_iot_lora as iot_lora
import openros_iot_wiliot as iot_wiliot
import openros_apptraffic as apptraffic

TUNNELS = {"interface/ipip": "ipip", "interface/gre": "gre", "interface/gre6": "ip6gre",
           "interface/6to4": "sit", "interface/ipipv6": "ip6tnl"}

LINKS = {
    "interface/bonding": ("bonding", "mode"),
    "interface/veth": ("veth", "peer"),
    "interface/macvlan": ("macvlan", "*interface mode"),
    **{k: ("tunnel", "*remote-address local-address") for k in TUNNELS},
    "interface/vxlan": ("vxlan", "*#vni interface local-address #port"),
    "ip/vrf": ("vrf", "*#table"),
}
SYSCTLS = {
    "ip/settings": {"ip-forward": "ipv4/ip_forward", "send-redirects": "ipv4/conf/all/send_redirects",
                    "accept-redirects": "ipv4/conf/all/accept_redirects",
                    "tcp-syncookies": "ipv4/tcp_syncookies", "rp-filter": "ipv4/conf/all/rp_filter"},
    "ipv6/settings": {"forward": "ipv6/conf/all/forwarding", "accept-redirects": "ipv6/conf/all/accept_redirects",
                      "accept-router-advertisements": "ipv6/conf/all/accept_ra"},
    "ip/firewall/connection/tracking": {"tcp-established-timeout": "netfilter/nf_conntrack_tcp_timeout_established",
                                        "udp-timeout": "netfilter/nf_conntrack_udp_timeout",
                                        "udp-stream-timeout": "netfilter/nf_conntrack_udp_timeout_stream"},
}
DIAGNOSTICS = {"tool/ping", "tool/traceroute"}
SINGLE = {*DIAGNOSTICS, "system/about", "system/license", "system/routerboard", "system/note",
          "quick-set", "system/ntp/client", *SYSCTLS}
PERSIST = {"interface/list", "interface/list/member", "routing/table", "routing/rule",
           "ip/arp", "ipv6/neighbor", *SYSCTLS, *switching.PERSIST}
HINTS = {
    "tool/ping": "Set one unicast IP address to send 1–5 ICMP echo requests. Only the latest result is kept until reboot.",
    "tool/traceroute": "Set one unicast IP address to trace a route. One probe per hop, maximum 16 hops. No reverse lookups.",
    "quick-set": "Manage the local hostname and upstream DNS. Use IP and Interfaces for addressing and links.",
    "ip/arp": "Only static entries created here can be removed.",
    "ipv6/neighbor": "Only static entries created here can be removed.",
    "routing/table": "Named Linux routing tables. Use a distinct table number from 100 to 252.",
    "routing/rule": "IPv4 or IPv6 lookup rules require a managed table or main. Priority range 1000–29999.",
    "queue/simple": "Target is a Linux interface. Max limit is the pair of transmit/receive rates.",
    "interface/list": "Use the Interface List tab to assign member interfaces.",
    "interface/vxlan": "IPv4 unicast VXLAN with a VNI from 1 to 16777215. UDP port defaults to 4789.",
    "system/note": "Local system note. Does not change authentication.",
    "routing/ospf/interface-template": "One IPv4 prefix per entry. Specify a decimal or dotted-quad area.",
    "routing/rip/interface-template": "Specify one IPv4 prefix per entry.",
    "routing/bgp/connection": "IPv4 neighbors on the default FRR instance. Disable an entry before changing it.",
}
SCHEMAS = {
    "tool/ping": ("set", "address #count !time !status !~output"),
    "tool/traceroute": ("set", "address #max-hops !time !status !~output"),
    "quick-set": ("set", "name servers !interfaces !default-route !uptime"),
    "system/about": ("", "!name !version !kernel !architecture"),
    "system/license": ("", "!software !license !status"),
    "system/note": ("set", "~note"),
    "system/watchdog": ("", "!name !state !identity !timeout"),
    "system/console": ("", "!name !type !enabled"),
    "interface/list": ("add set remove", "*name comment !members"),
    "interface/list/member": ("add remove", "*list *interface !?dynamic"),
    "ip/arp": ("add remove", "*address *mac-address *interface !dynamic !status"),
    "ipv6/neighbor": ("add remove", "*address *mac-address *interface !dynamic !status"),
    "ip/pool/used": ("", "!pool !address !owner !info"),
    "ip/settings": ("set", "?ip-forward ?send-redirects ?accept-redirects ?tcp-syncookies rp-filter"),
    "ipv6/settings": ("set", "?forward ?accept-redirects accept-router-advertisements"),
    "ip/firewall/connection/tracking": ("set", "#tcp-established-timeout #udp-timeout #udp-stream-timeout !total-entries !max-entries"),
    "ip/firewall/connection": ("", "!protocol !src-address !dst-address !src-port !dst-port !timeout !state"),
    "ipv6/firewall/connection": ("", "!protocol !src-address !dst-address !src-port !dst-port !timeout !state"),
    "routing/table": ("add remove", "*name *#table !fib !routes comment"),
    "routing/rule": ("add remove enable disable", "*#priority *table src-address dst-address interface action ?disabled comment"),
    "queue/type": ("", "!name !kind !instances"),
    "queue/interface": ("", "!interface !queue !handle !parent !bytes !packets !drops"),
    "queue/tree": ("", "!name !parent !interface !kind !rate !bytes !packets !drops"),
    "queue/simple": ("add set remove", "*name *+target *max-limit"),
    "ppp/active": ("", "!name !interface !profile !local-address !address !uptime !service"),
    "ppp/interface": ("", "!name !mtu !state !address"),
    "ip/ipsec/policy": ("", "!src-address !dst-address !direction !priority !action !interface"),
    "ip/ipsec/installed-sa": ("", "!src-address !dst-address !spi !protocol !mode !state"),
    "tool/profile": ("", "!name !pid !cpu-time !memory"),
    "tool/torch": ("", "!interface !rx-bytes !tx-bytes !rx-packets !tx-packets !rx-errors !tx-errors"),
    "tool/graphing/interface-graphs": ("", "!interface !rx-bytes !tx-bytes !rx-packets !tx-packets"),
    **{path: ("add remove enable disable", "*name " + spec + " ?disabled !running") for path, (_, spec) in LINKS.items()},
    **switching.SCHEMAS,
}
# All providers have the same typed menu boundary. Later entries can replace
# an inventory-only adapter while retaining access to its legacy read helpers.
PROVIDERS = {}
SECRET_FIELDS = {}
HINTS.update(switching.HINTS)
for module in (extras, routing, detect, ipv6, access, wifi, dhcp6, clock, ipsec, admin,
               edge, redundancy, hotspot, cwmp, containers, qos, mqtt, snmp, peripherals,
               logging_service, radius, dude, pppoe, eoip, capsman, hardware, discovery, switch_chip, disks,
               l2tp, ptp, mpls_mangle, rsvp, board, board_peer, events, switch_dcb, switch_mirror,
               switch_devlink, switch_buffer, observer, site_settings, resolver, policy, iot, lines, quick,
               apps, flow, switch_rules, lte, exchange, fabric, shares, display, reverse, ovpn, crl,
               gateway, media, mail, figman, home, routing_switch, routing_l2tp, iot_lora, iot_wiliot, apptraffic,
               volumes, fans, webcache, presentation, link_measure, scep, routing_sstp, client_keys,
               serial_access, wireless_status,
               keymat,
               traces, lab, instruments,
               socks,
               ppp_tunnels, cellular):
    PROVIDERS.update(dict.fromkeys(module.SCHEMAS, module))
    SCHEMAS.update(module.SCHEMAS)
    SINGLE.update(getattr(module, "SINGLE", ()))
    SECRET_FIELDS.update(getattr(module, "SECRET_FIELDS", {}))
    HINTS.update(getattr(module, "HINTS", {}))


def value(path, default=""):
    try:
        return Path(path).read_text(errors="replace").strip()
    except OSError:
        return default


def _id(*values):
    return "*" + hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()[:8].upper()


def _json(*args):
    return json.loads(net.command(*args) or "[]")


def _routes():
    return [r for family in ("-4", "-6") for r in _json("ip", "-j", family, "route", "show", "table", "all")]


def _ifaces():
    for interface in _json("ip", "-j", "address", "show"):
        name = interface["ifname"]
        base = Path("/sys/class/net") / name
        yield {".id": _id(name), "name": name, "mtu": interface["mtu"], "state": interface.get("operstate", "").lower(),
               "disabled": "UP" not in interface.get("flags", ()), "mac-address": interface.get("address", ""),
               "address": ",".join(r["local"] for r in interface.get("addr_info", [])),
               "type": interface.get("link_type", ""), "carrier": value(base/"carrier") == "1",
               "speed": value(base/"speed"), "duplex": value(base/"duplex")}


def _links(path):
    kind = LINKS[path][0]
    cfg = net.load()
    for dev, item in cfg["links"].items():
        if item["kind"] != kind or kind == "tunnel" and item.get("proto", "gre") != TUNNELS[path]:
            continue
        row = {".id": _id(dev), "name": dev, "running": value(Path("/sys/class/net")/dev/"operstate") == "up",
               "disabled": net.yes(cfg["settings"].get(dev, {}).get("disabled", str(item.get("disabled", False)).lower()))}
        for key in LINKS[path][1].split():
            key = key.lstrip("*#")
            row[key] = item.get({"interface": "link", "local-address": "local", "remote-address": "remote"}.get(key, key), "")
        yield row


def _neighbors(path, saved):
    family = "-4" if path == "ip/arp" else "-6"
    managed = {(r["address"], r["interface"]): r for r in saved}
    for item in _json("ip", family, "-j", "neigh", "show"):
        addr, dev = item.get("dst"), item.get("dev")
        owned = managed.pop((addr, dev), None)
        yield {".id": owned[".id"] if owned else _id(addr, dev), "interface": dev, "address": addr,
               "mac-address": item.get("lladdr", ""), "dynamic": not owned, "status": item.get("state", "")}
    for row in managed.values():
        yield {**row, "dynamic": False, "status": "missing"}


def _statistics():
    for p in sorted(Path("/sys/class/net").glob("*")):
        yield {".id": _id(p.name), "interface": p.name,
               **{k.replace("_", "-"): int(value(p/"statistics"/k, "0")) for k in
                  ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors", "tx_errors")}}


def _profiles():
    rows = []
    for folder in Path("/proc").glob("[0-9]*"):
        stat = value(folder/"stat").rpartition(") ")[2].split()
        if len(stat) < 22:
            continue
        rows.append({".id": _id(folder.name), "name": value(folder/"comm"), "pid": int(folder.name),
                     "cpu-time": round((int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK"), 2),
                     "memory": int(stat[21])*os.sysconf("SC_PAGE_SIZE")})
    return sorted(rows, key=lambda r: -r["cpu-time"])[:256]


def _connections(ipv6):
    family = "ipv6" if ipv6 else "ipv4"
    source = Path("/proc/net/nf_conntrack")
    if source.exists():
        with source.open() as f:
            data = f.read(2 << 20)
    else:
        data = net.command("conntrack", "-L", "-f", family)
    for item in data.splitlines():
        parts = item.split()
        if not parts:
            continue
        if parts[0] in ("ipv4", "ipv6"):
            if parts[0] != family:
                continue
            parts = parts[2:]
        if len(parts) < 4:
            continue
        info = dict(reversed([f.split("=", 1) for f in parts if "=" in f]))
        yield {"protocol": parts[0], "timeout": parts[2], "state": parts[3] if "=" not in parts[3] else "",
               **{k: info.get(v, "") for k, v in (("src-address", "src"), ("dst-address", "dst"),
                   ("src-port", "sport"), ("dst-port", "dport"))}}


def _qdisc(path):
    q = path == "queue/tree"
    rows = _json("tc", "-s", "-j", "class" if q else "qdisc", "show")
    if path == "queue/type":
        kinds = [r["kind"] for r in rows]
        return [{"name": k, "kind": k, "instances": kinds.count(k)} for k in sorted(set(kinds))]
    return [{".id": _id(r.get("dev"), r.get("handle"), r.get("parent")),
             "interface": r.get("dev"), "queue": r["kind"], "name": r.get("handle"), "kind": r["kind"],
             "rate": r.get("options", {}).get("rate") if isinstance(r.get("options"), dict) else "",
             **{k: r.get(k, "") for k in ("handle", "parent", "bytes", "packets", "drops")}} for r in rows]


def _ipsec(path):
    # Project only public SA identifiers. Key material must never reach a client.
    policy = path.endswith("/policy")
    lines = net.command("ip", "xfrm", "policy" if policy else "state", "list", *([] if policy else ["nokeys"]))
    for region in re.split(r"(?m)^src ", lines)[1:]:
        result = {}
        for key, field in (("src", "src-address"), ("dst", "dst-address"), ("proto", "protocol"),
                           ("mode", "mode"), ("dir", "direction"), ("priority", "priority"),
                           ("action", "action"), ("spi", "spi")):
            found = re.search(r"\b"+key+r"\s+(\S+)", "src "+region)
            if found:
                result[field] = found.group(1)
        yield result


def _quick():
    return {"name": socket.gethostname(), "servers": ",".join(net.load()["dns"].get("servers", [])),
            "interfaces": ", ".join(r["name"] for r in _ifaces() if r["name"] != "lo"),
            "default-route": ", ".join(r.get("gateway", r.get("dev", "")) for r in _routes() if r.get("dst") == "default"),
            "uptime": value("/proc/uptime").split()[0]+"s"}


def _diagnostic(path, attrs=None, *, publish=True):
    import fcntl
    target = Path("/run/openros-" + path.split("/")[1] + ".json")
    if attrs is None:
        return json.loads(target.read_text()) if target.is_file() else {"status": "idle"}
    address = ip.ip_address(attrs.get("address", ""))
    if (address.is_multicast or address.is_unspecified or "%" in str(address) or
            address == ip.IPv4Address("255.255.255.255")):
        raise ValueError("Expected a unicast IP address")
    family = "-" + str(address.version)
    if path == "tool/ping":
        count = net.number(attrs.get("count", 3), 1, 5)
        args = ["ping", family, "-n", "-c", str(count), "-W", "1", "-w", "6"]
    else:
        hops = net.number(attrs.get("max-hops", 12), 1, 16)
        args = ["traceroute", family, "-n", "-q", "1", "-m", str(hops), "-w", "1"]
    with Path("/run/openros-diagnostic.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("A diagnostic is already in progress") from None
        try:
            cp = subprocess.run([*args, str(address)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=7, env={"PATH": "/usr/bin:/bin:/usr/sbin"})
            status, output = ("finished" if cp.returncode == 0 else "failed"), cp.stdout
        except subprocess.TimeoutExpired as exc:
            status, output = "timed out", exc.stdout or b""
        result = {**attrs, "time": time.strftime("%H:%M:%S"), "status": status,
                  "output": output[:8192].decode("utf-8", "replace")}
        if publish:
            net.atomic(target, json.dumps(result))
        return result


def read(path, tables):
    if path in DIAGNOSTICS:
        return [_diagnostic(path)]
    if path in switching.SCHEMAS:
        return switching.read(path, tables.get(path, []))
    if path in PROVIDERS:
        rows = PROVIDERS[path].read(path)
        if path == "ipv6/pool":
            return [*rows, *edge.dynamic_pools()]
        if path == "ipv6/pool/used":
            return [*rows, *edge.used_prefixes()]
        return rows
    if path in LINKS:
        return list(_links(path))
    if path in SYSCTLS:
        values = {k: _decode(k, value("/proc/sys/net/"+p)) for k,p in SYSCTLS[path].items()}
        if path.endswith("/tracking"):
            values.update({"total-entries": value("/proc/sys/net/netfilter/nf_conntrack_count"),
                           "max-entries": value("/proc/sys/net/netfilter/nf_conntrack_max")})
        return [values]
    if path in ("ip/arp", "ipv6/neighbor"):
        return list(_neighbors(path, tables.get(path, [])))
    if path == "interface/list/member":
        return detect.members(tables)
    if path == "interface/list":
        members = detect.members(tables)
        return [{**r, "members": ",".join(m["interface"] for m in members
                                         if m["list"] == r["name"])} for r in tables.get(path, [])]
    if path == "routing/table":
        routes = _routes()
        return [{".id": "*0", "name": "main", "table": 254, "fib": True, "routes": sum("table" not in r or r["table"] == "main" for r in routes)},
                *[{**r, "fib": True, "routes": sum(str(d.get("table")) == str(r["table"]) for d in routes)}
                  for r in tables.get(path, [])]]
    if path in PERSIST:
        return tables.get(path, [])
    if path == "quick-set":
        return [_quick()]
    if path == "ip/pool/used":
        import openros_dhcp as dhcp
        c = net.load()
        pools = {v["name"]: v["address-pool"] for v in c["servers"].values()}
        return [{"pool": pools.get(r["server"], ""), "address": r["active-address"], "owner": r["mac-address"],
                 "info": r.get("host-name", "")} for r in dhcp.lease_rows(c).values() if r.get("active-address")]
    if path.endswith("/firewall/connection"):
        from itertools import islice
        return list(islice(_connections(path.startswith("ipv6/")), 2048))
    if path == "queue/simple":
        return [{**r, ".id": _id(k)} for k,r in net.load()["queues"].items()]
    if path.startswith("queue/"):
        return _qdisc(path)
    if path in ("ppp/active", "ppp/interface"):
        rows = [{**r, "interface": r["name"], "service": "ppp"} for r in _ifaces() if r["type"] == "ppp"]
        return access.enrich_active(rows) if path == "ppp/active" else rows
    if path.startswith("ip/ipsec/"):
        return list(_ipsec(path))
    if path == "tool/profile":
        return _profiles()
    if path in ("tool/torch", "tool/graphing/interface-graphs"):
        return list(_statistics())
    if path == "system/about":
        return [{"name": "OpenROS", "version": value("/etc/openros/version"), "kernel": os.uname().release,
                 "architecture": os.uname().machine}]
    if path == "system/license":
        return [{"software": "OpenROS", "license": "MIT", "status": "No license tier required"}]
    if path == "system/note":
        return [{"note": value("/etc/openros/note.txt")}]
    if path == "system/console":
        return [{"name": l.split()[0], "type": l.split()[1], "enabled": "(E" in l}
                for l in value("/proc/consoles").splitlines() if len(l.split()) > 1]
    if path == "system/watchdog":
        return [{"name": p.name, **{k: value(p/k) for k in ("state", "identity", "timeout")}}
                for p in Path("/sys/class/watchdog").glob("watchdog*")]
    raise ValueError("Unavailable section")

ENUM = {"rp-filter": ("no", "strict", "loose"), "accept-router-advertisements": ("no", "yes", "yes-if-forwarding")}


def _decode(key, s):
    if not s.isdecimal():
        return ""
    if key in ENUM:
        return ENUM[key][int(s)] if int(s) < len(ENUM[key]) else s
    return int(s) if key.endswith("-timeout") else s == "1"


def _encode(key, val):
    if key in ENUM:
        if val not in ENUM[key]:
            raise ValueError("Expected " + ", ".join(ENUM[key]))
        return str(ENUM[key].index(val))
    if key.endswith("-timeout"):
        if type(val) is not int or not 1 <= val <= 604800:
            raise ValueError("Connection timeout must be 1–604800 seconds")
        return str(val)
    if type(val) is not bool:
        raise ValueError("Expected boolean")
    return str(int(val))


def _rule(row, tables):
    target = {"main": 254, **{r["name"]: r["table"] for r in tables.get("routing/table", [])}}
    if row["table"] not in target or row.get("action", "lookup") not in ("lookup", "lookup-only-in-table"):
        raise ValueError("Specify a managed table and lookup action")
    opts = ["priority", str(net.number(row["priority"], 1000, 29999))]
    family = None
    for prop, arg in (("src-address", "from"), ("dst-address", "to")):
        if row.get(prop):
            prefix = ip.ip_network(row[prop], strict=False)
            if family and prefix.version != family:
                raise ValueError("Mixed rule address families")
            family = prefix.version
            opts += [arg, str(prefix)]
    if row.get("interface"):
        opts += ["iif", net.name(row["interface"])]
    if not family:
        raise ValueError("Provide src-address or dst-address, with prefix length")
    if row.get("action") == "lookup-only-in-table":
        raise ValueError("Only Linux lookup with fallback is supported")
    return "-" + str(family), [*opts, "lookup", str(target[row["table"]])]


def validate(tables):
    switching.validate(tables)
    def unique(path, keys):
        seen = set()
        for row in tables.get(path, []):
            marker = tuple(row[k] for k in keys)
            if marker in seen:
                raise ValueError("Duplicate setting in " + path)
            seen.add(marker)
    unique("interface/list", ["name"])
    unique("interface/list/member", ["list", "interface"])
    unique("routing/table", ["name"])
    unique("routing/table", ["table"])
    unique("routing/rule", ["priority"])
    for row in tables.get("routing/table", []):
        if row["name"] in ("local", "main", "default") or not re.fullmatch(r"[\w.-]{1,32}", row["name"]):
            raise ValueError("Expected non-reserved routing table name")
        net.number(row["table"], 100, 252)
    for row in tables.get("routing/rule", []):
        _rule(row, tables)
    lists = {r["name"] for r in tables.get("interface/list", [])}
    for label in lists:
        if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]{0,62}", label):
            raise ValueError("Invalid interface list name")
    for row in tables.get("interface/list/member", []):
        if row["list"] not in lists:
            raise ValueError("Interface list missing or still referenced")
        net.name(row["interface"])
    for path in ("ip/arp", "ipv6/neighbor"):
        unique(path, ["address", "interface"])
        for row in tables.get(path, []):
            net.name(row["interface"])
            addr = ip.ip_address(row["address"])
            if (addr.version == 4) != (path == "ip/arp") or addr.is_multicast or addr.is_unspecified or addr.is_loopback:
                raise ValueError("Invalid unicast neighbor")
            if not re.fullmatch(r"[0-9a-fA-F][02468aAcCeE](?::[0-9a-fA-F]{2}){5}", row["mac-address"]):
                raise ValueError("Invalid unicast MAC address")
    for path in SYSCTLS:
        for row in tables.get(path, []):
            for k in row.keys() - {".id"}:
                _encode(k, row[k])


def apply(path, before, after, tables):
    if path == "interface/list" and before and (not after or before["name"] != after["name"]):
        settings = detect.DB.load()[detect.BASE][0]
        if before["name"] not in ("all", "none") and before["name"] in (
                settings[key] for key in ("detect-interface-list", *detect.OUTPUTS)):
            raise ValueError("Remove Detect Internet references before changing the interface list")
    if path in switching.PERSIST:
        return switching.apply(path, before, after)
    if path in SYSCTLS:
        previous = {}
        try:
            for key, prop in SYSCTLS[path].items():
                if after is None or key not in after or (before and before.get(key) == after[key]):
                    continue
                f = Path("/proc/sys/net") / prop
                old = f.read_text().strip()
                f.write_text(_encode(key, after[key])+"\n")
                previous[f] = old
        except Exception:
            for f, old in reversed(previous.items()):
                f.write_text(old+"\n")
            raise
        return previous
    elif path == "routing/rule":
        was, now = [bool(r and not r.get("disabled")) for r in (before, after)]
        if was == now:
            return
        family, args = _rule(after if now else before, tables)
        if now and any(str(r.get("priority")) == args[1] for r in _json("ip", family, "-j", "rule", "show")):
            raise ValueError("Priority already in use")
        net.command("ip", family, "rule", "add" if now else "del", *args)
    elif path in ("ip/arp", "ipv6/neighbor"):
        row = after or before
        family = "-4" if path == "ip/arp" else "-6"
        args = [str(ip.ip_address(row["address"])), "dev", net.name(row["interface"])]
        if after:
            args.extend(["lladdr", row["mac-address"], "nud", "permanent"])
        net.command("ip", family, "neigh", "add" if after else "del", *args)
    elif path == "interface/list/member" and after:
        socket.if_nametoindex(after["interface"])


def boot(tables):
    failures = []
    for path, rows in tables.items():
        # Bridge-wide policy was loaded before port attachment.
        if path not in PERSIST or path == switching.SETTINGS:
            continue
        for row in rows:
            try:
                # Forwarding is the final boot step, after every policy loads.
                settings = {k: v for k, v in row.items() if k not in ("ip-forward", "forward")} if path in SYSCTLS else row
                apply(path, None, settings, tables)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                print("OpenROS could not apply", path, row[".id"], str(exc)[:120], file=sys.stderr)
                failures.append(path)
    if failures:
        raise ValueError("Incomplete section replay: " + ", ".join(sorted(set(failures))))
    detect.boot()


def forwarding():
    from openros_sections import _load
    tables = _load()["tables"]
    switches = (("ip/settings", "ip-forward"), ("ipv6/settings", "forward"))
    try:
        for path, key in switches:
            enabled = (tables.get(path) or [{}])[0].get(key, True)
            Path("/proc/sys/net", SYSCTLS[path][key]).write_text(_encode(key, enabled) + "\n")
        # Linux resets certain IPv4 defaults when switching forwarding mode.
        for path, key in switches:
            for row in tables.get(path, []):
                apply(path, None, {k:v for k,v in row.items() if k != key}, tables)
    except Exception:
        for path, key in switches:
            with suppress(OSError):
                Path("/proc/sys/net", SYSCTLS[path][key]).write_text("0\n")
        raise


def _queue(verb, attrs):
    import fcntl
    with Path("/run/openros-network.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        c = net.load()
        old = next((q for d,q in c["queues"].items() if _id(d) == attrs.get(".id")), None)
        if (verb == "add") != (old is None) or verb == "add" and ".id" in attrs:
            raise ValueError("Select one existing queue or add a new one")
        q = {**(old or {}), **{k: v for k,v in attrs.items() if k != ".id"}}
        target = net.name(q["target"])
        if qos.owns(target):
            raise ValueError("Interface already managed by queue tree")
        if old and old["target"] != target or not old and target in c["queues"]:
            raise ValueError("Only one managed queue per interface")
        if verb == "remove":
            net.command("tc", "qdisc", "del", "dev", target, "root", "handle", "1:")
            try:
                net.command("tc", "qdisc", "del", "dev", target, "ingress")
            except Exception:
                net.shape(old)
                raise
            del c["queues"][target]
        else:
            if not re.fullmatch(r"[\w.-]{1,63}", q["name"]):
                raise ValueError("Invalid queue name")
            try:
                net.shape(q)
            except Exception:
                if old:
                    net.shape(old)
                raise
            c["queues"][target] = q
        net.atomic(net.STATE, json.dumps(c, indent=2)+"\n")
        return {**q, ".id": _id(target)}


def change(path, verb, attrs):
    if path in DIAGNOSTICS:
        return _diagnostic(path, attrs)
    if path in PROVIDERS:
        return PROVIDERS[path].change(path, verb, attrs)
    if path == "queue/simple":
        return _queue(verb, attrs)
    from openros_management import change as native, cli
    ref = attrs.pop(".id", None)
    if path == "system/note":
        if set(attrs) != {"note"}:
            raise ValueError("Expected note")
        net.atomic(Path("/etc/openros/note.txt"), attrs["note"]+"\n")
        return attrs
    if path == "quick-set":
        if not attrs:
            raise ValueError("Specify hostname or DNS servers")
        if "servers" in attrs:
            attrs["servers"] = net.ips(attrs["servers"])
        original = socket.gethostname()
        if "name" in attrs:
            native("system/identity", "set", {"name": attrs["name"]})
        try:
            if "servers" in attrs:
                native("ip/dns", "set", {"servers": attrs["servers"]})
        except Exception:
            if "name" in attrs:
                native("system/identity", "set", {"name": original})
            raise
        return _quick()
    if path in LINKS:
        if verb == "add":
            kind = LINKS[path][0]
            if kind == "tunnel":
                attrs["proto"] = TUNNELS[path]
                if attrs["proto"] == "ip6tnl":
                    attrs["mode"] = "ipip6"
                address = ip.IPv6Address if attrs["proto"] in ("ip6gre", "ip6tnl") else ip.IPv4Address
                for k in ("remote", "local"):
                    raw = attrs.pop(k+"-address", "")
                    if raw:
                        parsed = address(raw)
                        if parsed.is_multicast or parsed.is_unspecified or parsed.is_loopback or "%" in raw:
                            raise ValueError("Expected an unscoped unicast tunnel endpoint")
                        attrs[k] = str(parsed)
            if kind == "macvlan":
                net.name(attrs["interface"])
                if attrs.get("mode", "bridge") not in ("bridge", "private", "vepa", "passthru"):
                    raise ValueError("Invalid MACVLAN mode")
            if kind == "bonding" and attrs.get("mode", "802.3ad") not in (
                    "802.3ad", "active-backup", "balance-rr", "balance-xor", "broadcast", "balance-tlb", "balance-alb"):
                raise ValueError("Unknown bond mode")
            net.name(attrs["name"])
            cli("interface", "add", kind, *(k+"="+str(v).lower() if type(v) is bool else k+"="+str(v)
                                              for k,v in attrs.items()))
            return {".id": _id(attrs["name"])}
        matches = [r for r in read(path, {}) if r[".id"] == ref or (ref is None and attrs.get("name") == r["name"])]
        if len(matches) != 1:
            raise ValueError("Choose an existing link")
        dev = matches[0]["name"]
        if verb == "remove":
            cli("interface", "remove", dev)
        else:
            native("interface", verb, {"name": dev, **{k:str(v).lower() for k,v in attrs.items() if k != "name"}})
        return {".id": _id(dev)}
    raise ValueError("Unknown operation")
