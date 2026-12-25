# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""UPnP IGD and NAT-PMP via one tightly scoped miniupnpd-nftables instance."""
from contextlib import contextmanager
from contextvars import ContextVar
import ipaddress as ip
import json
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys
import time
import uuid

import openros_network as net
import openros_provider as provider
import openros_storage as storage
from openros_firewall import _nft

UPNP, PMP = "ip/upnp", "ip/nat-pmp"
PROTOCOLS = (UPNP, PMP)
SINGLE = set(PROTOCOLS)
SETTINGS = "?enabled !running !status !internal-address !external-address !external-ports !secure-mode"
SCHEMAS = {
    UPNP: ("set", SETTINGS + " !allow-to-disable-external-interface !show-dummy-rule"),
    PMP: ("set", SETTINGS),
    **{k + "/interfaces": (provider.EDIT, "*interface *type forced-external-ip ?disabled comment") for k in PROTOCOLS},
}
HINTS = {}
DEFAULTS = {}
for p in PROTOCOLS:
    HINTS[p] = ("Enabling permits unauthenticated clients on a trusted private LAN to request inbound "
                "connections to themselves. WAN TCP/UDP 49152–65535 only, no firewall exceptions. "
                "Protocol changes restart the service and clear dynamic mappings. "
                "NAT-PMP may include PCP if compiled in.")
    HINTS[p + "/interfaces"] = ("Choose up to eight disjoint internal LANs (/24 to /30) and one separate external link. "
                               "Use the same links for both protocols. Forced external IP must be assigned locally. "
                               "Disable before changing active interfaces.")
    DEFAULTS[p] = {"enabled": False}
    DEFAULTS[p + "/interfaces"] = {"disabled": False}

RUN = Path("/run/openros-gateway")
CONF = RUN / "miniupnpd.conf"
OWNER = RUN / "owner"
TABLE = "inet openros_igd"
PRIVATE = tuple(ip.IPv4Network(v) for v in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
_DETACHING = ContextVar("quick-set-removing-igd", default=None)
_LABEL = "OpenROS Quick Set IGD "


def _plan(tables):
    enabled, pair = [], None
    for path in PROTOCOLS:
        internal, external = set(), None
        for r in tables[path + "/interfaces"]:
            dev, role, forced = net.name(r["interface"]), r["type"], r.get("forced-external-ip", "")
            if dev in ("lo", "default", "all") or role not in ("internal", "external"):
                raise ValueError("Specify an internal or external network device")
            if forced and (role != "external" or str(ip.IPv4Address(forced)) != forced):
                raise ValueError("Only an external link may have a forced IPv4 address")
            if not r["disabled"]:
                if role == "internal":
                    if dev in internal or len(internal) >= 8:
                        raise ValueError("Use up to eight different active LANs")
                    internal.add(dev)
                elif external:
                    raise ValueError("Select a single external interface")
                else:
                    external = dev, forced
        if not tables[path][0]["enabled"]:
            continue
        if not internal or not external or external[0] in internal:
            raise ValueError("Select distinct internal and external links first")
        proposal = (tuple(sorted(internal)), *external)
        if pair and pair != proposal:
            raise ValueError("Use the same LAN and WAN for both protocols")
        enabled.append(path)
        pair = proposal
    return (tuple(enabled), *pair) if enabled else ()


DB = provider.Database("gateway", SCHEMAS, DEFAULTS, SINGLE, _plan)
validate_settings = DB.validate_settings


def _generated(owner):
    tables = DB.empty()["tables"]
    tables[UPNP][0]["enabled"] = True
    tables[UPNP + "/interfaces"] = [
        {".id": "*" + str(i), "type": role, "interface": dev,
         "comment": _LABEL + owner["token"], "disabled": False}
        for i, (role, dev) in enumerate((("internal", owner["bridge"]), ("external", owner["wan"]["dev"])), 1)]
    return tables


def _quick_owner(tables):
    from openros_quick_network import WIFI, _json, _check_plan
    source = _json(WIFI) or {}
    plans = [(path, p) for path, p in source.get("gateways", {}).items() if p.get("upnp")]
    tagged = any(r.get("comment", "").startswith(_LABEL) for r in tables[UPNP + "/interfaces"])
    if not plans and not tagged:
        return None
    if len(plans) != 1:
        raise ValueError("Missing or conflicting UPnP ownership record")
    path, owner = plans[0]
    _check_plan(path, owner)
    if tables != _generated(owner):
        raise ValueError("Quick Set UPnP records changed. Check the gateway assignment")
    return owner


@contextmanager
def detach_quick(owner):
    # Permit detach checks only while the native network transaction validates
    # deletion of these exact generated records. No other caller may bypass it.
    ticket = _DETACHING.set(owner)
    try:
        yield
    finally:
        _DETACHING.reset(ticket)


def quick_image(owner, enable):
    tables = DB.load()
    empty = DB.empty()
    if enable:
        if tables != empty["tables"] or OWNER.exists() or _quick_owner(tables):
            raise ValueError("Quick Set UPnP requires unused UPnP and NAT-PMP services")
        result = {"schema": 1, "tables": _generated(owner)}
        DB.validate_settings(result)
        return result
    if _quick_owner(tables) != owner:
        raise ValueError("Cannot remove independently configured UPnP")
    return empty


def _ready(owner, plan):
    from openros_quick_network import _text, _member
    wan = owner["wan"]
    if owner["created"] and _text(owner["bridge"], "ifalias") != "openros-qs-" + owner["token"]:
        return False
    if any(_text(port["dev"], "address").lower() != port["mac"]
           or not _member(port["dev"], owner["bridge"]) for port in owner["members"]):
        return False
    if wan["mode"] == "mobile":
        import openros_lte as lte
        state = lte._load(lte.ACTIVE)
        if (state.get("phase") != "configured" or state.get("quick-owner") != owner["token"]
                or state.get("interface") != wan["dev"] or not state.get("address")
                or lte._devices().get(wan["dev"], {}).get("token") != state.get("token")):
            return False
    elif _text(wan["dev"], "address").lower() != wan["mac"]:
        return False
    try:
        local, external = _addresses(plan)
    except (OSError, ValueError, subprocess.SubprocessError):
        return False
    expected = state["address"] if wan["mode"] == "mobile" else wan["address"]
    return (local == {owner["bridge"]: owner["address"]}
            and (not expected or external == str(ip.IPv4Interface(expected).ip)))


def quick_start(owner, initial=False):
    # Delayed WAN activation and renewed leases use the same identity checks
    # as startup. A mobile session may only be started by explicit LTE consent.
    plan = _plan(_generated(owner))
    if _ready(owner, plan):
        _start(plan)
    elif initial and owner["wan"]["mode"] != "dhcp":
        raise ValueError("UPnP requires a live and uniquely addressed Quick Set WAN")
    else:
        provider.worker(__file__, DB.name)


def _addresses(plan):
    _, lan, wan, forced = plan
    def select_address(dev, requested):
        data = json.loads(net.command("ip", "-j", "-4", "addr", "show", "dev", dev))
        entries = [ip.IPv4Interface((a["local"], a["prefixlen"])) for link in data
                   if "UP" in link.get("flags", []) for a in link.get("addr_info", [])
                   if a.get("scope") == "global" and (not requested or requested == a["local"])]
        if len(entries) != 1:
            raise ValueError("Select an active interface with one matching IPv4 address")
        return entries[0]
    external = select_address(wan, forced)
    if external.ip.is_multicast or external.ip.is_loopback or external.ip.is_reserved or external.ip.is_unspecified:
        raise ValueError("Choose a unicast external address")
    locals_ = {}
    for dev in lan:
        local = select_address(dev, "")
        if (not any(local.network.subnet_of(n) for n in PRIVATE) or not 24 <= local.network.prefixlen <= 30
                or external.ip in local.network or any(local.network.overlaps(n.network) for n in locals_.values())):
            raise ValueError("Choose disjoint private LANs /24–/30 with a separate external address")
        locals_[dev] = local
    return {dev: str(addr) for dev, addr in locals_.items()}, str(external.ip)


def _guard(plan, addresses):
    enabled, lan, wan, _ = plan
    locals_ = {dev: ip.IPv4Interface(addr) for dev, addr in addresses[0].items()}
    rules = [f"destroy table {TABLE}", f"add table {TABLE}",
             f"add set {TABLE} online {{ type ipv4_addr; flags timeout; timeout 25s; }}",
             f"add chain {TABLE} igd_forward", f"add chain {TABLE} igd_dnat", f"add chain {TABLE} igd_snat",
             f"add chain {TABLE} control {{ type filter hook input priority -15; policy accept; }}",
             f"add chain {TABLE} incoming {{ type nat hook prerouting priority -98; policy accept; }}",
             f"add chain {TABLE} transit {{ type filter hook forward priority -4; policy accept; }}",
             f'add rule {TABLE} incoming iifname "{wan}" ip daddr @online meta l4proto {{ tcp, udp }} '
             'th dport 49152-65535 jump igd_dnat']
    for dev, local in locals_.items():
        rules.append(f'add rule {TABLE} transit iifname "{wan}" oifname "{dev}" ct status dnat ip daddr {local.network} jump igd_forward')
    services = []
    if UPNP in enabled:
        services += [("udp", 1900), ("tcp", 30269)]
    if PMP in enabled:
        services += [("udp", 5351)]
    for proto, port in services:
        prefix = f"add rule {TABLE} control {proto} dport {port}"
        for dev, local in locals_.items():
            destination = "{ " + str(local.ip) + ", 239.255.255.250 }" if port == 1900 else str(local.ip)
            rules.append(f'{prefix} iifname "{dev}" ip saddr {local.network} ip daddr {destination} return')
        rules.append(f"{prefix} drop")
    _nft("-f", "-", data="\n".join(rules) + "\n")


def _refresh(external):
    # A stale child or a lost supervisor must not leave a permanent DNAT path.
    _nft("-f", "-", data=f"flush set {TABLE} online\nadd element {TABLE} online {{ {external} timeout 25s }}\n")


def _owner():
    try:
        entry = json.loads(storage._read(OWNER, 2048))
        pid = entry["pid"]
        fd = os.pidfd_open(pid)
    except (FileNotFoundError, ProcessLookupError):
        return None
    proc = Path("/proc") / str(pid)
    try:
        if (proc.stat().st_uid == 0 and (proc / "exe").resolve().name == "miniupnpd"
                and os.fsencode(CONF) in (proc / "cmdline").read_bytes().split(b"\0")
                and (proc / "stat").read_text().rsplit(")", 1)[1].split()[19] == entry["birth"]):
            return fd, entry
    except (FileNotFoundError, ProcessLookupError):
        pass
    except Exception:
        os.close(fd)
        raise
    os.close(fd)
    return None


def _stop():
    owner = _owner()
    if owner:
        fd, _ = owner
        try:
            try:
                signal.pidfd_send_signal(fd, signal.SIGTERM)
            except ProcessLookupError:
                pass
            if not select.select([fd], [], [], 6)[0]:
                raise ValueError("Port mapping daemon is still stopping")
        finally:
            os.close(fd)
    _nft("-f", "-", data=f"destroy table {TABLE}\n")
    OWNER.unlink(missing_ok=True)
    CONF.unlink(missing_ok=True)


def _start(plan):
    enabled, lan, wan, _ = plan
    if UPNP in enabled:
        import openros_media as media
        if media.DB.path.exists() and media._active(media.DB.load()):
            raise ValueError("Media already owns SSDP. Stop media publication before enabling UPnP")
    local, external = _addresses(plan)
    networks = [ip.IPv4Interface(addr).network for addr in local.values()]
    RUN.mkdir(mode=0o700, exist_ok=True)
    info = RUN.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("Invalid gateway runtime directory")
    if OWNER.exists():
        _stop()
    identity = uuid.uuid5(uuid.NAMESPACE_URL, "openros-gateway:" + ":".join(local[dev] + ":" + dev for dev in lan))
    # Behind another router the external address is private. miniupnpd stops then unless it is told to go on.
    lines = [f"ext_ifname={wan}", f"ext_ip={external}", "ext_allow_private_ipv4=yes",
             *[f"listening_ip={dev}" for dev in lan], f"uuid={identity}",
             "http_port=30269", "ipv6_disable=yes", "secure_mode=yes",
             "enable_upnp=" + ("yes" if UPNP in enabled else "no"),
             "enable_pcp_pmp=" + ("yes" if PMP in enabled else "no"),
             "pcp_allow_thirdparty=no", "upnp_table_name=openros_igd", "upnp_nat_table_name=openros_igd",
             "upnp_forward_chain=igd_forward", "upnp_nat_chain=igd_dnat", "upnp_nat_postrouting_chain=igd_snat",
             *[f"allow 49152-65535 {network} 1024-65535" for network in networks], "deny 0-65535 0.0.0.0/0 0-65535"]
    storage._write(CONF, ("\n".join(lines) + "\n").encode())
    _guard(plan, (local, external))
    child = None
    try:
        child = subprocess.Popen(["miniupnpd", "-d", "-f", str(CONF), "-P", str(RUN / "pid")],
                                 start_new_session=True, cwd=RUN, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, umask=0o077)
        birth = Path(f"/proc/{child.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        storage._write(OWNER, json.dumps({"pid": child.pid, "birth": birth, "lan": local, "wan": external}).encode())
        try:
            child.wait(timeout=.8)
        except subprocess.TimeoutExpired:
            provider.worker(__file__, DB.name)
            _refresh(external)
            return
        raise ValueError("Port mapping service rejected its configuration")
    except Exception:
        if child and child.poll() is None:
            child.terminate()
            child.wait(timeout=6)
        _stop()
        raise


def _apply(tables, previous):
    old, new = _plan(previous), _plan(tables)
    if old == new:
        return
    if old and new and old[1:] != new[1:]:
        raise ValueError("Turn off port mapping before changing active network interfaces")
    if new:
        _addresses(new)
    if old:
        _stop()
    if new:
        try:
            _start(new)
        except Exception:
            if old:
                _start(old)
            raise


def change(path, verb, attrs):
    with provider.locked("network"):
        if _quick_owner(DB.load()):
            raise ValueError("Disable the owning Quick Set gateway before editing UPnP or NAT-PMP")
        if str(attrs.get("comment", "")).startswith(_LABEL):
            raise ValueError("Reserved Quick Set comment")
        return DB.change(path, verb, attrs, apply=_apply)


def check_detach(devices):
    if not DB.path.exists():
        return
    with provider.locked(DB.name):
        tables = DB.load()
        if _DETACHING.get() and _quick_owner(tables) == _DETACHING.get():
            return
        plan = _plan(tables)
        if plan and {*plan[1], plan[2]}.intersection(devices):
            raise ValueError("Disable UPnP and NAT-PMP before removing this link")


def read(path):
    if path not in SINGLE:
        return DB.read(path)
    with provider.locked(DB.name):
        row = DB.load()[path][0]
        owner = _owner() if row["enabled"] else None
        running = False
        if owner:
            fd, entry = owner
            os.close(fd)
            local = entry["lan"]
            row.update({"internal-address": ",".join(local.values()) if isinstance(local, dict) else local,
                        "external-address": entry["wan"]})
            running = True
        if path == UPNP:
            row.update({"allow-to-disable-external-interface": False, "show-dummy-rule": False})
        row.update({"running": running, "secure-mode": True, "external-ports": "49152-65535",
                    "status": "running" if running else ("stopped" if row["enabled"] else "disabled")})
        return [row]


def boot():
    with provider.locked("network"), provider.locked(DB.name):
        tables = DB.load()
        quick = _quick_owner(tables)
        if quick:
            quick_start(quick)
            return
        plan = _plan(tables)
        if plan:
            _start(plan)


def _monitor():
    while True:
        time.sleep(5)
        with provider.locked(DB.name):
            try:
                tables = DB.load()
                plan = _plan(tables)
                quick = _quick_owner(tables) if plan else None
                if not OWNER.exists():
                    if quick and _ready(quick, plan):
                        _start(plan)
                    continue
                owner = _owner()
                if owner:
                    fd, entry = owner
                    os.close(fd)
                    if (plan and (not quick or _ready(quick, plan))
                            and _addresses(plan) == (entry["lan"], entry["wan"])):
                        _refresh(entry["wan"])
                        continue
            except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
                pass
            try:
                if OWNER.exists():
                    _stop()
            except (OSError, ValueError, subprocess.SubprocessError):
                pass


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    _monitor()
