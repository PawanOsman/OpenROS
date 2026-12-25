# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""OpenROS image modules, offline inventory and next-boot activation.

Module definitions are part of the read-only image. The data disk can select
only these names. It never supplies an executable, path or package manifest.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time

import openros_storage as storage

INDEX = Path("/usr/share/openros/package-index.json")
STATE = Path("/etc/openros/packages.json")
ACTIVE = Path("/run/openros-packages.json")
LOCK = Path("/run/openros-packages.lock")
CHECKS = Path("/run/openros-packages-checked.json")


@dataclass(frozen=True)
class Module:
    ident: int
    description: str
    components: str
    programs: str
    menus: tuple[str, ...]
    services: tuple[str, ...] = ()
    missing: str = ""


# The optional names correspond to RouterOS 7.24.8 x86 package names. Each row describes our provider and its direct dependencies.
# The modules do not contain, load or claim to be vendor NPKs.
MODULES = {
    "openros": Module(1, "OpenROS base system, networking, security and management",
                      "busybox-static iproute2 nftables python3 python3-cryptography python3-dnspython "
                      "dnsmasq-base ethtool linuxptp util-linux smartmontools",
                      "busybox ip nft python3 dnsmasq ethtool ptp4l pmc setpriv smartctl", ()),
    "calea": Module(2, "Local flow exporter statistics only, no interception or mediation service",
                    "softflowd", "softflowd", ("calea",)),
    "container": Module(3, "Local OCI containers via Podman and crun",
                        "podman crun conmon slirp4netns fuse-overlayfs", "podman crun conmon",
                        ("container", "app")),
    "dude": Module(4, "Local monitor with devices, maps, probes, charts and notifications, no Windows client protocol",
                   "collectd rrdtool zabbix-agent", "collectd rrdtool zabbix_agentd",
                   ("dude", "tool/dude"), ("zabbix", "collectd")),
    "gps": Module(5, "GPS receiver service and client tools",
                  "gpsd gpsd-clients", "gpsd gpspipe", ("gps", "routing/gps"), ("gpsd",)),
    "iot": Module(6, "MQTT, Modbus gateway, LoRa gateway and Bluetooth scanning and advertising",
                  "mosquitto mosquitto-clients libmodbus5 bluez python3-paho-mqtt ca-certificates", "mosquitto mosquitto_pub mosquitto_sub",
                  ("iot", "lora", "tool/lora", "tool/bleak"), ("mosquitto", "bluetoothd")),
    "openflow": Module(7, "Open vSwitch virtual switches with local and remote controllers",
                       "openvswitch-common openvswitch-switch", "ovs-vswitchd ovsdb-server ovs-vsctl",
                       ("openflow",), ("openvswitch",)),
    "rose-storage": Module(8, "Storage, RAID, iSCSI, NVMe, SMB, NFS and rsync tools",
                           "mdadm lvm2 open-iscsi nvme-cli samba nfs-kernel-server rsync",
                           "mdadm lvm iscsiadm nvme smbd rsync",
                           ("storage/raid", "storage/lvm", "storage/nvme", "storage/iscsi",
                            "storage/nfs", "storage/smb", "rose-storage"), ("smbd", "nfs")),
    "tr069-client": Module(9, "OpenROS CWMP client with HTTPS Inform and scoped parameters",
                           "ca-certificates python3-defusedxml", "python3", ("tr069", "tr069-client")),
    "ups": Module(10, "Network UPS Tools server and client",
                  "nut-server nut-client", "upsd upsc", ("ups",)),
    "user-manager": Module(11, "FreeRADIUS subscriber authentication, separate from administrator accounts",
                           "freeradius freeradius-utils", "freeradius radclient",
                           ("user-manager",), ("freeradius",)),
    "wireless": Module(12, "Legacy wireless controls using hostapd, wpa_supplicant and iw",
                       "hostapd wpasupplicant iw wireless-regdb", "hostapd wpa_supplicant iw",
                       ("wireless", "capsman", "caps-man", "w60g", "interface/wireless", "interface/w60g",
                        "interface/capsman", "tool/wireless-scan", "tool/wireless")),
}

# 'defpacks' and 'rootfs/bndl' describe overlapping parts of the base system.
# They are not a second set of independently uninstallable packages.
DEFAULTS = {"advanced-tools", "dhcp", "ppp", "routing", "security", "system"}
BUNDLES = {
    "advanced-tools": ("iputils-ping traceroute tcpdump", "Diagnostics and packet capture"),
    "dhcp": ("busybox-static dnsmasq-base isc-dhcp-relay", "DHCP clients, servers, relays and reservations"),
    "extra-nic": ("iproute2 ethtool", "Linux network drivers and interface tools"),
    "hotspot": ("python3 nftables", "Dedicated guest networks, HTTPS sign-in, timed sessions and access rules"),
    "ipv6": ("iproute2 nftables", "IPv6 addresses, routes and inet filtering"),
    "ppp": ("ppp pppoe xl2tpd openvpn", "PPP, PPPoE, L2TP and OpenVPN tools"),
    "routing": ("iproute2 frr frr-rpki-rtrlib keepalived igmpproxy batctl", "Static routes, FRR, RPKI, PIM, MPLS, VPNv4, VRRP, mesh and IGMP proxy"),
    "security": ("openssh-server openssl wireguard-tools strongswan strongswan-swanctl", "SSH, TLS, WireGuard and IKEv2"),
    "system": ("busybox-static python3", "OpenROS console and management"),
    "ups": ("nut-client", "UPS client facilities also referenced by the optional ups profile"),
    "wifi": ("iw hostapd", "Hostapd access points and OpenROS CAP management via mutual TLS"),
}
EXTRAS = set(MODULES) - {"openros"}
ACTIONS = {"enable", "disable", "install", "uninstall"}
WEB_FILES = ("index.html","login.html","graphs.html","webfig.css","webfig.js","webfig-menu.js",
             "webfig-dom.js","webfig-values.js","webfig-model.js","webfig-fields.js","webfig-form.js",
             "webfig-table.js","webfig-terminal.js","webfig-graphs.js","webfig-dude.css","webfig-dude.js")
PROVIDERS = {
    "openros": ("openros","openros-api","openros-console","openros-winbox","openros-rosapi",
                "openros_sections.py","openros_management.py","openros_packages.py","openros_network.py",
                "openros_catalog.json",*WEB_FILES),
    "calea": ("openros_flow.py",),
    "container": ("openros_apps.py","openros_containers.py"),
    "dude": ("openros_dude.py","openros_dude_","webfig-dude.js","webfig-dude.css"),
    "gps": ("openros_peripherals.py",),
    "iot": ("openros_iot.py","openros_iot_","openros_mqtt.py"),
    "openflow": ("openros_extras.py",),
    "rose-storage": ("openros_disks.py","openros_volumes.py","openros_exchange.py","openros_exchange_","openros_shares.py"),
    "tr069-client": ("openros_cwmp.py",),
    "ups": ("openros_peripherals.py",),
    "user-manager": ("openros_subscriber.py","openros_subscriber_","openros_accounting.py"),
    "wireless": ("openros_wifi.py","openros_wifi_","openros_wireless_","openros_capsman")
}


def _files(name,index):
    files = set(MODULES[name].programs.split())
    for pattern in PROVIDERS[name]:
        if pattern.endswith("_") or pattern=="openros_capsman":
            files.update(k for k in index["artifacts"] if k.startswith(pattern))
        else:
            files.add(pattern)
    if name=="openros":
        dedicated = set().union(*(_files(n,index) for n in EXTRAS))
        files.update(k for k in index["artifacts"] if k.startswith("openros") and k not in dedicated)
    return files


def _intact(record):
    if not record:
        return False
    path = Path(record["path"])
    try:
        real = path.resolve(strict=True)
        web = path.name in WEB_FILES
        if str(real)!=record["target"]:
            return False
        if web and real!=Path("/www")/path.name:
            return False
        if not web and not any(real.is_relative_to(p) for p in ("/usr","/bin","/sbin","/lib")):
            return False
        with os.fdopen(os.open(real,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_size!=record["size"] or info.st_uid!=0
                    or info.st_mode & 0o022 or not web and not path.name.endswith((".py",".json")) and not info.st_mode & 0o111):
                return False
            digest = hashlib.sha256()
            for part in iter(lambda: stream.read(131072),b""):
                digest.update(part)
            return digest.hexdigest()==record["sha256"]
    except (OSError,RuntimeError):
        return False


def _checks(index):
    try:
        data = _read(CHECKS)
        if data["image"]==[index["version"],index["build-time"]]:
            return data["modules"]
    except (OSError,ValueError,KeyError,TypeError):
        pass
    return {}


def _verify(index,names):
    if not index.get("artifacts"):
        raise ValueError("This image has no file integrity manifest")
    results,seen = _checks(index),{}
    for name in names:
        files = _files(name,index)
        for key in files:
            if key not in seen:
                seen[key] = _intact(index["artifacts"].get(key))
        failures = sorted(k for k in files if not seen[k])
        results[name] = {"integrity":"mismatch" if failures else "matched",
                         "checked-at":int(time.time()),"checked-files":len(files),
                         "file-errors":",".join(failures)[:1000]}
    _write(CHECKS,{"image":[index["version"],index["build-time"]],"modules":results})
    return results


def _read(path):
    return json.loads(storage._read(path))


def _write(path, data):
    storage._write(path, (json.dumps(data, sort_keys=True) + "\n").encode())


@contextmanager
def _lock():
    fd = os.open(LOCK, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def _index():
    if not INDEX.exists():
        # Development and minimal roots do not have a full package inventory.
        return {"version": "unknown", "build-time": "", "architecture": "unknown",
                "components": {}, "programs": []}
    return _read(INDEX)


def _missing(name, index):
    spec = MODULES[name]
    result = [p for p in spec.components.split() if p not in index["components"]]
    result += [p for p in spec.programs.split() if p not in index["programs"] and p not in result]
    if spec.missing:
        result.append(spec.missing)
    if name != "openros" and _missing("openros", index):
        result.append("openros")
    return result


def validate_settings(data):
    if (not isinstance(data, dict) or set(data) != {"schema", "disabled", "uninstalled", "pending"}
            or type(data["schema"]) is not int or data["schema"] != 1):
        raise ValueError("Invalid package configuration")
    for key in ("disabled", "uninstalled"):
        names = data[key]
        if (not isinstance(names, list) or any(not isinstance(n, str) or n not in EXTRAS for n in names)
                or len(names) != len(set(names))):
            raise ValueError("Unknown or protected package")
    pending = data["pending"]
    if (not isinstance(pending, dict) or not set(pending) <= EXTRAS
            or any(not isinstance(a, str) or a not in ACTIONS for a in pending.values())
            or set(data["disabled"]) & set(data["uninstalled"])):
        raise ValueError("Invalid scheduled package changes")


def _state():
    if not STATE.exists():
        return {"schema": 1, "disabled": [], "uninstalled": [], "pending": {}}
    data = _read(STATE)
    validate_settings(data)
    return data


def _activation(index, state):
    inactive = set(state["disabled"]) | set(state["uninstalled"])
    return ["openros"] + [n for n in MODULES if n in EXTRAS and n not in inactive and not _missing(n, index)]


def _live(index, state):
    if ACTIVE.exists():
        return _read(ACTIVE)
    return {"active": _activation(index, state), "errors": {}}


def boot():
    """Apply only complete registrations with dependencies in this ISO."""
    with _lock():
        index, state = _index(), _state()
        disabled, absent = set(state["disabled"]), set(state["uninstalled"])
        errors = {}
        staged = [n for n,action in state["pending"].items() if action in ("enable","install")]
        checked = _verify(index,["openros",*staged]) if staged and index.get("artifacts") else {}
        for name, action in state["pending"].items():
            if name in staged and any(checked.get(n,{}).get("integrity")=="mismatch" for n in ("openros",name)):
                errors[name] = "Image file mismatch. Package change skipped"
                continue
            missing = _missing(name, index)
            if action in ("enable", "install") and missing:
                errors[name] = "Missing " + ", ".join(missing)
                continue
            disabled.discard(name)
            absent.discard(name)
            if action == "disable":
                disabled.add(name)
            elif action == "uninstall":
                absent.add(name)
        if state["pending"]:
            state.update(disabled=sorted(disabled), uninstalled=sorted(absent), pending={})
            _write(STATE, state)
        _write(ACTIVE, {"active": _activation(index, state), "errors": errors})


def enabled(name):
    if name == "openros":
        return True
    if name not in EXTRAS:
        return False
    if ACTIVE.exists():
        return name in _read(ACTIVE)["active"]
    return name in _activation(_index(), _state())


def require(name):
    if not enabled(name):
        raise ValueError(f"Package {name} is inactive or unavailable, see system package print")


def guard(raw):
    """Gate only optional menu providers. Core administration is always available."""
    words = [s for s in raw if s not in ("--json", "--as-value") and "=" not in s]
    if not words:
        return
    first = words[0].strip("/").split("/")
    words = first + words[1:]
    if words[0] == "service":
        service = words[1] if len(words) > 1 else next((s[5:] for s in raw if s.startswith("name=")), "")
        for name, spec in MODULES.items():
            if service in spec.services:
                require(name)
        return
    candidates = {words[0], "/".join(words[:2])}
    for name, spec in MODULES.items():
        if candidates.intersection(spec.menus):
            require(name)
            if name == "calea" and (words not in (["calea"], ["calea", "print"]) or any("=" in a for a in raw)):
                raise ValueError("Only local flow exporter status is available")
            return


def _component_owners():
    owners = {}
    for name, module in MODULES.items():
        for pkg in module.components.split():
            owners[pkg] = "openros" if pkg in owners else name
    return owners


def components():
    owners = _component_owners()
    return [{"name": p, "module": owners.get(p, "openros"), **data}
            for p, data in sorted(_index()["components"].items())]


def bundles():
    index = _index()
    result = []
    for i, (name, (packages, description)) in enumerate(BUNDLES.items(), 1):
        missing = [pkg for pkg in packages.split() if pkg not in index["components"]]
        result.append({".id": f"*{i:X}", "name": name, "default": name in DEFAULTS,
                       "bundled": name not in ("routing", "system"), "description": description,
                       "components": packages.replace(" ", ","), "missing": ",".join(missing),
                       "status": "partial" if packages and not missing else "missing"})
    return result


def _rows(index, state):
    live = _live(index, state)
    checked = _checks(index)
    owners = _component_owners()
    sizes = {name: 0 for name in MODULES}
    for pkg, item in index["components"].items():
        sizes[owners.get(pkg, "openros")] += item["size_kb"]
    result = []
    for name, spec in MODULES.items():
        core = name == "openros"
        missing = _missing(name, index)
        installed = core or (not missing and name not in state["uninstalled"])
        active = core or (installed and name in live["active"])
        status = ("degraded" if core and missing else "missing" if missing else "available" if not installed
                  else "enabled" if active else "disabled")
        result.append({
            ".id": f"*{spec.ident:X}", "name": name, "version": index["version"],
            "source-package": "routeros" if core else name, "kind": "system" if core else "optional",
            "architecture": index["architecture"], "build-time": index["build-time"],
            "size_kb": sizes[name], "size": sizes[name] * 1024, "installed": installed,
            "disabled": not active, "available": not missing, "required": core,
            "status": status, "scheduled": state["pending"].get(name, ""),
            "integrity":"unchecked" if index.get("artifacts") else "no manifest",
            **checked.get(name,{}),
            "dependencies": "" if core else "openros",
            "components": spec.components.replace(" ", ","), "missing": ",".join(missing),
            "description": spec.description, "error": live["errors"].get(name, ""),
        })
    return result


def rows():
    return _rows(_index(), _state())


def _selection(items, refs):
    if not refs:
        raise ValueError("Specify a package name, number or .id")
    selected = []
    for arg in refs:
        key, eq, value = arg.partition("=")
        if eq and key not in ("name", "numbers", ".id"):
            raise ValueError("Unexpected package selector")
        for ref in (value if eq else arg).split(","):
            matches = [row for i, row in enumerate(items)
                       if ref in (row["name"],row["source-package"]) or ref.upper() == row[".id"] or ref == str(i)]
            if len(matches) != 1 or matches[0] in selected:
                raise ValueError("Unknown or duplicate package selector")
            selected.append(matches[0])
    return selected


def _schedule(action, refs):
    import openros_safemode as safe
    with safe.guard(["system", "package", action]), _lock():
        media = storage.status()
        if not media["persistent"]:
            raise ValueError("Scheduled package changes need a persistent OpenROS data disk")
        if media["restore_pending"]:
            raise ValueError("Reboot to finish the pending restore first")
        index, state = _index(), _state()
        selected = _selection(_rows(index, state), refs)
        for item in selected:
            name = item["name"]
            if item["required"]:
                raise ValueError("Core networking and administrator access cannot be removed")
            if action != "unschedule" and not item["available"]:
                raise ValueError(f"Unavailable module {name}, missing " + item["missing"])
            if action == "disable" and not item["installed"]:
                raise ValueError("Install the module before disabling it")
            if name == "openflow" and action in ("disable", "uninstall"):
                from openros_extras import _config
                if _config()["switches"]:
                    raise ValueError("Remove managed OpenFlow switches before deactivating the package")
            pending = state["pending"]
            if (action == "unschedule" or action in ("install", "enable") and not item["disabled"]
                    or action == "disable" and item["disabled"]
                    or action == "uninstall" and not item["installed"]):
                pending.pop(name, None)
            else:
                pending[name] = action
        validate_settings(state)
        _write(STATE, state)
        return {"scheduled": dict(state["pending"]), "reboot-required": bool(state["pending"])}


def command(args):
    words = [arg for arg in args if arg not in ("--json", "--as-value")]
    action = words.pop(0) if words else "print"
    if action=="verify":
        with _lock():
            index = _index()
            available = _rows(index,_state())
            selected = _selection(available,words) if words else available
            result = _verify(index,[r["name"] for r in selected])
            # Not named rows: that would hide the module's rows() from print below.
            checked = [{".id":r[".id"],"name":r["name"],**result[r["name"]]} for r in selected]
            return checked[0] if len(checked)==1 else checked
    if action == "print":
        items = rows()
        args = [arg for arg in words if arg not in ("as-value", "detail", "without-paging", "count-only")]
        if args[:1] == ["where"]:
            args.pop(0)
        if args:
            items = _selection(items, args)
        return len(items) if "count-only" in words else items
    if action in ("components", "bundles") and words in ([], ["print"]):
        return components() if action == "components" else bundles()
    if action == "status" and not words:
        media = storage.status()
        state = _state()
        return {"persistent": media["persistent"], "source": "local image", "online": False,
                "pending": state["pending"], "reboot-required": bool(state["pending"]),
                "errors": _live(_index(), state)["errors"]}
    if action == "update" and words in ([], ["print"], ["check-for-updates"]):
        return {"channel": "offline", "installed-version": _index()["version"],
                "status": "No online feed configured. Upgrade using an OpenROS image."}
    if action in ACTIONS | {"unschedule", "remove"}:
        return _schedule("uninstall" if action == "remove" else action, words)
    raise ValueError("Expected print, status, verify, bundles, components, update, install, enable, disable, uninstall or unschedule")


if __name__ == "__main__":
    if sys.argv[1:] == ["boot"]:
        boot()
    elif len(sys.argv) == 3 and sys.argv[1] == "enabled":
        sys.exit(0 if enabled(sys.argv[2]) else 1)
    else:
        sys.exit("usage: openros_packages.py boot | enabled NAME")
