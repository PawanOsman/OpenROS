# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Dedicated PPPoE and direct serial PPP links, plus pre-shared MACsec MKA."""
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import stat
import subprocess
import time

import openros_access as access
import openros_network as net
import openros_provider as provider
import openros_storage as storage
import openros_ppp_modem as modem
from openros_ppp_options import options as ppp_options, profile_lines

MAC = "interface/macsec"
PROFILE = MAC + "/profile"
ETHER = "interface/pppoe-client"
PPP = "interface/ppp-client"
IN = "interface/ppp-server"
DISCOVERY = "ppp/pppoe-scan"
LINKS = (MAC, ETHER, PPP, IN)
COMMON = "#max-mtu #max-mru #mrru #keepalive-timeout ?disabled comment !running !status !actual-interface !rx-bytes !tx-bytes"
OUTGOING = "*user *password ?add-default-route #default-route-distance ?use-peer-dns allow ?dial-on-demand !password-set "
SERIAL = "*+port #baud-rate #data-channel !data-device ?null-modem modem-init !connect-speed "
SCHEMAS = {
    DISCOVERY: ("set", "interface service ac-name mac-address !time !status !count !~output"),
    MAC: (provider.EDIT, "*+interface *cak *ckn *profile ?disabled comment !mac-address !running !status !actual-interface "
          "#mtu !actual-mtu #port hardware-offload !actual-hardware-offload !rx-bytes !tx-bytes "
          "!cipher-suite !sci !active-peers !tx-association !tx-packet-number !tx-encrypted !rx-verified "
          "!rx-invalid !rx-late !rx-bad-tag !rx-unknown-sci !replay-active !secured !cak-set"),
    PROFILE: ("add set remove", "*name #server-priority ?replay-protect #replay-window cipher ?icv-indicator"),
    ETHER: (provider.EDIT, "*+interfaces service ac-name host-uniq ac-mac-address profile " + OUTGOING + COMMON +
            " !mac-address !active-links !active-ac-mac !session-id !active-service-name !active-ac-name"),
    PPP: (provider.EDIT, SERIAL + OUTGOING + COMMON + " profile remote-address apn phone dial-command "
          "?accept-charges #info-channel !info-device !manufacturer !model"),
    IN: (provider.EDIT, SERIAL + COMMON + " profile #ring-count !authentication"),
}
SINGLE = {DISCOVERY}
SECRET_FIELDS = {MAC: {"cak"}, ETHER: {"password"}, PPP: {"password"}}
HINTS = {
    DISCOVERY: "Choose a dedicated, up, unnumbered Ethernet port. Send one PPPoE discovery request. "
               "Optional service, AC name and MAC filters narrow the offers. No authentication or session setup.",
    MAC: "MKA on a dedicated unaddressed port. Enter a 16 or 32 byte CAK and a 1–32 byte CKN as hex. Use the resulting MACsec device for traffic. Explicit PHY or MAC offload requires support in the NIC and driver.",
    PROFILE: "MKA key server priority 0–255. Lower wins. Choose gcm-aes-128 or gcm-aes-256. Enable replay protection to enforce the receive window. Disable assigned links before editing.",
    ETHER: "One dedicated Ethernet port per PPPoE client. Requires a private password. Start disabled and enable separately. Peer DNS is available to pppd only.",
    PPP: "Direct ttyUSB or ttyACM PPP by default. A cellular call requires null-modem=no, APN and explicit "
         "accept-charges=yes. One attempt per manual enable. Data and info channel numbers select tty suffixes "
         "on the same physical USB device. Info reads USB descriptors only.",
    IN: "Serial PPP server with MS-CHAPv2 and fixed subscriber addresses. Select a null modem or explicitly "
        "enable a modem to answer after the requested number of rings.",
}
COMMON_DEFAULT = {"disabled": True, "max-mtu": 1492, "max-mru": 1492, "keepalive-timeout": 15}
CLIENT_DEFAULT = {**COMMON_DEFAULT, "add-default-route": False, "use-peer-dns": False}
DEFAULTS = {
    MAC: {"disabled": True}, PROFILE: {"server-priority": 128},
    ETHER: dict(CLIENT_DEFAULT), PPP: {**CLIENT_DEFAULT, "baud-rate": 115200},
    IN: {**COMMON_DEFAULT, "baud-rate": 115200},
}
RUN = Path("/run/openros-lines")
SYS = Path("/sys/class/net")
OFFLOAD = {"off": 0, "phy": 1, "mac": 2}


def _dev(path, r):
    if path in (IN, PPP) and "data-channel" in r:
        return re.sub("[0-9]+$", str(r["data-channel"]), r["port"])
    return r[{MAC: "interface", ETHER: "interfaces", PPP: "port", IN: "port"}[path]]


def _usb(dev):
    node = (Path("/sys/class/tty") / dev / "device").resolve(strict=True)
    for root in (node, *node.parents):
        if (root / "idVendor").is_file() and (root / "idProduct").is_file():
            return root
    raise ValueError("Choose an attached USB serial device")


def _channel(row, key):
    dev = row["port"]
    if key not in row:
        return dev
    selected = re.sub("[0-9]+$", str(row[key]), dev)
    if _usb(selected) != _usb(dev):
        raise ValueError("Select a channel on the same physical USB modem")
    return selected


def _validate(tables):
    profiles = {row["name"] for row in tables[PROFILE]}
    for row in tables[PROFILE]:
        net.number(row["server-priority"], 0, 255)
        if row.get("cipher", "gcm-aes-128") not in ("gcm-aes-128", "gcm-aes-256"):
            raise ValueError("Choose gcm-aes-128 or gcm-aes-256")
        net.number(row.get("replay-window", 0), 0, 0xffffffff)
        if row.get("replay-window") and not row.get("replay-protect"):
            raise ValueError("Enable replay protection before setting a nonzero window")
    ports, ids = set(), set()
    for path in LINKS:
        if len(tables[path]) > 32:
            raise ValueError("Use at most 32 dedicated links of each type")
        for row in tables[path]:
            dev = _dev(path, row)
            if dev in ports or row[".id"] in ids:
                raise ValueError("A device or record ID is already assigned to a link")
            ports.add(dev)
            ids.add(row[".id"])
            if path in (MAC, ETHER):
                if dev in ("lo", "default", "all") or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", dev):
                    raise ValueError("Choose a dedicated Ethernet device")
            else:
                if not re.fullmatch(r"tty(?:USB|ACM)[0-9]{1,3}", row["port"]) or row["baud-rate"] not in (9600, 19200, 38400, 57600, 115200, 230400):
                    raise ValueError("Use ttyUSBn or ttyACMn and a supported baud rate")
                for key in ("data-channel", "info-channel"):
                    if key in row:
                        net.number(row[key], 0, 999)
                if row.get("remote-address"):
                    access._ip(row["remote-address"])
                if not row.get("null-modem", True):
                    modem.validate(row, path == IN)
                    if path == PPP and not row["disabled"] and not row.get("accept-charges"):
                        raise ValueError("Explicitly accept possible cellular data charges before enabling")
                elif any(row.get(k) for k in ("apn", "phone", "dial-command", "ring-count", "modem-init", "accept-charges")):
                    raise ValueError("Choose null-modem=no before setting modem options")
            if path == MAC:
                if "mtu" in row:
                    net.number(row["mtu"], 576, 9000)
                net.number(row.get("port", 1), 1, 65534)
                if row.get("hardware-offload", "off") not in OFFLOAD:
                    raise ValueError("Choose off, phy or mac for hardware offload")
                if (not re.fullmatch(r"(?:[0-9a-fA-F]{32}){1,2}", row["cak"])
                        or not re.fullmatch(r"(?:[0-9a-fA-F]{2}){1,32}", row["ckn"])
                        or row["profile"] not in profiles):
                    raise ValueError("Expected a MACsec profile, 16 or 32 byte hex CAK and 1–32 byte hex CKN")
                continue
            for key in ("max-mtu", "max-mru"):
                net.number(row[key], 576, 1492 if path == ETHER else 1500)
            net.number(row["keepalive-timeout"], 5, 300)
            ppp_options(row)
            if path == ETHER:
                if row.get("host-uniq") and not re.fullmatch(r"(?:[0-9A-Fa-f]{2}){1,32}", row["host-uniq"]):
                    raise ValueError("Host-Uniq accepts 1–32 hex octets")
                mac = row.get("ac-mac-address")
                if mac and (not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac)
                            or mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1):
                    raise ValueError("Use a unicast access concentrator MAC")
            if path != IN:
                access._label(row["user"])
                access._credential(row["password"], 12)
            if row.get("profile"):
                access._label(row["profile"])
            for key in ("service", "ac-name"):
                if row.get(key):
                    provider.label(row[key])


DB = provider.Database("lines", SCHEMAS, DEFAULTS, SINGLE, _validate, secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def owns(dev):
    if not DB.path.exists():
        return False
    tables = DB.load()
    return any(not r["disabled"] and _dev(path, r) == dev for path in LINKS for r in tables[path])


def _active(tables):
    result = {}
    profiles = {r["name"]: r for r in tables[PROFILE]}
    for path in LINKS:
        for r in tables[path]:
            if not r["disabled"]:
                result[r[".id"]] = (path, r, profiles.get(r.get("profile")) if path == MAC else None)
    return result


def _path(row, extension):
    return RUN / (row[".id"][1:] + "." + extension)


def _program(path):
    return "wpa_supplicant" if path == MAC else "pppd"


def _owner(path, row):
    try:
        marker = json.loads(storage._read(_path(row, "owner"), 1024))
        pid = marker["pid"]
        proc = Path("/proc") / str(pid)
        fd = os.pidfd_open(pid)
    except (FileNotFoundError, ProcessLookupError):
        return None
    try:
        if ((proc / "exe").resolve().name == _program(path) and proc.stat().st_uid == 0
                and (proc / "stat").read_text().rsplit(")", 1)[1].split()[19] == marker["birth"]
                and os.fsencode(_path(row, "conf")) in (proc / "cmdline").read_bytes().split(b"\0")):
            return fd
    except (FileNotFoundError, ProcessLookupError):
        pass
    except Exception:
        os.close(fd)
        raise
    os.close(fd)
    return None


def _stop(path, row, profile):
    fd = _owner(path, row)
    if fd is not None:
        try:
            try:
                signal.pidfd_send_signal(fd, signal.SIGTERM)
            except ProcessLookupError:
                pass
            if not select.select([fd], [], [], 6)[0]:
                raise ValueError("Timed out stopping the selected link")
        finally:
            os.close(fd)
    _path(row, "owner").unlink(missing_ok=True)
    _path(row, "conf").unlink(missing_ok=True)
    _path(row, "modem").unlink(missing_ok=True)
    _path(row, "speed").unlink(missing_ok=True)


def _ethernet(path, dev, row):
    import openros_pppoe
    import openros_fabric
    import openros_wifi_ports as ports
    cfg = net.load()
    try:
        wired = json.loads(storage._read(Path("/etc/openros/wifi.json"))).get("ports", {})
    except FileNotFoundError:
        wired = {}
    if (openros_pppoe.owns(dev) or openros_fabric.owns(dev) or any(r["interface"] == dev and not r["disabled"]
            for kind in (ports.SERVER, ports.CLIENT) for r in wired.get(kind, []))
            or dev in cfg["ports"] or dev in cfg["servers"] or cfg["dhcp"].get(dev)
            or dev in cfg["dhcp-clients"] or any(dev == n for n, _ in cfg["addresses"])
            or any((SYS / dev / p).exists() for p in ("bridge", "master", "phy80211", "tun_flags"))
            or (SYS / dev / "type").read_text().strip() != "1"):
        raise ValueError("Use a dedicated unaddressed Ethernet interface without other link services")
    current = json.loads(net.command("ip", "-j", "address", "show", "dev", dev))
    if (len(current) != 1 or "UP" not in current[0]["flags"]
            or any(a["scope"] != "link" for a in current[0].get("addr_info", []))
            or path == ETHER and current[0]["mtu"] < max(row["max-mtu"], row["max-mru"]) + 8):
        raise ValueError("Bring the port up without IP addresses and check its MTU")
    if any(item["interface"] == dev for item in access.clients()):
        raise ValueError("Remove the legacy manual PPPoE peer first")
    if path == MAC and _mac_link(dev):
        raise ValueError("An existing MACsec device uses this port")
    if path == MAC and row.get("mtu") and row["mtu"] + 32 > current[0]["mtu"]:
        raise ValueError("Reserve 32 bytes of parent MTU for MACsec overhead")


def _serial(dev):
    port = Path("/dev") / dev
    st = port.lstat()
    if not stat.S_ISCHR(st.st_mode):
        raise ValueError("Select a serial character device")
    for f in Path("/proc").glob("[0-9]*/fd/*"):
        try:
            if f.samefile(port):
                raise ValueError("Serial device already in use")
        except (OSError, RuntimeError):
            continue
    return str(port)


def _ppp(path, row):
    dev = _dev(path, row)
    lines = ["nodetach", "noipdefault", "hide-password", "persist", "maxfail 0", "holdoff 10",
             "lcp-echo-failure 3", f'lcp-echo-interval {row["keepalive-timeout"]}',
             f'mtu {row["max-mtu"]}', f'mru {row["max-mru"]}']
    if path == ETHER:
        root = Path("/usr/lib/pppd")
        plugin = next((p for p in ("pppoe.so", "rp-pppoe.so") if any(root.glob("*/" + p))), None)
        if not plugin:
            raise ValueError("Install a matching pppd PPPoE plugin")
        lines.extend(["plugin " + plugin, "nic-" + dev])
        for key, option in (("service", "pppoe-service"), ("ac-name", "pppoe-ac"),
                            ("ac-mac-address", "pppoe-mac"), ("host-uniq", "pppoe-host-uniq")):
            if row.get(key):
                lines.append(option + " " + row[key])
    else:
        lines.extend([_serial(_channel(row, "data-channel")), str(row["baud-rate"]), "lock", "nocrtscts"])
        if row.get("null-modem", True):
            lines.append("local")
        else:
            if path == PPP:
                lines.remove("persist")
                lines.remove("maxfail 0")
                lines += ["nopersist", "maxfail 1"]
            fields = ("modem-init", "apn", "phone", "dial-command", "ring-count")
            settings = {k: row[k] for k in fields if k in row}
            settings.update({"port": dev, "incoming": path == IN})
            net.atomic(_path(row, "modem"), json.dumps(settings))
            _path(row, "speed").unlink(missing_ok=True)
            lines += ["modem", f'connect "exec /usr/bin/python3 -I -B /usr/local/bin/openros_ppp_modem.py {row[".id"][1:]}"']
    if path == IN:
        with access._locked():
            tables = access._load()["tables"]
            if tables[access.AAA][0]["use-radius"] or not any(
                    not r["disabled"] and r["service"] in ("any", "ppp") for r in tables[access.SECRET]):
                raise ValueError("Configure local PPP subscriber addresses and credentials first")
            access._commit(access._ppp_files(tables))
        lines.extend(["auth", "require-mschap-v2", "refuse-eap", "refuse-pap", "nodefaultroute"])
    else:
        lines.extend(["noauth", f'user "{row["user"]}"', f'password "{row["password"]}"',
                      "defaultroute" if row["add-default-route"] else "nodefaultroute"])
        if row["use-peer-dns"]:
            lines.append("usepeerdns")
    return "\n".join(lines + ppp_options(row) + profile_lines(row, server=path == IN)) + "\n"


def _start(path, row, profile):
    dev = _dev(path, row)
    if path in (ETHER, MAC):
        _ethernet(path, dev, row)
    conf = _path(row, "conf")
    search = "/usr/sbin:/usr/bin:/sbin:/bin"
    program = shutil.which(_program(path), path=search)
    if not program:
        raise ValueError("Required link daemon missing")
    if path == MAC:
        offload = row.get("hardware-offload", "off")
        options = ""
        if offload != "off":
            options += f" macsec_offload={OFFLOAD[offload]}\n"
        if profile.get("cipher") == "gcm-aes-256":
            options += " macsec_csindex=1\n"
        if profile.get("icv-indicator"):
            options += " macsec_icv_indicator=1\n"
        body = ('ap_scan=0\neapol_version=3\nnetwork={\n key_mgmt=NONE\n eapol_flags=0\n macsec_policy=1\n'
                ' macsec_integ_only=0\n' + f' mka_priority={profile["server-priority"]}\n'
                f' macsec_port={row.get("port", 1)}\n{options}'
                f' macsec_replay_protect={int(profile.get("replay-protect", False))}\n'
                f' macsec_replay_window={profile.get("replay-window", 0)}\n'
                f' mka_cak={row["cak"]}\n mka_ckn={row["ckn"]}\n' + '}\n')
        argv = [program, "-D", "macsec_linux", "-i", dev, "-c", str(conf)]
    else:
        body = _ppp(path, row)
        argv = [program, "file", str(conf)]
        argv += ["ifname", "op" + row[".id"][1:].lower()]
        if path == IN:
            argv += ["name", "openros-ppp"]
    RUN.mkdir(mode=0o700, exist_ok=True)
    net.atomic(conf, body)
    child = None
    try:
        child = subprocess.Popen(argv, cwd=RUN, start_new_session=True, umask=0o077,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 env={"PATH": search, "LC_ALL": "C"})
        birth = Path(f"/proc/{child.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        net.atomic(_path(row, "owner"), json.dumps({"pid": child.pid, "birth": birth}))
        try:
            child.wait(timeout=.4)
        except subprocess.TimeoutExpired:
            if path == MAC and (row.get("mtu") or offload != "off"):
                for _ in range(40):
                    name = _mac_link(dev)
                    if name:
                        if offload != "off" and _mac_state(name).get("actual-hardware-offload") != offload:
                            time.sleep(.1)
                            continue
                        if row.get("mtu"):
                            net.command("ip", "link", "set", "dev", net.name(name), "mtu", row["mtu"])
                        break
                    time.sleep(.1)
                else:
                    raise ValueError("MACsec device or requested offload did not become available")
            return
        raise ValueError("Link daemon exited during startup")
    except Exception:
        if child and child.poll() is None:
            child.terminate()
            child.wait(timeout=5)
        conf.unlink(missing_ok=True)
        _path(row, "owner").unlink(missing_ok=True)
        raise


def _mac_link(dev):
    links = json.loads(net.command("ip", "-j", "-d", "link", "show", "type", "macsec") or "[]")
    return next((r["ifname"] for r in links if r.get("link") == dev), "")


def _mac_state(dev):
    # Select counters explicitly. Never pass raw association data or key
    # identifiers into management responses.
    rows = json.loads(net.command("ip", "-j", "-s", "macsec", "show", net.name(dev)))
    info = next((r for r in rows if r.get("ifname") == dev), None)
    if not info:
        return {}
    state = {}
    for field, key in (("offload", "actual-hardware-offload"), ("sci", "sci"),
                       ("cipher_suite", "cipher-suite"), ("replay", "replay-active"),
                       ("OutPktsEncrypted", "tx-encrypted"), ("InPktsBadTag", "rx-bad-tag"),
                       ("InPktsUnknownSCI", "rx-unknown-sci")):
        if field in info:
            state[key] = info[field]
    tx = next((sa for sa in info.get("sa_list", []) if sa.get("active") is True
               and sa.get("an") == info.get("encoding_sa")), None)
    if tx:
        state["tx-association"] = tx["an"]
        if "pn" in tx:
            state["tx-packet-number"] = tx["pn"]
    peers = info.get("rx_sc", [])
    state["active-peers"] = sum(1 for p in peers if p.get("active") is True
                                and any(sa.get("active") is True for sa in p.get("sa_list", [])))
    for field, key in (("InPktsOK", "rx-verified"), ("InPktsInvalid", "rx-invalid"), ("InPktsLate", "rx-late")):
        if peers and all(isinstance(p.get(field), int) for p in peers):
            state[key] = sum(p[field] for p in peers)
    state["secured"] = (tx is not None and bool(state["active-peers"]) and info.get("encrypt") is True
                        and info.get("protect") is True and info.get("validate") == "strict")
    return state


def _public(path, row):
    result = DB.public(path, row)
    if path == PROFILE:
        result.setdefault("cipher", "gcm-aes-128")
        return result
    if path == MAC:
        result.setdefault("hardware-offload", "off")
        result.setdefault("port", 1)
        result["cak-set"] = bool(row.get("cak"))
    dev = _dev(path, row)
    fd = _owner(path, row)
    running = fd is not None
    if running:
        os.close(fd)
    if path in (MAC, ETHER):
        try:
            result["mac-address"] = (SYS / dev / "address").read_text().strip()
        except OSError:
            pass
    else:
        result.setdefault("null-modem", True)
        result["data-device"] = dev
        if running and result["null-modem"]:
            result["connect-speed"] = row["baud-rate"]
        elif running:
            try:
                result["connect-speed"] = int(storage._read(_path(row, "speed"), 16))
            except (OSError, ValueError):
                pass
        if path == PPP:
            try:
                info = _channel(row, "info-channel")
                root = _usb(info)
                result["info-device"] = info
                for attr, label in (("manufacturer", "manufacturer"), ("product", "model")):
                    value = (root / attr).read_text(errors="replace").strip()[:128]
                    if value.isprintable():
                        result[label] = value
            except (OSError, ValueError):
                pass
    if path in (ETHER, PPP):
        result["password-set"] = True
    if path == IN:
        result["authentication"] = "mschap2"
    actual = ""
    if running and path == MAC:
        actual = _mac_link(dev)
        if actual:
            try:
                result["actual-mtu"] = int((SYS / actual / "mtu").read_text())
                result.update(_mac_state(actual))
            except (OSError, ValueError, subprocess.TimeoutExpired):
                pass
    elif running:
        label = "op" + row[".id"][1:].lower()
        if (SYS / label).exists():
            actual = label
    if path == ETHER:
        result["active-links"] = 0
        if actual:
            try:
                for line in Path("/proc/net/pppoe").read_text().splitlines()[1:]:
                    pieces = line.split()
                    if len(pieces) == 3 and pieces[2] == dev and int(pieces[0], 16):
                        result["active-links"] += 1
                        result.update({"active-ac-mac": pieces[1], "session-id": int(pieces[0], 16)})
                        # Names are known only when the pppd plugin was
                        # configured to require exact matches at discovery.
                        if row.get("service"):
                            result["active-service-name"] = row["service"]
                        if row.get("ac-name"):
                            result["active-ac-name"] = row["ac-name"]
            except (OSError, ValueError):
                pass
    if actual:
        for counter in ("rx", "tx"):
            try:
                result[counter + "-bytes"] = int((SYS / actual / "statistics" / (counter + "_bytes")).read_text())
            except (OSError, ValueError):
                pass
    result.update({"running": running, "actual-interface": actual,
                   "status": "disabled" if row["disabled"] else "daemon running" if running else "stopped"})
    if path == MAC and running:
        result["status"] = ("secured" if result.get("secured") else "waiting for secure associations"
                            if "secured" in result or not actual else "association state unavailable")
    elif path in (PPP, IN) and not row.get("null-modem", True) and not row["disabled"]:
        result["status"] = ("connected" if actual else "waiting for call" if running and path == IN
                            else "dialing" if running else "manual activation required")
    return result


LAST_OFFER = Path("/run/openros-pppoe-offers.json")


def _last_offers():
    try:
        return json.loads(storage._read(LAST_OFFER, 65536))
    except FileNotFoundError:
        return {".id": "*1", "status": "idle"}


def _offers(argv):
    # The packaged PPP discovery helper issues PADI and stops at PADO.
    # Bound both time and reply bytes, even on a noisy provider segment.
    data = bytearray()
    deadline = time.monotonic() + 4
    with subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, start_new_session=True,
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}) as proc:
        try:
            while True:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([proc.stdout], [], [], left)[0]:
                    raise ValueError("PPPoE discovery timed out")
                piece = os.read(proc.stdout.fileno(), 4096)
                if not piece:
                    break
                data.extend(piece)
                if len(data) > 65536:
                    raise ValueError("Too many PPPoE offers on this port")
            code = proc.wait(timeout=1)
            if code and (code != 1 or data):
                raise ValueError("PPPoE discovery failed")
        finally:
            if proc.poll() is None:
                proc.kill()
    # Do not retain cookies, relay tags or untrusted diagnostic strings.
    name, services = "", []
    for line in data.decode("utf-8", errors="replace").splitlines():
        tag, sep, value = line.strip().partition(":")
        value = value.strip()
        if not sep or not value.isprintable() or len(value.encode()) > 128:
            continue
        if tag == "Access-Concentrator":
            name = value
        elif tag == "Service-Name":
            services.append(value)
        elif tag == "AC-Ethernet-Address":
            if (name and re.fullmatch(r"(?i)(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", value)
                    and not int(value[:2], 16) & 1 and value != "00:00:00:00:00:00"):
                for service in services or [""]:
                    yield {"ac-name": name, "mac-address": value.upper(), "service": service}
            name, services = "", []


def _discover(attrs):
    args = dict(attrs)
    if args.pop(".id", "*1") != "*1" or args.keys() - {"interface", "ac-name", "service", "mac-address"}:
        raise ValueError("Specify a single Ethernet port and optional offer filters")
    dev = net.name(args.get("interface"))
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", dev) or dev == "lo":
        raise ValueError("Choose a single dedicated Ethernet port")
    helper = shutil.which("pppoe-discovery", path="/usr/sbin:/usr/bin:/sbin:/bin")
    if not helper:
        raise ValueError("Install the PPP discovery helper")
    argv = [helper, "-I", dev, "-U", "-a", "1", "-t", "2"]
    for key, option in (("service", "-S"), ("ac-name", "-C")):
        if args.get(key):
            if len(args[key].encode()) > 128 or not args[key].isprintable():
                raise ValueError("Use a short printable PPPoE name")
            argv.extend([option, args[key]])
    if args.get("mac-address"):
        args["mac-address"] = args["mac-address"].upper()
        if not re.fullmatch(r"(?:[0-9A-F]{2}:){5}[0-9A-F]{2}", args["mac-address"]):
            raise ValueError("Choose an access concentrator MAC address")
    with provider.locked("network"), provider.locked(DB.name, wait=False):
        if time.monotonic() - _last_offers().get("_start", -20) < 10:
            raise ValueError("Wait ten seconds between PPPoE discovery requests")
        if owns(dev) or _mac_link(dev):
            raise ValueError("Disable existing PPP or MACsec service on this interface first")
        _ethernet(ETHER, dev, {"max-mtu": 1492, "max-mru": 1492})
        state = {".id": "*1", **args, "time": int(time.time()), "_start": time.monotonic(), "status": "incomplete"}
        storage._write(LAST_OFFER, json.dumps(state).encode())
        results = []
        for offer in _offers(argv):
            if offer in results or any(args.get(k) and args[k] != v for k, v in offer.items()):
                continue
            results.append(offer)
            if len(results) >= 32:
                break
        output = "\n".join(f"{r['mac-address']}   {r['ac-name']}   {r['service'] or '(default)'}" for r in results)
        state.update({"status": "offers" if results else "no matching offer", "count": len(results),
                      "output": output or "No matching offer"})
        storage._write(LAST_OFFER, json.dumps(state).encode())
        state.pop("_start")
        return {**state, "offers": results}


def read(path):
    if path == DISCOVERY:
        return [{k: v for k, v in _last_offers().items() if not k.startswith("_")}]
    with provider.locked(DB.name):
        rows = [_public(path, row) for row in DB.load()[path]]
    if path == ETHER:
        for item in access.clients():
            key = hashlib.sha256(item["interface"].encode()).hexdigest()[:8].upper()
            rows.append({".id": "*" + key, "user": item["user"], "interfaces": item["interface"],
                         "status": "manual CLI peer", "disabled": True, "password-set": True})
    return rows


def _apply(tables, old):
    accounts = access._load()["tables"]
    for path in (IN, PPP, ETHER):
        for row in tables[path]:
            profile_lines(row, server=path == IN, tables=accounts)
    before, after = _active(old), _active(tables)
    if any(before[key] != after[key] for key in before.keys() & after.keys()):
        raise ValueError("Disable the affected link before editing it or its profile")
    for key in before.keys() - after.keys():
        _stop(*before[key])
    for key in after.keys() - before.keys():
        _start(*after[key])


def change(path, verb, attrs):
    if path == DISCOVERY:
        if verb != "set":
            raise ValueError("Start a PPPoE discovery with set")
        return _discover(attrs)
    if verb == "add" and attrs.get("disabled", True) is not True:
        raise ValueError("Create a disabled link before activation")
    if verb == "set" and set(attrs) & {"port", "interfaces", "interface"}:
        raise ValueError("Create a separate link to change the physical port")
    with provider.locked("network"):
        return DB.change(path, verb, attrs, apply=_apply)


def boot():
    failures = 0
    with provider.locked("network"), provider.locked(DB.name):
        for args in _active(DB.load()).values():
            if args[0] in (IN, PPP) and not args[1].get("null-modem", True):
                continue
            try:
                _start(*args)
            except (OSError, ValueError, subprocess.SubprocessError):
                failures += 1
    if failures:
        raise ValueError("One or more dedicated links failed to start")
