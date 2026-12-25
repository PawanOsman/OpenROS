# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""PPPoE clients, direct serial PPP links, and pre-shared MACsec MKA on dedicated ports."""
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
import openros_names as names
import openros_network as net
import openros_ppp_dns as peer_dns
import openros_provider as provider
import openros_storage as storage
import openros_ppp_modem as modem
from openros_ppp_options import credential, keepalive, options as ppp_options, profile_lines, quoted

MAC = "interface/macsec"
PROFILE = MAC + "/profile"
ETHER = "interface/pppoe-client"
PPP = "interface/ppp-client"
IN = "interface/ppp-server"
DISCOVERY = "ppp/pppoe-scan"
LINKS = (MAC, ETHER, PPP, IN)
COMMON = "#max-mtu #max-mru #mrru #keepalive-timeout ?disabled comment !running !status !actual-interface !rx-bytes !tx-bytes"
OUTGOING = "*user *password ?add-default-route #default-route-distance ?use-peer-dns allow ?dial-on-demand !password-set "
SERIAL = "*+port name #baud-rate #data-channel !data-device ?null-modem modem-init !connect-speed "
SCHEMAS = {
    DISCOVERY: ("set", "interface service ac-name mac-address !time !status !count !~output"),
    MAC: (provider.EDIT, "*+interface *cak *ckn *profile ?disabled comment !mac-address !running !status !actual-interface "
          "#mtu !actual-mtu #port hardware-offload !actual-hardware-offload !rx-bytes !tx-bytes "
          "!cipher-suite !sci !active-peers !tx-association !tx-packet-number !tx-encrypted !rx-verified "
          "!rx-invalid !rx-late !rx-bad-tag !rx-unknown-sci !replay-active !secured !cak-set"),
    PROFILE: ("add set remove", "*name #server-priority ?replay-protect #replay-window cipher ?icv-indicator"),
    ETHER: (provider.EDIT, "*+interfaces name service ac-name host-uniq ac-mac-address profile " + OUTGOING + COMMON +
            " !mac-address !active-links !active-ac-mac !session-id !active-service-name !active-ac-name"),
    PPP: (provider.EDIT, SERIAL + OUTGOING + COMMON + " profile remote-address apn phone dial-command "
          "?accept-charges #info-channel !info-device !manufacturer !model"),
    IN: (provider.EDIT, SERIAL + COMMON + " profile #ring-count !authentication"),
}
SINGLE = {DISCOVERY}
SECRET_FIELDS = {MAC: {"cak"}, ETHER: {"password"}, PPP: {"password"}}
HINTS = {
    DISCOVERY: "Choose an Ethernet interface. Send one PPPoE discovery request. "
               "Optional service, AC name and MAC filters narrow the offers. No authentication or session setup.",
    MAC: "MKA on a dedicated unaddressed port. Enter a 16 or 32 byte CAK and a 1–32 byte CKN as hex. Use the resulting MACsec device for traffic. Explicit PHY or MAC offload requires support in the NIC and driver.",
    PROFILE: "MKA key server priority 0–255. Lower wins. Choose gcm-aes-128 or gcm-aes-256. Enable replay protection to enforce the receive window. Disable assigned links before editing.",
    ETHER: "Calls a PPPoE server through an Ethernet interface or a bridge, which keeps its addresses and other services. Several "
           "clients can use the same one. Start disabled and enable separately. "
           "The interface is called op and the entry ID unless you give it a name.",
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
    ETHER: {**CLIENT_DEFAULT, "keepalive-timeout": 10}, PPP: {**CLIENT_DEFAULT, "keepalive-timeout": 30, "baud-rate": 115200},
    IN: {**COMMON_DEFAULT, "baud-rate": 115200},
}
RUN = Path("/run/openros-lines")
SYS = Path("/sys/class/net")
# The record of a PPPoE client starts again at this size while it has no connection.
RECORD = 32768
REDIAL = 10
ERRORS = (OSError, ValueError, subprocess.SubprocessError)
OFFLOAD = {"off": 0, "phy": 1, "mac": 2}


def _dev(path, r):
    if path in (IN, PPP) and "data-channel" in r:
        return re.sub("[0-9]+$", str(r["data-channel"]), r["port"])
    return r[{MAC: "interface", ETHER: "interfaces", PPP: "port", IN: "port"}[path]]


def _ifname(row):
    return row.get("name") or "op" + row[".id"][1:].lower()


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
    ports, shared, ids, taken = set(), set(), set(), set()
    for path in LINKS:
        if len(tables[path]) > 32:
            raise ValueError("Use at most 32 dedicated links of each type")
        for row in tables[path]:
            if path != MAC:
                name = net.name(_ifname(row))
                if name in taken or name in ("lo", "all", "default") or ":" in name:
                    raise ValueError("Give each PPP link an interface name of its own")
                taken.add(name)
            dev = _dev(path, row)
            if dev in ports or path != ETHER and dev in shared or row[".id"] in ids:
                raise ValueError("A device or record ID is already assigned to a link")
            (shared if path == ETHER else ports).add(dev)
            ids.add(row[".id"])
            if path in (MAC, ETHER):
                if dev in ("lo", "default", "all") or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", dev):
                    raise ValueError("Choose an Ethernet interface")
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
            keepalive(row)
            ppp_options(row)
            if path == ETHER:
                if row.get("host-uniq") and not re.fullmatch(r"(?:[0-9A-Fa-f]{2}){1,32}", row["host-uniq"]):
                    raise ValueError("Host-Uniq accepts 1–32 hex octets")
                mac = row.get("ac-mac-address")
                if mac and (not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", mac)
                            or mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1):
                    raise ValueError("Use a unicast access concentrator MAC")
            if path != IN:
                credential(row["user"], "user name")
                credential(row["password"], "password")
            if row.get("profile"):
                access._label(row["profile"], profile=True)
            for key in ("service", "ac-name"):
                if row.get(key):
                    provider.label(row[key])


DB = provider.Database("lines", SCHEMAS, DEFAULTS, SINGLE, _validate, secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def owns(dev):
    """Whether a link has this device for itself. PPPoE clients share theirs."""
    return _on(dev, (MAC, PPP, IN))


def calls(dev):
    """Whether a PPPoE client calls through this interface."""
    return _on(dev, (ETHER,))


def _on(dev, paths):
    if not DB.path.exists():
        return False
    tables = DB.load()
    return any(not r["disabled"] and _dev(path, r) == dev for path in paths for r in tables[path])


def _active(tables):
    result = {}
    profiles = {r["name"]: r for r in tables[PROFILE]}
    for path in LINKS:
        for r in tables[path]:
            if not r["disabled"]:
                result[r[".id"]] = (path, r, profiles.get(r.get("profile")) if path == MAC else None)
    return result


def answering(owner):
    """The entry of a serial PPP server that a pppd of access.pppd_owner() works for, or None."""
    tokens = storage._read(Path("/proc") / str(owner[1]) / "cmdline", 16384).split(b"\0")
    return next((row for row in DB.load()[IN] if os.fsencode(_path(row, "conf")) in tokens), None)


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
    for extension in ("owner", "conf", "modem", "speed", "log"):
        _path(row, extension).unlink(missing_ok=True)


def _ethernet(dev, row):
    """MACsec takes all packets of its port, so nothing else can use it."""
    import openros_pppoe
    import openros_fabric
    import openros_wifi_ports as ports
    cfg = net.load()
    try:
        wired = json.loads(storage._read(net.STATE.with_name("wifi.json"))).get("ports", {})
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
            or any(item["interface"] == dev for item in access.clients())):
        raise ValueError("Bring the port up without IP addresses and remove its PPPoE peers")
    if _mac_link(dev):
        raise ValueError("An existing MACsec device uses this port")
    if row.get("mtu") and row["mtu"] + 32 > current[0]["mtu"]:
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


def _ppp(path, row, room=None):
    dev = _dev(path, row)
    lines = ["nodetach", "noipdefault", "hide-password", "persist", "maxfail 0", "holdoff 10",
             "lcp-echo-failure 3", f'lcp-echo-interval {row["keepalive-timeout"]}',
             *(f'{word} {min(row["max-" + word], room or row["max-" + word])}' for word in ("mtu", "mru"))]
    if path == ETHER:
        root = Path("/usr/lib/pppd")
        plugin = next((p for p in ("pppoe.so", "rp-pppoe.so") if any(root.glob("*/" + p))), None)
        if not plugin:
            raise ValueError("Install a matching pppd PPPoE plugin")
        # What the discovery finds is told in the record only.
        lines.extend(["plugin " + plugin, "nic-" + dev, "pppoe-verbose 1", f"logfile {_path(row, 'log')}"])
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
                    not r["disabled"] and access.told(r) in ("any", "ppp") for r in tables[access.SECRET]):
                raise ValueError("Configure local PPP subscriber addresses and credentials first")
            access._commit(access._ppp_files(tables))
        lines.extend(["auth", "require-mschap-v2", "refuse-eap", "refuse-pap", "nodefaultroute"])
    else:
        lines.extend(["noauth", "user " + quoted(row["user"]), "password " + quoted(row["password"]),
                      "defaultroute" if row["add-default-route"] else "nodefaultroute"])
        if row["use-peer-dns"]:
            lines.extend(peer_dns.options())
    return "\n".join(lines + ppp_options(row) + profile_lines(row, server=path == IN)) + "\n"


def _start(path, row, profile):
    dev = _dev(path, row)
    room = None
    if path == MAC:
        _ethernet(dev, row)
    elif path == ETHER:
        import openros_pppoe
        room = openros_pppoe.room(dev)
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
        body = _ppp(path, row, room)
        argv = [program, "file", str(conf)]
        # pppd picks another name by itself when this one is taken.
        _free(_ifname(row))
        argv += ["ifname", _ifname(row)]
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
    if path != MAC:
        result["name"] = _ifname(row)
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
        label = _ifname(row)
        if (SYS / label).exists():
            actual = label
    if path == ETHER:
        found = _recorded(row) if running else {}
        result["active-links"] = int(bool(actual and "session-id" in found))
        if result["active-links"]:
            result.update({key: value for key, value in found.items() if key != "trouble"})
            if row.get("service"):
                result["active-service-name"] = row["service"]
    if actual:
        for counter in ("rx", "tx"):
            try:
                result[counter + "-bytes"] = int((SYS / actual / "statistics" / (counter + "_bytes")).read_text())
            except (OSError, ValueError):
                pass
    result.update({"running": running, "actual-interface": actual,
                   "status": "disabled" if row["disabled"] else "daemon running" if running else "stopped"})
    if path == ETHER and not row["disabled"] and not actual:
        result["status"] = (names.why(None, 0, _item(row)) or "stopped") if not running else found.get("trouble") or "dialing"
    if path == MAC and running:
        result["status"] = ("secured" if result.get("secured") else "waiting for secure associations"
                            if "secured" in result or not actual else "association state unavailable")
    elif path in (PPP, IN) and not row.get("null-modem", True) and not row["disabled"]:
        result["status"] = ("connected" if actual else "waiting for call" if running and path == IN
                            else "dialing" if running else "manual activation required")
    return result


def _item(row):
    """The name that openros_names keeps the trouble of a client by."""
    return "pppoe " + _ifname(row)


# What pppd says about a call that fails, and what it means.
TROUBLE = (("waiting for PADO", "no PPPoE server answers"), ("waiting for PADS", "the PPPoE server gives no session"),
           ("authentication failed", "the server refuses the user name or the password"),
           ("No CHAP secret found", "the server asks for a login that this client does not allow"),
           ("LCP: timeout", "the other end does not answer"))


def _recorded(row):
    """What the last call of a PPPoE client found: the server and the session, or what kept it from one."""
    try:
        text = storage._read(_path(row, "log"), 1 << 20).decode("utf-8", "replace")
    except (OSError, ValueError):
        return {}
    found = {}
    for line in text.splitlines():
        for mark, key in (("Access-Concentrator: ", "active-ac-name"), ("Service-Name: ", "active-service-name")):
            if line.startswith(mark):
                value = line[len(mark):]
                if "session-id" in found or "trouble" in found:
                    found = {}
                if value.isprintable():
                    found.setdefault(key, value[:128])
        match = re.fullmatch(r"PPP session is (\d+)", line)
        if match:
            found.pop("trouble", None)
            found["session-id"] = int(match[1])
        match = re.fullmatch(r"Connected to ((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}) via interface \S+", line)
        if match:
            found["active-ac-mac"] = match[1].upper()
        trouble = next((meaning for sign, meaning in TROUBLE if sign in line), None)
        if trouble:
            found = {"trouble": trouble}
    return found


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
        raise ValueError("Choose a single Ethernet interface")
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
        import openros_pppoe
        openros_pppoe.room(dev)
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


def _begin(args):
    """Start a link. A PPPoE client that cannot call now says why and tries again."""
    if args[0] != ETHER:
        _start(*args)
        return
    try:
        _start(*args)
        names.tell(_item(args[1]))
    except ERRORS as exc:
        names.failed(_item(args[1]), exc)


def _outdated(row):
    """Whether a PPPoE client that is not connected calls with a profile that has changed since."""
    if (SYS / _ifname(row)).exists():
        return False
    try:
        import openros_pppoe
        return storage._read(_path(row, "conf")).decode() != _ppp(ETHER, row, openros_pppoe.room(_dev(ETHER, row)))
    except ERRORS:
        return False


def called():
    """These links look nobody up."""
    return []


def follow():
    """Start each PPPoE client again whose program ended."""
    if not DB.path.exists():
        return

    def ended(rows):
        found = []
        for args in rows.values():
            fd = _owner(*args[:2]) if args[0] == ETHER else None
            if fd is not None:
                os.close(fd)
                record = _path(args[1], "log")
                if record.exists() and record.stat().st_size > RECORD and not (SYS / _ifname(args[1])).exists():
                    os.truncate(record, 0)
                if not _outdated(args[1]):
                    continue
            if args[0] == ETHER:
                found.append(args)
        return found
    if not ended(_active(DB.load())):
        return
    from openros_safemode import consistent
    with consistent(), provider.locked("network"), provider.locked(DB.name):
        for args in ended(_active(DB.load())):
            _stop(*args)
            _begin(args)


def _same(one, other):
    """A PPPoE client goes on when only its comment changes."""
    return one == other or one[0] == ETHER and ({k: v for k, v in one[1].items() if k != "comment"}
                                                == {k: v for k, v in other[1].items() if k != "comment"})


def _apply(tables, old):
    accounts = access._load()["tables"]
    for path in (IN, PPP, ETHER):
        for row in tables[path]:
            profile_lines(row, server=path == IN, tables=accounts)
    before, after = _active(old), _active(tables)
    changed = {key for key in before.keys() & after.keys() if not _same(before[key], after[key])}
    if any(after[key][0] != ETHER for key in changed):
        raise ValueError("Disable the affected link before editing it or its profile")
    for key in before.keys() - after.keys() | changed:
        _stop(*before[key])
        if before[key][0] == ETHER:
            names.tell(_item(before[key][1]))
    for key in after.keys() - before.keys() | changed:
        _begin(after[key])


def _free(name):
    if (SYS / name).exists() or name in net.load()["links"]:
        raise ValueError(f"failure: already have interface with name {name}")
    net.unlisted(name)


def _named(name):
    """Refuse to rename an interface while another setting names it, as net.rename_link does."""
    from openros_firewall import _load as firewall_state
    from openros_sections import _load as section_state
    net.check_features({name})
    config = net.load()
    net.check_clients(config, {name})
    if (any(name in config.get(table, {}) for table in ("servers", "dhcp-alerts", "settings", "dhcp-clients", "queues", "ports"))
            or any(queue.get("target") == name for queue in config["queues"].values())
            or any(link.get("link") == name for link in config["links"].values())
            or any(name == dev for table in ("addresses", "addresses-off") for dev, _ in config.get(table, ()))
            or any(row.get("interface") == name for row in config["routes"])
            or any(name in (rule.get("in-interface"), rule.get("out-interface")) for rule in firewall_state()["rules"])
            or any(row["interface"] == name for row in section_state()["tables"].get("interface/list/member", ()))):
        raise ValueError(f"Remove the settings that name the interface {name} before renaming it")


def _rename(tables, previous, row):
    old = next((r for rows in previous.values() for r in rows if r[".id"] == row[".id"]), None)
    if old is not None and _ifname(old) == _ifname(row) or old is None and "name" not in row:
        return
    _free(net.name(_ifname(row)))
    if old is not None:
        _named(_ifname(old))


def change(path, verb, attrs):
    if path == DISCOVERY:
        if verb != "set":
            raise ValueError("Start a PPPoE discovery with set")
        return _discover(attrs)
    if verb == "add" and attrs.get("disabled", True) is not True:
        raise ValueError("Create a disabled link before activation")
    if path == MAC and verb == "set" and "interface" in attrs:
        raise ValueError("Create a separate link to change its Ethernet interface")
    with provider.locked("network"):
        return DB.change(path, verb, attrs, apply=_apply,
                         linked=_rename if path in (ETHER, PPP, IN) and "name" in attrs else None)


def boot():
    failures = 0
    with provider.locked("network"), provider.locked(DB.name):
        for args in _active(DB.load()).values():
            if args[0] in (IN, PPP) and not args[1].get("null-modem", True):
                continue
            try:
                _begin(args)
            except ERRORS:
                failures += 1
    if failures:
        raise ValueError("One or more dedicated links failed to start")
