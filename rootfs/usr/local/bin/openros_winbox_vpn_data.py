# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Rows, changes and commands behind the PPP windows.

A PPP link on OpenROS starts disabled, and a running one takes no edits. A WinBox client expects to add a
link and have it start, and to edit one while it runs. saver() does those steps for it.
"""
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import threading
import time

from openros_names import current as placed

ALL_METHODS = "mschap2,mschap1,chap,pap"
SYS = Path("/sys/class/net")
# Interface type numbers of the shared interface table: menu and what the client calls the type.
LINKS = {
    10: ("interface/pptp-server", "pptp-in"), 11: ("interface/pptp-client", "pptp-out"),
    16: ("interface/pppoe-server", "pppoe-in"), 18: ("interface/pppoe-client", "pppoe-out"),
    19: ("interface/ppp-server", "ppp-in"), 20: ("interface/ppp-client", "ppp-out"),
    33: ("interface/l2tp-server", "l2tp-in"), 34: ("interface/l2tp-client", "l2tp-out"),
    44: ("interface/ovpn-client", "ovpn-out"), 45: ("interface/ovpn-server", "ovpn-in"),
    51: ("interface/sstp-server", "sstp-in"), 52: ("interface/sstp-client", "sstp-out"),
    73: ("interface/l2tp-ether", "l2tp-ether"),
}
SERVICES = {"pppoe": 16, "pptp": 10, "l2tp": 33, "sstp": 51}


def call(menu, verb="print", attrs=None):
    from openros_management import execute
    # The WinBox server takes commands in encrypted, authenticated frames only.
    done = execute(f"{menu}/{verb}", attrs or {}, encrypted=True)
    return done[0] if verb == "print" else done[1]


def on(value):
    return str(value).lower() in ("true", "yes", "1", "on")


def ref(row):
    return row.get("_ref") or row[".id"]


# ---- devices ----
_devices, _guard = (0.0, {}), threading.Lock()


def devices():
    """Kernel interfaces with their addresses. One read serves all tabs of a request."""
    global _devices
    import openros_network as net
    with _guard:
        if time.monotonic() - _devices[0] > 1:
            found = json.loads(net.command("ip", "-j", "-s", "address", "show"))
            _devices = time.monotonic(), {link["ifname"]: link for link in found}
        return _devices[1]


def fixed(menu, ident):
    """The .id of a link's row. The kernel gives a link another index at every connection, and none in between.
    These numbers stay, and they are above all indexes."""
    return "*%X" % (0x40000000 | int.from_bytes(hashlib.sha256(f"{menu} {ident}".encode()).digest()[:4], "big") & 0x3FFFFFFF)


_entries = (0.0, {}, {}, {})


def entries():
    """({name: number}, {kernel device: name}) of all links, connected or not. A device is listed where its name
    is not the name of the entry."""
    global _entries
    if time.monotonic() - _entries[0] > 1:
        numbers, aliases, notes = {}, {}, {}
        for number in LINKS:
            try:
                rows = links(number)()
            except Exception:
                # Every window that names an interface asks here. One broken menu must not take them all down.
                continue
            for row in rows:
                numbers[row["name"]] = int(row[".id"][1:], 16)
                notes[row["name"]] = row.get("comment") or ""
                if row["actual-interface"] not in ("", row["name"]):
                    aliases[row["actual-interface"]] = row["name"]
        with contextlib.suppress(Exception):
            for menu, row in _wires():
                numbers[row["name"]] = int(fixed(menu, row[".id"])[1:], 16)
                notes[row["name"]] = row.get("comment") or ""
        _entries = time.monotonic(), numbers, aliases, notes
    return _entries[1:3]


def remarks():
    """{name: comment} of the same links."""
    entries()
    return _entries[3]


def links(number):
    """Entries of one PPP menu as rows of the interface table."""
    menu, kind = LINKS[number]

    def rows():
        return [{**_link(row, kind), ".id": fixed(menu, row[".id"]), "_ref": row[".id"]}
                for row in call(menu) if row.get("status") != "manual CLI peer"]
    return rows


def _wires():
    """The configured pseudowires. The kernel has a device for one only while labels are agreed."""
    import openros_mpls as mpls
    import openros_mpls_vpls as vpls
    static = mpls.DB.load()[mpls.pw.PATH] if mpls.DB.path.exists() else ()
    return [*((vpls.PATH, row) for row in vpls._configured()), *((mpls.pw.PATH, row) for row in static)]


def wires():
    """Pseudowires as rows of the interface table: signaled by LDP, with fixed labels, and signaled by BGP."""
    result = []
    for menu in ("interface/vpls/ldp", "interface/vpls"):
        for row in call(menu):
            ident = row[".id"]
            result.append({**_link(row, "vpls"), ".id": ident if on(row.get("dynamic")) else fixed(menu, ident),
                           "_ref": ident, "_from_menu": menu})
    return result


def _link(row, kind):
    device = row.get("actual-interface") or (row.get("name") if row.get("running") else "")
    link = devices().get(device, {}) if device else {}
    server = kind.endswith("-in")
    result = {**row, "name": row.get("name") or f"<{kind.removesuffix('-in')}-{row.get('user', '')}>",
              "actual-interface": device if link else "", "type": kind,
              "running": on(row.get("connected")) if "connected" in row else bool(link) and "UP" in link.get("flags", ()),
              "dynamic": on(row.get("dynamic", False)), "disabled": on(row.get("disabled", False)),
              "link-status": row.get("status", ""), "link-user": row.get("user", "") if server else "",
              "link-uptime": row.get("uptime") or _since(row.get("connected-since")), "link-caller": row.get("caller-id") or _caller(row.get("real-address"))}
    if result["link-status"] in ("daemon running", "interface present", "tunnel present"):
        result["link-status"] = "connected" if result["running"] else "dialing"
    if link:
        result["actual-mtu"] = link.get("mtu")
        with contextlib.suppress(OSError):
            # pppd writes this file when the link comes up.
            result.setdefault("link-uptime", None)
            result["link-uptime"] = (result["link-uptime"]
                                     or max(0, int(time.time() - Path(f"/run/{device}.pid").stat().st_mtime)))
        counters = link.get("stats64", {})
        for way in ("rx", "tx"):
            for ours, theirs in (("byte", "bytes"), ("packet", "packets"), ("error", "errors"), ("drop", "dropped")):
                if theirs in counters.get(way, {}):
                    result[f"{way}-{ours}"] = counters[way][theirs]
        for addr in link.get("addr_info", ()):
            if addr["family"] == "inet":
                result.setdefault("link-local", addr["local"])
                if addr.get("address"):
                    result.setdefault("link-remote", addr["address"])
            elif addr.get("scope") == "link":
                result.setdefault("link-local6", addr["local"])
                if addr.get("address"):
                    result.setdefault("link-remote6", addr["address"])
    return {**result, **_agreed(kind, result)} if result["running"] else result


def _agreed(kind, row):
    """What a connected link agreed on with the other end: {encoding, mru, ...}. Nothing tells the cipher of an SSTP link."""
    if kind.startswith("pptp-"):
        # Both ends of a PPTP link insist on this one here.
        return {"encoding": "MPPE128 stateless", "mru": row.get("mru") or row.get("max-mru")}
    if kind in ("l2tp-in", "l2tp-out"):
        if kind == "l2tp-in":
            sealed, far = l2tp_sealed(call("interface/l2tp-server/server")[0]) != "no", row["link-caller"]
        else:
            sealed, far = on(row.get("use-ipsec")), placed(row["connect-to"], 4)
        return {"encoding": _protection().get(str(far), "") if sealed else ""}
    if kind == "pppoe-out":
        # An Ethernet frame has 8 bytes less for a PPPoE packet.
        port = devices().get(row.get("interfaces"), {}).get("mtu", 1500)
        return {"encoding": "", "mru": min(int(row["max-mru"]), port - 8)}
    if kind == "ovpn-out":
        from openros_ovpn import CIPHERS
        return {"encoding": CIPHERS.get(row.get("cipher"), ""), "link-local6": None}  # A client offers this one alone.
    if kind == "ovpn-in":
        return {"encoding": row.get("data-channel-cipher") or "", "actual-mtu": row.get("tunnel-mtu"),
                "link-local": row.get("server-address") or None, "link-remote": row.get("virtual-address") or None}
    return {"encoding": ""} if kind in ("pppoe-in", "ppp-in", "ppp-out") else {}


_shields = (0.0, {})


def _protection():
    """{address of another router: the algorithms of ESP} of the agreements for single packets, which L2TP uses."""
    global _shields
    import openros_network as net
    if time.monotonic() - _shields[0] > 1:
        found = {}
        with contextlib.suppress(OSError, ValueError, subprocess.SubprocessError):
            for part in re.split(r"^(?=src )", net.command("ip", "xfrm", "state", "list", "nokeys"), flags=re.M):
                far = re.match(r"src \S+ dst (\S+)", part)
                words = re.findall(r"^\s+(?:aead|enc|auth|auth-trunc) (\S+)", part, re.M)
                if far and " mode transport" in part:
                    found[far[1]] = " + ".join(sorted(words, key=lambda word: word.startswith(("hmac", "xcbc", "cmac"))))
        _shields = time.monotonic(), found
    return _shields[1]


# ---- what this router cannot do ----
SLOW = ": Linux has no fast path that would go around the firewall and the queues"
VERSION3 = ": the L2TP program of this router speaks L2TPv2 only. Sessions of L2TPv3 are in /interface/l2tp-ether"
CONTROL = ": sessions of L2TPv3 have fixed IDs here, and nobody negotiates anything"
FIXED_IPSEC = ": a session with fixed IDs brings no IPsec along. Add an IPsec policy for its two ends"
NO_EAP = ": the IPsec program of this router has no plug-in for EAP or XAuth"
NO_BRIDGE = ": pppd and Linux carry no Ethernet frames in a PPP link"
NO_REPORT = ": the IPsec program of this router has no plug-in for RADIUS"
NO_MRRU = ": the program of this server knows no multilink"
WHY = {
    "interface/l2tp-client": {
        "allow-fast-path": SLOW, "dial-on-demand": ": the L2TP program connects at once and stays connected",
        **dict.fromkeys(("l2tp-proto-version", "l2tpv3-circuit-id", "l2tpv3-cookie-length", "l2tpv3-digest-hash"), VERSION3)},
    "interface/l2tp-server/server": {
        "allow-fast-path": SLOW, "caller-id-type": ": the L2TP program knows its callers by their address only",
        "max-sessions": ": the L2TP program has no limit for its sessions",
        **dict.fromkeys(("accept-proto-version", "accept-pseudowire-type", "l2tpv3-circuit-id", "l2tpv3-cookie-length",
                         "l2tpv3-digest-hash", "l2tpv3-ether-interface-list"), VERSION3)},
    "interface/l2tp-ether": {"allow-fast-path": SLOW, "digest-hash": CONTROL, "ipsec-secret": FIXED_IPSEC, "use-ipsec": FIXED_IPSEC},
    "interface/pptp-server/server": {"mrru": NO_MRRU},
    "interface/sstp-server/server": {"mrru": NO_MRRU},
    "interface/pppoe-server/server": {"pado-delay": ": the PPPoE server answers every offer at once"},
    "interface/ppp-client": {
        "network-mode": ": every maker of modems has another command for it",
        "pin": ": a wrong one locks the SIM card for good after a few tries. Take the PIN off the card first"},
    "ip/ipsec/identity": {
        **dict.fromkeys(("eap-methods", "username", "password"), NO_EAP),
        "generate-policy": ": the traffic of a policy is covered before a tunnel is up, so it must be known. Add the policy yourself"},
    "ip/ipsec/peer": {"ppk-secret": ": a post-quantum key comes from the key program that the identity names with ppk-id"},
    "ip/ipsec/profile": {
        "dpd-maximum-failures": ": the IPsec program gives up after its own five tries, which take longer each time",
        "lifebytes": ": the IPsec program renews the keys of IKE after a time only. The proposal has a limit in bytes for the traffic",
        "nat-traversal": ": the IPsec program always looks for NAT, and uses UDP port 4500 when it finds some",
        "ppk": ": a post-quantum key belongs to the identity here, with ppk-id",
        "proposal-check": ": each end uses its own lifetimes, and the shorter one wins"},
    "ip/ipsec/settings": {**dict.fromkeys(("accounting", "interim-update"), NO_REPORT), "xauth-use-radius": NO_EAP},
    "ppp/aaa": {
        "enable-ipv6-accounting": ": the RADIUS plug-in of pppd counts all bytes of a session together",
        "use-circuit-id-in-nas-port-id": ": the PPPoE server does not hand on what an access switch adds to a request"},
    "ppp/profile": {
        **dict.fromkeys(("bridge", "bridge-horizon", "bridge-learning", "bridge-path-cost", "bridge-port-priority",
                         "bridge-port-trusted", "bridge-port-vid"), NO_BRIDGE),
        "use-mpls": ": pppd has no protocol for MPLS", "use-compression": ": the kernel of this router has no compression for PPP",
        "use-upnp": ": the interfaces of UPnP are chosen in /ip/upnp/interfaces"},
    "interface/sstp-client": {"certificate": ": the SSTP client shows no certificate of its own"},
    "interface/wireguard": {"vrf": ": Linux gives WireGuard the packets of a VRF only when all UDP services of the router get theirs too"},
}


def reason(menu, key):
    """Why the router refuses a value, as a sentence for a window."""
    text = WHY.get(menu, {}).get(key, "").removeprefix(": ")
    return text[:1].upper() + text[1:]


# ---- changes ----
def settle(attrs, rules, verb, menu=""):
    """Take out what a menu has no choice about.

    rules maps a property to the values taken without a change: first the one the router always uses, "" when it
    has no such feature, then what a new form contains before anyone touched it."""
    for key, known in rules.items():
        if key not in attrs:
            continue
        value = attrs.pop(key)
        if value == known[0] or verb == "add" and value in known:
            continue
        words = key.replace("-", " ").capitalize()
        lacking = known[0] in ("", "0", "false")
        raise ValueError(reason(menu, key) or f"{words} is not available on OpenROS" if lacking else f"{words} is always {known[0]} on OpenROS")


def busy(exc):
    return re.search(r"\bdisable\b|\bstop the\b", str(exc), re.I)


def saver(menu, rules=None, prepare=None, empty=(), live=False):
    """A change function for links that must be off while they are edited.

    empty names number fields whose 0 means "not set" in a new form. A live entry is a rule about an account and
    not a link: switching it off for a moment would end that user's session."""
    def change(verb, attrs, row):
        global _entries
        _entries = 0.0, {}, {}, {}
        attrs = dict(attrs)
        settle(attrs, rules or {}, verb, menu)
        for key in empty:
            if verb == "add" and attrs.get(key) == "0":
                del attrs[key]
        if prepare:
            prepare(verb, attrs, row)
        if verb == "add":
            made = call(menu, "add", attrs) if live else _add(menu, attrs)
            if any(menu == own for own, _ in LINKS.values()):
                made = {**made, ".id": fixed(menu, made[".id"]), "_ref": made[".id"]}
            return made
        selected = {".id": ref(row)}
        if verb == "set":
            state = attrs.pop("disabled", None)
            if attrs:
                _edit(menu, attrs, row, stay_off=state == "true")
            if state is not None:
                call(menu, "disable" if state == "true" else "enable", selected)
            return row
        try:
            return call(menu, verb, selected)
        except ValueError as exc:
            if verb != "remove" or on(row.get("disabled")) or not busy(exc):
                raise
        call(menu, "disable", selected)
        return call(menu, "remove", selected)
    return change


def _add(menu, attrs):
    off = attrs.pop("disabled", "false") == "true"
    made = call(menu, "add", {**attrs, "disabled": "true"})
    if off:
        return made
    try:
        call(menu, "enable", {".id": made[".id"]})
    except ValueError as exc:
        call(menu, "remove", {".id": made[".id"]})
        raise ValueError(f"{str(exc).rstrip('.')}. Add it disabled to finish the setup first") from None
    return {**made, "disabled": False}


def _edit(menu, attrs, row, stay_off):
    selected = {".id": ref(row)}
    try:
        return call(menu, "set", {**selected, **attrs})
    except ValueError as exc:
        # Checks of the values come before the check that the link is off, so this one is worth a restart.
        if on(row.get("disabled")) or not busy(exc):
            raise
    call(menu, "disable", selected)
    failed = None
    try:
        call(menu, "set", {**selected, **attrs})
    except ValueError as exc:
        failed = exc
    if not stay_off:
        try:
            call(menu, "enable", selected)
        except ValueError as exc:
            if not failed:
                raise ValueError(f"Saved, but the link stays disabled: {exc}") from None
    if failed:
        raise failed


def settings(menu, rules=None, prepare=None):
    """A change function for a server with one settings object, which must be off while it is edited."""
    def change(verb, attrs, row):
        now = call(menu)[0]
        shown = {"default-profile": "default", **{key: known[0] for key, known in (rules or {}).items()}, **now, "ciphers": sstp_ciphers(now)}
        attrs = {key: value for key, value in attrs.items() if str(shown.get(key, "")).lower() != value.lower()}
        settle(attrs, rules or {}, "set", menu)
        if not attrs:
            return now
        if prepare:
            prepare(attrs, now)
        wanted = attrs.pop("enabled", None)
        running = on(now.get("enabled", False))
        if running and (attrs or wanted == "false"):
            call(menu, "set", {"enabled": "false"})
        try:
            if attrs:
                call(menu, "set", attrs)
            if wanted == "true" or running and wanted is None:
                call(menu, "set", {"enabled": "true"})
        except ValueError:
            # All or nothing, as one press of OK promises.
            with contextlib.suppress(ValueError):
                call(menu, "set", {key: str(now.get(key, "")).lower() if isinstance(now.get(key), bool)
                                   else str(now.get(key, "")) for key in attrs})
            if running:
                call(menu, "set", {"enabled": "true"})
            raise
        return now
    return change


# ---- profiles and secrets ----
def profiles():
    """The built-in profiles have fixed numbers on the wire, which is what new forms refer to."""
    result = []
    for row in call("ppp/profile"):
        number = {"default": "*0", "default-encryption": "*FFFFFFFE"}.get(row["name"])
        result.append({**row, "_ref": row[".id"], ".id": number or row[".id"], "default": bool(number)})
    return result


def profile(name):
    return next((row for row in call("ppp/profile") if row["name"] == (name or "default")), {})


def by_reference(menu, rules=None):
    def change(verb, attrs, row):
        settle(attrs, rules or {}, verb, menu)
        for key in ("session-timeout", "idle-timeout"):
            if attrs.get(key) == "":
                attrs[key] = "0"
        return call(menu, verb, attrs if row is None else {".id": ref(row), **attrs})
    return change


def pppoe_server(verb, attrs, row):
    if verb == "add" and not attrs.get("interface"):
        raise ValueError("Choose an Ethernet interface for the PPPoE server")
    if verb == "add" and not attrs.get("pppoe-over-vlan-range"):
        attrs["accept-untagged"] = "true"


def l2tp_sealed(row):
    """use-ipsec of the server in the words of the reference."""
    return "no" if not on(row.get("use-ipsec", False)) else "yes" if str(row.get("require-ipsec", True)).lower() == "false" else "required"


def l2tp_server(attrs, now):
    if "use-ipsec" in attrs:
        wanted = attrs["use-ipsec"]
        attrs["use-ipsec"] = "false" if wanted in ("no", "false") else "true"
        if attrs["use-ipsec"] == "true":
            attrs["require-ipsec"] = "false" if wanted == "yes" else "true"
    if attrs.get("enabled") != "true" and not on(now.get("enabled", False)):
        return
    now = {**now, **attrs}
    if not on(now.get("use-ipsec", False)):
        return
    if not now.get("ipsec-secret") and not on(now.get("has-ipsec-secret", False)) and not (
            all(now.get(key) for key in ("listen-address", "remote-address", "ipsec-peer"))):
        raise ValueError("Set the ipsec-secret that all clients know first, or use-ipsec=no")


def l2tp_client(verb, attrs, row):
    """With IPsec and no secret, the peer that protects this pair of addresses is the one to use."""
    if verb == "add" and attrs.get("allow") == ALL_METHODS:
        del attrs["allow"]
    if not on(attrs.get("use-ipsec", (row or {}).get("use-ipsec", False))):
        return
    if attrs.get("ipsec-secret") or "ipsec-secret" not in attrs and row and on(row.get("has-ipsec-secret", False)):
        return
    if verb != "add" and not attrs.keys() & {"connect-to", "src-address", "ipsec-secret", "use-ipsec"}:
        return
    target, source = (attrs.get(key) or (row or {}).get(key) for key in ("connect-to", "src-address"))
    policy = next((policy for policy in call("ip/ipsec/policy") if policy.get("peer") and not on(policy.get("disabled")) and not policy.get("dynamic")
                   and policy["dst-address"].removesuffix("/32") == placed(target)
                   and source in (None, policy["src-address"].removesuffix("/32"))), None)
    if policy:
        attrs.update({"ipsec-peer": policy["peer"], "src-address": policy["src-address"].removesuffix("/32")})
    elif not source:
        raise ValueError(f"Set the ipsec-secret of the server, or add an IPsec policy for the traffic to {target} first")


def ppp_client(verb, attrs, row):
    if verb == "add" and attrs.get("null-modem") == "true":
        # The form offers a dial command for every client. A null modem has nothing to dial.
        attrs.pop("dial-command", None)


def sstp_ciphers(row):
    """Those of our ciphers that the client has a box for."""
    return ",".join(name for name in ("aes256-sha", "aes256-gcm") if name in str(row.get("ciphers", "")).split(","))


# ---- certificates ----
CERTS = Path("/etc/openros/certs")


def _certificate(name):
    from cryptography import x509
    try:
        return x509.load_pem_x509_certificate((CERTS / (name + ".crt")).read_bytes())
    except (OSError, ValueError):
        return None


def authority(name):
    """The stored certificate that signed another one."""
    cert = _certificate(name)
    if cert is None:
        raise ValueError("Choose a stored certificate")
    for path in sorted(CERTS.glob("*.crt")):
        other = _certificate(path.stem)
        if path.stem == name or other is None or other.subject != cert.issuer:
            continue
        try:
            cert.verify_directly_issued_by(other)
        except Exception:
            continue
        return path.stem
    raise ValueError(f"Store the CA certificate that signed {name} first")


def server_certificate(host):
    """The stored certificate of an SSTP server, as PEM text."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    for path in sorted(CERTS.glob("*.crt")):
        cert = _certificate(path.stem)
        try:
            names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except (AttributeError, ValueError, x509.ExtensionNotFound):
            continue
        if host.lower() in (name.lower() for name in names):
            return cert.public_bytes(Encoding.PEM).decode("ascii")
    raise ValueError(f"Store the certificate of {host} on this router first")


def sstp_client(verb, attrs, row):
    if attrs.pop("client-certificate", "none") not in ("none", ""):
        raise ValueError(reason("interface/sstp-client", "certificate"))
    now = {**(row or {"verify-server-certificate": False}), **attrs}
    if verb == "add":
        attrs.setdefault("verify-server-certificate", "false")
    if on(now["verify-server-certificate"]) and (verb == "add" or attrs.keys() & {"connect-to", "verify-server-certificate"}):
        attrs["certificate"] = server_certificate(now.get("connect-to", ""))


def own_mac():
    """The address of a tunnel for Ethernet frames, as the reference makes them up."""
    return "fe:" + os.urandom(5).hex(":")


def ovpn_client(verb, attrs, row):
    if "certificate" in attrs:
        attrs["certificate"] = attrs["certificate"] or "none"
        attrs["ca-certificate"] = authority(attrs["certificate"]) if attrs["certificate"] != "none" else ""
    if verb == "add" and not attrs.get("mac-address"):
        attrs["mac-address"] = own_mac()
    if verb == "add" and attrs.get("protocol", "tcp") == "tcp":
        # The form hides this box for TCP and leaves it on.
        attrs.pop("disconnect-notify", None)


def ovpn_server(verb, attrs, row):
    if "certificate" in attrs:
        attrs["ca-certificate"] = authority(attrs["certificate"])
    if attrs.get("redirect-gateway") is not None:
        chosen = set(attrs["redirect-gateway"].split(",")) - {"", "disabled"}
        attrs["redirect-gateway"] = "both" if len(chosen) == 2 else next(iter(chosen), "disabled")
    if verb != "add":
        return
    if not attrs.get("mac-address"):
        attrs["mac-address"] = own_mac()
    local = profile(attrs.get("default-profile")).get("local-address")
    if not local:
        raise ValueError("Set a local address in the PPP profile of this server first")
    # An empty box arrives as zero.
    mask = attrs.pop("netmask", "")
    network = ipaddress.IPv4Network(f"{local}/{24 if mask in ('', '0', '0.0.0.0') else mask}", strict=False)
    attrs["network"] = str(network)
    attrs.setdefault("local-address", "0.0.0.0")


def shared_name(row):
    """Whether the interface that the users of an OpenVPN server share has the name of the server."""
    from openros_ovpn import own
    return own(row)


def ovpn_binding(verb, attrs, row):
    if verb != "add":
        return
    servers = call("interface/ovpn-server/server")
    if len(servers) != 1:
        raise ValueError("Add the binding in /interface ovpn-server on the console and name its server there"
                         if servers else "Add an OpenVPN server first")
    attrs["server"] = servers[0]["name"]
    if servers[0].get("user-authentication-method") in ("pap", "mschap2") and not attrs.get("password"):
        return  # A name for the session of a user with a PPP secret, which has the address and the password.
    if servers[0].get("address-pool"):
        attrs["address"] = "dynamic"
        return
    network = ipaddress.IPv4Network(servers[0]["network"])
    used = {row.get("address") for row in call("interface/ovpn-server")}
    hosts = (str(host) for n, host in enumerate(network.hosts()) if n)
    attrs["address"] = next((host for host in hosts if host not in used), "")


def l2tp_ether(verb, attrs, row):
    """The interface the tunnel leaves through is the one that has its local address."""
    if verb != "add" and "local-address" not in attrs:
        return
    local = attrs.get("local-address")
    device = next((name for name, link in devices().items()
                   for addr in link.get("addr_info", ()) if addr["local"] == local), None)
    if not device:
        raise ValueError("Turn on Unmanaged Mode and enter a local address of this router")
    attrs["interface"] = device


# ---- live sessions ----
def sessions():
    """The users who are connected, the first one first."""
    result, seen = [], set()
    for service, number in {**SERVICES, "ovpn": 45}.items():
        for row in links(number)():
            if row["running"]:
                seen.add(row.get("actual-interface"))
                result.append({**{key: row.get(key) for key in ("comment", "radius", "encoding")}, ".id": row["_ref"], "_menu": LINKS[number][0],
                               "name": row["user"], "service": service, "caller-id": row["link-caller"], "uptime": row["link-uptime"],
                               "address": row.get("virtual-address" if service == "ovpn" else "address"), "session-id": _number(row)})
    # The kernel does not tell who called. A link this router dialed is no user of it.
    seen.update(entries()[0], entries()[1])
    for row in call("ppp/active"):
        if row.get("interface") not in seen and row.get("profile"):
            result.append({**row, "_menu": None})
    secrets = {row["name"]: row for row in call("ppp/secret")} if result else {}
    for row in result:
        if not on(row.get("radius", False)):
            row.update({key: secrets.get(row["name"], {}).get(key) for key in ("limit-bytes-in", "limit-bytes-out")})
    return sorted(result, key=lambda row: -int(str(row.get("uptime") or "0").removesuffix("s")))


def logged_out(row):
    """When the last session of a secret ended, for a date field."""
    from openros_ppp_follow import left
    when = left().get(row["name"])
    return when and time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(when))


def _number(row):
    """The number of a session. The servers of SSTP, PPTP and OpenVPN have others than pppd, see openros_ppp_radius.session_id()."""
    own = str(row.get("session-id") or "")
    if re.fullmatch(r"81[0-9A-F]{6}", own):
        return own
    words = "/".join(str(row.get(key, "")) for key in ("session-id", "server", "connected-since", "client-id"))
    return "81" + hashlib.sha256(words.encode()).hexdigest()[:6].upper()


def _caller(text):
    """OpenVPN adds the protocol and the port: udp4:192.0.2.1:40000, udp6:[2001:db8::1]:40000."""
    return re.sub(r"^(?:udp|tcp)[a-z0-9-]*:|:\d+$|[][]", "", text or "")


def _since(text):
    try:
        began = time.mktime(time.strptime(text, "%Y-%m-%d %H:%M:%S"))
    except (TypeError, ValueError):
        return None
    return f"{max(0, int(time.time() - began))}s"


def end_session(verb, attrs, row):
    if verb != "remove":
        raise ValueError("A session can only be ended")
    if not row.get("_menu"):
        raise ValueError("Disable the client or the server entry to end this session")
    return call(row["_menu"], "disconnect", {".id": row[".id"]})


# ---- commands ----
def pppoe_scan(task):
    if not task.attrs.get("interface"):
        raise ValueError("Choose an interface")
    found = {}
    while not task.stopped.is_set():
        try:
            state = call("ppp/pppoe-scan", "set", {"interface": task.attrs["interface"]})
        except ValueError as exc:
            if "ten seconds" not in str(exc) and "timed out" not in str(exc):
                raise
            task.wait(2)
            continue
        for offer in state.get("offers", ()):
            key = found.setdefault((offer["mac-address"], offer["service"]), len(found) + 1)
            task.row(offer, key=key)
        # One discovery in ten seconds is the limit of the menu behind this command.
        task.wait(10.5)


def _modem(task):
    row = next((row for row in links(20)() if row["name"] == task.attrs.get("interface")), None)
    if row is None:
        raise ValueError("Choose a PPP client interface")
    return row


def ppp_scan(task):
    _modem(task)
    call("ppp/ppp-scanner", "refresh")
    for number, row in enumerate(call("ppp/ppp-scanner"), 1):
        state = str(row.get("state", ""))
        task.row({**row, "current": "current" in state, "available": "available" in state,
                  "forbidden": "forbidden" in state}, key=number)


def ppp_info(task):
    while not task.stopped.is_set():
        row = _modem(task)
        task.answer = {"status": row["link-status"], "manufacturer": row.get("manufacturer"), "model": row.get("model")}
        if not row.get("info-device"):
            task.answer["status"] = "no modem on port " + str(row.get("port", ""))
        task.wait(2)


# ---- .ovpn files ----
PEM = r"-----BEGIN ({0})-----\r?\n[A-Za-z0-9+/=\r\n]+-----END \1-----"
LABELS = {"ca": "CERTIFICATE", "cert": "CERTIFICATE", "key": "(?:RSA |EC )?PRIVATE KEY|ENCRYPTED PRIVATE KEY"}


def stored(name):
    """Text of one of the router's files."""
    import openros_files
    return openros_files.change("file", "get", {"name": name})["contents"]


def _pem(kind, text):
    found = [match[0] for match in re.finditer(PEM.format(LABELS[kind]), text)]
    if len(found) != 1:
        raise ValueError(f"Expected one {'private key' if kind == 'key' else 'certificate'} in PEM form")
    return found[0]


def ovpn_export(task):
    """Write a client file for one server, with the certificates and the key the request names inside it."""
    attrs = task.attrs
    server = next((row for row in call("interface/ovpn-server/server") if row["name"] == attrs.get("server")), None)
    if server is None:
        raise ValueError("Choose an OpenVPN server")
    address = attrs.get("address") or server["local-address"].replace("0.0.0.0", "")
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.:-]{0,251}[A-Za-z0-9])?", address):
        raise ValueError("Enter the address or the DNS name clients reach this server at")
    parts = {kind: _pem(kind, stored(attrs[kind])) for kind in ("ca", "cert", "key") if attrs.get(kind)}
    task.answer = {"progress": "writing"}
    made = call("interface/ovpn-server/server", "generate", {".id": server[".id"]})
    text = re.sub(r"(?m)^remote \S+ ", lambda match: f"remote {address} ", stored(made["file"]))
    for kind, block in parts.items():
        inline = f"<{kind}>\n{block}\n</{kind}>"
        pattern = r"(?s)<ca>.*?</ca>" if kind == "ca" else rf"(?m)^{kind} client\.\w+$"
        text = re.sub(pattern, lambda match: inline, text)
    row = next(row for row in call("file") if row["name"] == made["file"])
    call("file", "set", {".id": row[".id"], "contents": text})
    task.answer = {"progress": f"done, see {made['file']} in Files"}


# Lines that change nothing here, since the client always works this way or has no such feature to turn off.
QUIET = {"client", "tls-client", "pull", "nobind", "persist-key", "persist-tun", "resolv-retry", "verb", "mute", "auth-nocache",
         "remote-cert-tls", "ns-cert-type", "float", "topology", "key-direction", "ncp-ciphers", "data-ciphers-fallback",
         "allow-compression", "keepalive", "ping", "ping-restart", "ping-exit", "dev-type", "user", "group", "disable-dco",
         "pull-filter", "script-security", "tls-version-max", "setenv", "auth-retry", "connect-retry", "mssfix", "fast-io"}
REFUSED = {"tls-auth": "tls-auth keys", "tls-crypt": "tls-crypt keys", "tls-crypt-v2": "tls-crypt keys",
           "secret": "static keys", "comp-lzo": "compression", "compress": "compression", "http-proxy": "HTTP proxies",
           "socks-proxy": "SOCKS proxies"}


def ovpn_profile(text):
    """Settings and PEM blocks of an .ovpn file: (attributes of the client, {ca, cert, key}, lines without effect)."""
    blocks = {}

    def block(match):
        if match[1] in ("tls-auth", "tls-crypt", "tls-crypt-v2", "secret", "connection"):
            raise ValueError(f"OpenROS clients cannot use <{match[1]}>")
        blocks[match[1]] = match[2]
        return ""
    text = re.sub(r"(?ms)^<([a-z0-9-]+)>\s*$(.*?)^</\1>\s*$", block, text)
    attrs, ignored = {"don-t-add-pushed-routes-route-nopull": "false"}, []
    for line in text.splitlines():
        words = line.split("#")[0].split(";")[0].split()
        if not words:
            continue
        name, values = words[0].removeprefix("--"), [word.strip("\"'") for word in words[1:]]
        first = values[0] if values else ""
        if name in REFUSED and first not in ("no", "stub", "stub-v2"):
            raise ValueError(f"OpenROS clients cannot use {REFUSED[name]}")
        if name == "remote":
            if "connect-to" not in attrs:
                attrs["connect-to"] = first
                if len(values) > 1:
                    attrs["port"] = values[1]
                if len(values) > 2:
                    attrs["protocol"] = values[2][:3]
        elif name == "port" or name == "rport":
            attrs.setdefault("port", first)
        elif name == "proto":
            attrs.setdefault("protocol", first[:3])
        elif name == "dev":
            attrs["mode"] = "ethernet" if first.startswith("tap") else "ip"
        elif name in ("cipher", "data-ciphers"):
            # Peers agree on the first cipher both of them know.
            for offer in first.lower().replace("aes-", "aes").split(":"):
                if offer in ("aes256-gcm", "aes192-gcm", "aes128-gcm", "chacha20-poly1305"):
                    if name == "data-ciphers" or "cipher" not in attrs:
                        attrs["cipher"] = offer
                    break
        elif name == "auth":
            attrs["auth"] = first.lower().replace("-", "")
        elif name == "tun-mtu":
            attrs["max-mtu"] = first
        elif name == "reneg-sec":
            attrs["key-renegotiate-sec"] = first
        elif name == "verify-x509-name" and values[1:] == ["name"]:
            attrs["server-name"] = first
        elif name == "route-nopull":
            attrs["don-t-add-pushed-routes-route-nopull"] = "true"
        elif name == "redirect-gateway":
            attrs["add-default-route"] = "true"
        elif name == "explicit-exit-notify":
            attrs["disconnect-notify"] = "true"
        elif name == "tls-version-min":
            if first == "1.3":
                attrs["tls-version"] = "only-1.3"
        elif name in ("ca", "cert", "key"):
            blocks.setdefault(name, None)
        elif name != "auth-user-pass" and name not in QUIET and name not in REFUSED:
            ignored.append(name)
    if not attrs.get("connect-to"):
        raise ValueError("The file names no server")
    return attrs, blocks, ignored


def _keep(stem, blocks, passphrase):
    """Store the certificates and the key of an imported profile. Returns their names."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization as ser
    import openros_provider as provider
    import openros_storage as storage
    ca, cert = (x509.load_pem_x509_certificate(_pem(kind, blocks[kind]).encode()) for kind in ("ca", "cert"))
    try:
        key = ser.load_pem_private_key(_pem("key", blocks["key"]).encode(), passphrase.encode() if passphrase else None)
    except (TypeError, ValueError):
        raise ValueError("The private key or its passphrase is wrong") from None
    form = ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo
    if key.public_key().public_bytes(*form) != cert.public_key().public_bytes(*form):
        raise ValueError("The private key does not belong to the client certificate")
    names = [provider.label(f"{stem}-{part}") for part in ("ca", "client")]
    with provider.locked("certs"):
        if any((CERTS / (name + ending)).exists() for name in names for ending in (".crt", ".key")):
            raise ValueError(f"Certificates named {' and '.join(names)} are already stored")
        storage._write(CERTS / (names[0] + ".crt"), ca.public_bytes(ser.Encoding.PEM), 0o644)
        storage._write(CERTS / (names[1] + ".key"), key.private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
        storage._write(CERTS / (names[1] + ".crt"), cert.public_bytes(ser.Encoding.PEM), 0o644)
    return names


def _known(block):
    """The stored certificate that equals one of the file."""
    from cryptography import x509
    wanted = x509.load_pem_x509_certificate(_pem("cert", block).encode())
    for path in sorted(CERTS.glob("*.crt")):
        if _certificate(path.stem) == wanted:
            return path.stem
    raise ValueError("The certificates of this file are not stored on the router")


def ovpn_import(task):
    """Make a client interface from an .ovpn file. It stays disabled until someone looked at it."""
    attrs = task.attrs
    if not attrs.get("file"):
        raise ValueError("Choose an .ovpn file")
    task.answer = {"progress": "reading"}
    settings_, blocks, ignored = ovpn_profile(stored(attrs["file"]))
    if any(not blocks.get(kind) for kind in ("ca", "cert", "key")) and not (
            attrs.get("skip") == "true" and blocks.get("ca") and blocks.get("cert")):
        raise ValueError("The file must hold the CA certificate, the client certificate and its key")
    stem = re.sub(r"[^A-Za-z0-9_-]+", "-", attrs["file"].rpartition("/")[2].removesuffix(".ovpn")).strip("-")[:40] or "import"
    fresh = attrs.get("skip") != "true"
    ca, client = _keep(stem, blocks, attrs.get("passphrase")) if fresh else (_known(blocks["ca"]), _known(blocks["cert"]))
    settings_.update({"name": "ovpn-" + stem, "ca-certificate": ca, "certificate": client, "disabled": "true"})
    for key in ("user", "password"):
        if attrs.get(key):
            settings_[key] = attrs[key]
    try:
        call("interface/ovpn-client", "add", settings_)
    except ValueError:
        if fresh:
            for name in (ca + ".crt", client + ".crt", client + ".key"):
                (CERTS / name).unlink(missing_ok=True)
        raise
    done = f"done, enable {settings_['name']} to connect"
    task.answer = {"progress": done + (". Not used: " + ", ".join(sorted(set(ignored))) if ignored else "")}
