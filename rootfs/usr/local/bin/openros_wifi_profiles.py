# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Strict WiFi profile translation for local hostapd and enrolled OpenROS CAPs."""
import contextlib
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re
import socket
import time
from urllib.parse import urlsplit

AAA = "interface/wifi/aaa"
DEFAULT_AAA = "capsman-default"
# The profile RouterOS always has: no keys. It is saved once somebody changes it.
DEFAULT_SECURITY = {".id": "*0", "name": "default", "group-key-update": 300}
CAP_AAA = "caps-man/aaa"
INTERWORK = "interface/wifi/interworking"
STEER = "interface/wifi/steering"
MULTI = "interface/wifi/security/multi-passphrase"
EDIT = "add set remove enable disable"
SECURITY_FIELDS = ("?beacon-protection management-encryption sae-pwe dh-groups #sae-anti-clogging-threshold "
                   "?ft-enabled ft-mobility-domain ?ft-over-ds #ft-reassoc-deadline ft-nas-identifier "
                   "#ft-r0-key-lifetime")
SECURITY_KEYS = {key.lstrip("?#") for key in SECURITY_FIELDS.split()}
FT_KEYS = {key for key in SECURITY_KEYS if key.startswith("ft-") and key != "ft-enabled"}
SAE_KEYS = {"sae-pwe", "dh-groups", "sae-anti-clogging-threshold"}
MGMT_CIPHERS = {"cmac": "AES-128-CMAC", "cmac-256": "BIP-CMAC-256",
                "gmac": "BIP-GMAC-128", "gmac-256": "BIP-GMAC-256"}
HS_FIELDS = ("?dgaf operator-names wan-status ?wan-symmetric ?wan-at-capacity #wan-downlink #wan-uplink "
             "#wan-downlink-load #wan-uplink-load #wan-measurement-duration connection-capabilities "
             "operational-classes")
HS_KEYS = {key.lstrip("?#") for key in HS_FIELDS.split()}
WAN_KEYS = {key for key in HS_KEYS if key.startswith("wan-") and key != "wan-status"}
RADIUS_FIELDS = ("address src-address secret #authentication-port ?accounting #accounting-port called-format mac-format "
                 "#interim-update nas-identifier ?allow-cap ?disabled !secret-set comment")
SCHEMAS = {
    AAA: (EDIT, "*name " + RADIUS_FIELDS),
    CAP_AAA: ("set", "!name " + RADIUS_FIELDS.replace("*", "").replace("called-format", "called-id-format")),
    INTERWORK: (EDIT, "*name #network-type ?internet ?asra ?esr ?uesa venue hessid "
                "roaming-ois venue-names domain-names realms realms-raw authentication-types redirect-url #ipv4-availability "
                "#ipv6-availability ?hotspot-2-0 " + HS_FIELDS + " ?disabled comment"),
    STEER: (EDIT, "*name neighbor-group ?rrm ?wnm transition-threshold transition-threshold-time "
            "transition-threshold-period transition-request-period #transition-request-count "
            "transition-time ?disabled comment"),
    MULTI: (EDIT, "name group security *passphrase mac-address expires ?isolation !expired !has-passphrase !key-id "
            "?disabled comment"),
}
HINTS = {
    AAA: "WPA2 Enterprise with an external EAP RADIUS server. Without an address the servers with service=wireless in "
         "/radius are asked. With one also set a local source IPv4 address, "
         "a per-AP NAS identifier and a unique secret. Use a trusted private network. "
         "Allow CAP permits a pinned OpenROS controller to select this local profile by name. Called Format "
         "selects the called station identifier for RADIUS requests. Use default, mac, ssid, mac:ssid or interface.",
    CAP_AAA: "Edits the WiFi AAA profile capsman-default. Select this name in an EAP configuration. "
             "Configure matching local AAA on each OpenROS CAP and opt in with Allow CAP. Without a profile a CAP asks "
             "the servers with service=wireless in its own /radius. "
             "Called ID Format selects default, mac, ssid, mac:ssid or interface.",
    INTERWORK: "802.11u ANQP. Use numeric access network type, venue group:type, comma-separated "
               "hex roaming OIs or domains, and language:text venue names separated by |. Use Hotspot 2.0 "
               "with enterprise security. Advertise WAN speed in kbps and protocol:port:status capabilities. "
               "Use Realms or numeric NAI realm records in Realms Raw, such as 0,example.org,13[5:6].",
    STEER: "Enable 802.11k neighbor and beacon reports with RRM, or 802.11v BSS transition capability "
           "with WNM. Set neighbor-group on RRM profiles to share actual neighbor reports among compatible "
           "local APs. Group membership also requires matching security, SSID, datapath and AAA. "
           "Set a negative dBm transition threshold with both options enabled for advisory roaming. "
           "Threshold Time and Request Period accept seconds. Transition Time must be unlimited.",
    MULTI: "Additional WPA2-PSK credentials. A supplied unicast MAC limits that key to one station. "
           "The security profile's primary key remains valid. Isolation requires station isolation on all APs "
           "using these credentials, including clients using the primary key. Disable APs before editing. "
           "Use UTC expiry such as 2030-01-01T00:00:00Z or none. Expiring keys require an accurate clock "
           "and live PSK reload support on each AP. Key ID identifies this credential in station reports "
           "on hostapd versions which expose the selected key.",
}
SECRET_FIELDS = {MULTI: {"passphrase"}, AAA: {"secret"}, CAP_AAA: {"secret"}}
PROFILES = {
    path: (key, {part.lstrip("*?#") for part in SCHEMAS[path][1].split()
                 if not part.startswith("!") and part not in ("*name", "comment")})
    for path, key in ((AAA, "aaa"), (INTERWORK, "interworking"), (STEER, "steering"), (MULTI, "multi-passphrase"))
}
REFERENCES = ("aaa", "steering", "interworking")


def _text(row, key, pattern, message):
    value = row.get(key)
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError(message)
    return value


def _number(row, key, default, low, high):
    value = row.get(key, default)
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"Expected {key} from {low} to {high}")
    return value


def _flag(row, key):
    flag = row.get(key, False)
    if type(flag) is not bool:
        raise ValueError("Expected yes or no for " + key)
    return int(flag)


def _station(value):
    if (not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value)
            or int(value[:2], 16) & 1 or value == "00:00:00:00:00:00"):
        raise ValueError("Use a nonzero unicast MAC")
    return value.lower()


def _address(row, key):
    address = row.get(key)
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        raise ValueError("Expected an IPv4 address for " + key) from None
    if str(ip) != address or ip.is_multicast or ip.is_reserved or ip.is_link_local or not int(ip) >> 24:
        raise ValueError("Expected a unicast IPv4 address for " + key)
    return address


def _formatted_mac(address, style):
    allowed = ("XX-XX-XX-XX-XX-XX", "XX:XX:XX:XX:XX:XX", "XXXX.XXXX.XXXX", "XXXXXXXXXXXX")
    if not isinstance(style, str) or style not in (*allowed, *(s.lower() for s in allowed)):
        raise ValueError("Use a six-octet MAC template, for example XX:XX:XX:XX:XX:XX or xxxx.xxxx.xxxx")
    digits = iter(address.replace(":", ""))
    return "".join(next(digits).upper() if c == "X" else next(digits) if c == "x" else c for c in style)


def own_server(profile):
    """Whether an AAA profile names its server itself. The servers of /radius are asked otherwise."""
    if profile.get("address"):
        return True
    if profile.get("secret") or profile.get("src-address"):
        raise ValueError("An AAA profile with a secret or a source address also needs the address of its server")
    return False


def _servers(profile, service):
    """The servers of a profile, the address they are asked from and the name the router tells them."""
    pattern, wrong = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,47}", "Invalid NAS identifier"
    if own_server(profile):
        row = {"address": _address(profile, "address"),
               "secret": _text(profile, "secret", r"[!-~]{16,128}", "Use a 16-128 character printable ASCII secret without spaces"),
               "authentication-port": _number(profile, "authentication-port", 1812, 1, 65535),
               "accounting-port": _number(profile, "accounting-port", 1813, 1, 65535)}
        return [row], _address(profile, "src-address"), _text(profile, "nas-identifier", pattern, wrong)
    import openros_access as access
    rows = access.servers(service)
    name = (_text(profile, "nas-identifier", pattern, wrong) if profile.get("nas-identifier")
            else re.sub("[^ -~]", "", socket.gethostname()).strip()[:48] or "OpenROS")
    return rows, rows[0].get("src-address", "") if rows else "", name


def _towards(address):
    """The address of this router that a server sees, where a route leads to it. Nothing is sent for that."""
    with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect((address, 9))
        return probe.getsockname()[0]
    return ""


def radius(profile, binding=None, ssid=None, service="wireless"):
    """The EAP servers of a network or port. Accounting goes to the same hosts with the same secrets. Without a server
    hostapd answers itself. It knows no users then, so it lets nobody in."""
    servers, source, identifier = _servers(profile, service)
    _flag(profile, "allow-cap")
    known = source or servers and _towards(servers[0]["address"])
    lines = ["ieee8021x=1", *(["own_ip_addr=" + known] if known else []), *(["radius_client_addr=" + source] if source else []),
             "nas_identifier=" + identifier]
    if service == "dot1x" and binding:
        # hostapd tells every server that it is a radio.
        port = binding["name"].encode().hex()
        lines += [f"radius_{kind}_req_attr={value}" for kind in ("auth", *(["acct"] if profile.get("accounting") else []))
                  for value in ("61:d:15", "87:x:" + port)]
    for row in servers:
        lines += ["auth_server_addr=" + row["address"], f"auth_server_port={row['authentication-port']}",
                  "auth_server_shared_secret=" + row["secret"]]
    if not servers:
        lines.append("eap_server=1")
    mode = profile.get("called-format", "default")
    if mode not in ("default", "mac", "ssid", "mac:ssid", "interface"):
        raise ValueError("Expected default, mac, ssid, mac:ssid or interface for Called Format")
    if mode == "default" and service == "dot1x" and not own_server(profile):
        mode = "mac"
    template = profile.get("mac-format", "XX-XX-XX-XX-XX-XX")
    if "mac-format" in profile:
        _formatted_mac("02:00:00:00:00:00", template)
        if mode in ("ssid", "interface"):
            raise ValueError("Choose a called station format containing a hardware address")
        if mode == "default":
            mode = "mac:ssid" if ssid else "mac"
    if binding and mode != "default":
        if mode in ("ssid", "mac:ssid") and not ssid:
            raise ValueError("Wired authentication cannot use an SSID in the called station identifier")
        hardware = _formatted_mac(_station(binding["mac-address"]), template)
        value = {"mac": hardware, "ssid": ssid, "mac:ssid": hardware + ":" + (ssid or ""),
                 "interface": binding["name"]}[mode]
        # Encode the entire RADIUS string as hex. No profile value becomes
        # hostapd syntax, even if the network name contains punctuation.
        lines.append("radius_auth_req_attr=30:x:" + value.encode().hex())
        if profile.get("accounting"):
            lines.append("radius_acct_req_attr=30:x:" + value.encode().hex())
    if _flag(profile, "accounting"):
        for row in servers:
            lines.extend(["acct_server_addr=" + row["address"], f"acct_server_port={row['accounting-port']}",
                          "acct_server_shared_secret=" + row["secret"]])
        if "interim-update" in profile:
            seconds = _number(profile, "interim-update", 600, 60, 86400)
            lines.append("radius_acct_interim_interval=" + str(seconds))
    elif "interim-update" in profile:
        raise ValueError("Enable accounting before setting an interim interval")
    return lines


def _items(row, key, sep=","):
    value = row.get(key, "")
    if not isinstance(value, str) or not value.isprintable() or len(value.encode()) > 512:
        raise ValueError("Invalid list for " + key)
    entries = value.split(sep) if value else []
    if len(entries) > 16 or len(set(entries)) != len(entries):
        raise ValueError("Use at most sixteen distinct entries for " + key)
    return entries


def _domain(value):
    if len(value) > 253 or any(not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part)
                               for part in value.split(".")):
        raise ValueError("Invalid ANQP domain name")


def _realm_domains(text):
    names = text.split(";")
    if len(names) > 8 or len(text.encode()) > 255 or len(set(n.lower() for n in names)) != len(names):
        raise ValueError("Use up to eight distinct NAI realm names within 255 bytes")
    for name in names:
        _domain(name)


def _hotspot(row):
    if not _flag(row, "hotspot-2-0"):
        if row.keys() & HS_KEYS:
            raise ValueError("Enable Hotspot 2.0 before setting operator, DGAF, WAN or capability fields")
        return []
    lines = ["hs20=1"]
    if "dgaf" in row:
        lines.append("disable_dgaf=" + str(1 - _flag(row, "dgaf")))
    for item in _items(row, "operator-names", "|"):
        if not re.fullmatch(r"[A-Za-z]{2,3}:.+", item) or len(item.encode()) > 250:
            raise ValueError("Use language:text operator names separated by |")
        lines.append("hs20_oper_friendly_name=" + item)
    for item in _items(row, "connection-capabilities"):
        if not re.fullmatch("[0-9]{1,3}:[0-9]{1,5}:[012]", item):
            raise ValueError("Use protocol:port:status with status 0 closed, 1 open or 2 unknown")
        proto, port, state = map(int, item.split(":"))
        if proto > 255 or port > 65535:
            raise ValueError("Invalid IP protocol or service port")
        lines.append(f"hs20_conn_capab={proto}:{port}:{state}")
    classes = _items(row, "operational-classes")
    if classes:
        if any(not re.fullmatch("[1-9][0-9]{0,2}", item) or int(item) > 255 for item in classes):
            raise ValueError("Use decimal operating class identifiers from 1 to 255")
        lines.append("hs20_operating_class=" + bytes(map(int, classes)).hex())
    if "wan-status" in row:
        status = _text(row, "wan-status", "up|down|test", "Use up, down or test for WAN status")
        info = {"up": 1, "down": 2, "test": 3}[status]
        info |= _flag(row, "wan-symmetric") << 2 | _flag(row, "wan-at-capacity") << 3
        down = _number(row, "wan-downlink", 0, 0, 0xffffffff)
        up = _number(row, "wan-uplink", 0, 0, 0xffffffff)
        rx = _number(row, "wan-downlink-load", 0, 0, 255)
        tx = _number(row, "wan-uplink-load", 0, 0, 255)
        duration = _number(row, "wan-measurement-duration", 0, 0, 65535)
        if (rx or tx) and duration == 0:
            raise ValueError("Specify the load measurement duration in tenths of a second")
        if row.get("wan-symmetric") and down != up:
            raise ValueError("Symmetric WAN speeds must be equal")
        lines.append(f"hs20_wan_metrics={info:02x}:{down}:{up}:{rx}:{tx}:{duration}")
    elif row.keys() & WAN_KEYS:
        raise ValueError("Specify WAN status before setting metrics")
    return lines


def interworking(row):
    access = _number(row, "network-type", 0, 0, 15)
    if access not in (0, 1, 2, 3, 4, 5, 14, 15):
        raise ValueError("Reserved access network type")
    lines = ["interworking=1", f"access_network_type={access}"]
    for name in ("internet", "asra", "esr", "uesa"):
        lines.append(f"{name}={_flag(row, name)}")
    if "venue" in row:
        venue = _text(row, "venue", r"\d{1,2}:\d{1,3}", "Specify venue as group:type")
        group, kind = map(int, venue.split(":"))
        if group > 11 or kind > 255:
            raise ValueError("Invalid venue group or type")
        lines.extend([f"venue_group={group}", f"venue_type={kind}"])
    if "hessid" in row:
        lines.append("hessid=" + _station(row["hessid"]))
    for item in _items(row, "venue-names", "|"):
        if "venue" not in row or not re.fullmatch("[A-Za-z]{2,3}:.+", item) or len(item.encode()) > 250:
            raise ValueError("Set venue first and use language:text names of up to 250 bytes")
        lines.append("venue_name=" + item)
    for oi in _items(row, "roaming-ois"):
        if not re.fullmatch(r"(?:[a-fA-F0-9]{2}){3,15}", oi):
            raise ValueError("An OI contains 3 to 15 hexadecimal bytes")
        lines.append("roaming_consortium=" + oi)
    domains = _items(row, "domain-names")
    for item in domains:
        _domain(item)
    if domains:
        lines.append("domain_name=" + ",".join(domains))
    if row.get("realms") and row.get("realms-raw"):
        raise ValueError("Select either named realms or numeric NAI realm records")
    for entry in _items(row, "realms-raw", "|"):
        parts = entry.split(",")
        if len(parts) < 2 or len(parts) > 10 or parts[0] not in ("0", "1"):
            raise ValueError("Expected encoding,realm and up to eight numeric EAP method descriptions")
        _realm_domains(parts[1])
        methods = []
        for method in parts[2:]:
            description = re.fullmatch(r"([1-9][0-9]{0,2})((?:\[[1-6]:[0-9]{1,3}\]){0,5})", method)
            if not description or int(description[1]) > 255 or description[1] in methods:
                raise ValueError("Use distinct numeric EAP methods and bracketed authentication parameters")
            methods.append(description[1])
            params = re.findall(r"\[([1-6]):([0-9]{1,3})\]", description[2])
            if any(int(code) > 255 or field in ("1", "4") for field, code in params):
                raise ValueError("Use one-byte NAI authentication parameters")
        lines.append("nai_realm=" + entry)
    # Advertise only the realm metadata. The EAP server enforces the methods.
    for realm in _items(row, "realms"):
        domain, *methods = realm.split("/")
        _realm_domains(domain)
        supported = {"tls": "13[5:6]", "ttls-mschapv2": "21[2:4][5:7]", "peap-mschapv2": "25[3:26][5:7]",
                     "ttls-pap": "21[2:1][5:7]", "ttls-chap": "21[2:2][5:7]", "ttls-mschap": "21[2:3][5:7]",
                     "ttls-eap-mschapv2": "21[3:26][5:7]", "sim": "18[5:1]", "aka": "23[5:2]",
                     "aka-prime": "50[5:2]"}
        if len(methods) > 8 or len(methods) != len(set(methods)) or set(methods) - supported.keys():
            raise ValueError("Choose up to eight distinct supported EAP methods per realm")
        lines.append("nai_realm=0," + ",".join([domain, *(supported[m] for m in methods)]))
    if row.get("authentication-types") == "http-redirection":
        target = _text(row, "redirect-url", r"https://[A-Za-z0-9./?&=_~%+-]{3,240}",
                       "Advertise an HTTPS portal on a listed domain")
        host = urlsplit(target).hostname
        if not host or host not in {domain.lower() for domain in domains}:
            raise ValueError("The portal hostname must match a listed ANQP domain")
        lines.append("network_auth_type=02" + target)
    elif "redirect-url" in row:
        raise ValueError("Select http-redirection to advertise a portal URL")
    elif "authentication-types" in row:
        kind = _text(row, "authentication-types", "terms|online-enrollment",
                     "Use terms, online-enrollment or http-redirection")
        lines.append("network_auth_type=" + ("00" if kind == "terms" else "01"))
    if "ipv4-availability" in row or "ipv6-availability" in row:
        v4 = _number(row, "ipv4-availability", 7, 0, 7)
        v6 = _number(row, "ipv6-availability", 2, 0, 2)
        lines.append(f"ipaddr_type_availability={(v4 << 2) | v6:02x}")
    return lines + _hotspot(row)


def security(row, method, protection, mac=None):
    """Compile AP-only security options with no raw hostapd setting passthrough."""
    lines = []
    if _flag(row, "beacon-protection"):
        if protection == "disabled":
            raise ValueError("Beacon protection requires management frame protection")
        lines.append("beacon_prot=1")
    if "management-encryption" in row:
        cipher = row["management-encryption"]
        if not isinstance(cipher, str) or cipher not in MGMT_CIPHERS or protection == "disabled":
            raise ValueError("Enable management protection and choose cmac, cmac-256, gmac or gmac-256")
        lines.append("group_mgmt_cipher=" + MGMT_CIPHERS[cipher])
    if "SAE" in method:
        pwe = row.get("sae-pwe", "both")
        if pwe not in ("hunting-and-pecking", "hash-to-element", "both"):
            raise ValueError("Use hash-to-element, hunting-and-pecking or both for SAE")
        lines.append("sae_pwe=" + str(("hunting-and-pecking", "hash-to-element", "both").index(pwe)))
        if "dh-groups" in row:
            groups = _items(row, "dh-groups")
            if not groups or set(groups) - {"19", "20", "21"}:
                raise ValueError("Choose comma-separated SAE groups from 19,20,21")
            lines.append("sae_groups=" + " ".join(groups))
        if "sae-anti-clogging-threshold" in row:
            threshold = _number(row, "sae-anti-clogging-threshold", 5, 0, 1024)
            lines.append(f"anti_clogging_threshold={threshold}")
    elif row.keys() & SAE_KEYS:
        raise ValueError("SAE options require WPA3 personal security")
    if _flag(row, "ft-enabled"):
        if method != "WPA-PSK" or row.get("disable-pmkid"):
            raise ValueError("Local FT requires WPA2-PSK and normal PMKID behavior")
        domain = _text(row, "ft-mobility-domain", "[a-fA-F0-9]{4}", "Use a four-digit hex mobility domain")
        if _flag(row, "ft-over-ds"):
            raise ValueError("Only over-the-air FT with locally generated keys is available")
        if "ft-nas-identifier" in row:
            lines.append("nas_identifier=" + _text(row, "ft-nas-identifier", r"[A-Za-z0-9_.-]{1,48}",
                                                   "Invalid fast transition NAS identifier"))
        elif mac:
            lines.append("nas_identifier=ap-" + _station(mac).replace(":", ""))
        deadline = _number(row, "ft-reassoc-deadline", 1000, 1000, 65535)
        lifetime = _number(row, "ft-r0-key-lifetime", 1209600, 60, 0x7fffffff)
        lines += ["mobility_domain=" + domain.lower(), "ft_psk_generate_local=1", "ft_over_ds=0",
                  f"reassociation_deadline={deadline}", f"ft_r0_key_lifetime={lifetime}"]
    elif row.keys() & FT_KEYS:
        raise ValueError("Enable FT before specifying fast-transition settings")
    return lines


TRANSITION = {"transition-threshold", "transition-threshold-time", "transition-request-period",
              "transition-threshold-period", "transition-request-count", "transition-time"}


def transitions(row):
    if not row.keys() & TRANSITION:
        return None
    if not (row.get("rrm") and row.get("wnm") and row.get("neighbor-group")):
        raise ValueError("Advisory transitions require RRM, WNM and an explicit local neighbor group")
    value = str(row.get("transition-threshold", ""))
    if not re.fullmatch(r"-[1-9][0-9]{1,2}", value) or not -110 <= int(value) <= -30:
        raise ValueError("Specify a transition threshold between -110 and -30 dBm")
    if row.get("transition-time", "unlimited") != "unlimited":
        raise ValueError("Choose unlimited for voluntary transitions")
    if {"transition-request-period", "transition-threshold-period"} <= row.keys():
        raise ValueError("Specify only one transition request period")

    def seconds(key, default, minimum):
        match = re.fullmatch(r"([1-9]\d{0,3})([sm]?)", str(row.get(key, default)))
        duration = int(match[1]) * (60 if match[2] == "m" else 1) if match else 0
        if not minimum <= duration <= 3600:
            raise ValueError(f"Use {minimum} to 3600 seconds for {key}")
        return duration

    period = "transition-threshold-period" if "transition-threshold-period" in row else "transition-request-period"
    return (int(value), seconds("transition-threshold-time", 10, 1), seconds(period, 30, 5),
            _number(row, "transition-request-count", 3, 1, 10))


def expiry(row):
    if "expires" not in row:
        return 0
    value = _text(row, "expires", r"20[2-9][0-9]-\d\d-\d\dT\d\d:\d\d:\d\dZ",
                  "Enter an absolute UTC expiry in YYYY-MM-DDTHH:MM:SSZ format")
    try:
        return int(datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    except ValueError:
        raise ValueError("Invalid UTC expiry date") from None


def steering(row):
    rrm, wnm = _flag(row, "rrm"), _flag(row, "wnm")
    if "neighbor-group" in row:
        _text(row, "neighbor-group", "[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", "Expected a simple neighbor group name")
        if not rrm:
            raise ValueError("Enable RRM to advertise local neighbors")
    transitions(row)
    return ([f"rrm_neighbor_report={rrm}", f"rrm_beacon_report={rrm}"] if rrm else []) + (
        ["bss_transition=1"] if wnm else [])


def validate(path, row, profile):
    if path == INTERWORK:
        interworking(row)
    elif path == AAA:
        # A profile without a server can be saved. Using it needs all of these, or a server in /radius. The network says
        # then whether there is accounting.
        radius({"address": "192.0.2.1", "src-address": "192.0.2.2", "nas-identifier": "none", "secret": "0" * 16, **row,
                **({"accounting": True} if "interim-update" in row and not row.get("address") else {})})
    elif path == STEER:
        steering(row)
    elif path == MULTI:
        _flag(row, "isolation")
        expiry(row)
        _text(row, "passphrase", r"[ -~]{12,63}", "Expected 12-63 printable ASCII characters for the extra key")
        if "mac-address" in row:
            _station(row["mac-address"])
        if "group" in row:
            _text(row, "group", "[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", "Use letters, digits, dots and dashes for the name of a group")
            if "security" in row:
                raise ValueError("Choose a group or one security profile for an extra key")
        elif not row.get("security"):
            raise ValueError("Choose the group of an extra key")
        else:
            extra_key(profile("security", row["security"]), row)


def extra_key(source, row):
    """Whether a security profile can have this key besides its own."""
    if (source.get("authentication-types") or "wpa2-psk") != "wpa2-psk" or source.get("ft-enabled"):
        raise ValueError("Extra keys require WPA2-PSK without fast transition")
    if source.get("passphrase") == row["passphrase"]:
        raise ValueError("Additional credentials must differ from the main key")


def additional(data, security):
    """The extra keys of a security profile: those that name it, and those of the group it names."""
    wanted = security.get("multi-passphrase-group")
    return [row for row in data.get("multi-passphrase", []) if not row.get("disabled")
            and (row["group"] == wanted if "group" in row else row["security"] == security.get("name"))]


OWN_KEY = "own"


def key_identifier(row):
    if not re.fullmatch(r"\*[0-9A-F]{8}", row[".id"]):
        raise ValueError("Invalid additional credential identifier")
    return "ors-" + row[".id"][1:]


def psk_lines(data, config, security, destination, dev, own):
    """The keys of a network: its own, additional ones and those of single stations ({address: passphrase}).
    Returns the lines for hostapd, the key file and the schedule for keys that expire."""
    def psk(row):
        return hashlib.pbkdf2_hmac("sha1", row["passphrase"].encode(), config["ssid"].encode(), 4096, 32).hex()

    entries = [*additional(data, security), *({"passphrase": key, "mac-address": mac, "own": True} for mac, key in own.items())]
    # Keep positional deadlines outside the PSK file. They apply equally to a
    # locally managed AP and to a CAP with a temporary controller assignment.
    now = time.time()
    if any("expires" in e for e in entries) and now < 1704067200:
        raise ValueError("Set the system clock before activating timed WiFi credentials")
    deadlines, lines = [], []
    for row in [security, *entries]:
        deadline = expiry(row)
        if deadline and deadline <= now:
            continue
        deadlines.append(deadline)
        label = "" if row is security else "keyid=" + (OWN_KEY if row.get("own") else key_identifier(row)) + " "
        lines.append(label + row.get("mac-address", "00:00:00:00:00:00") + " " + psk(row) + "\n")
    payload = "".join(lines)
    schedule = {"dev": dev, "deadlines": deadlines, "digest": hashlib.sha256(payload.encode()).hexdigest()}
    return ["wpa_psk_file=" + str(destination)], payload, json.dumps(schedule) if any(deadlines) else None


def directives(extra, binding=None, ssid=None):
    lines = []
    for key, compiler in (("aaa", radius), ("steering", steering), ("interworking", interworking)):
        if key in extra:
            lines.extend(compiler(extra[key], binding, ssid) if key == "aaa" else compiler(extra[key]))
    return lines
