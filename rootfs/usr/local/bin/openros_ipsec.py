# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""IPsec peers, identities and policies, carried out by a strongSwan process of our own."""
from contextlib import contextmanager
from copy import deepcopy
import base64
import fcntl
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

from openros_network import atomic
import openros_ike as ike
import openros_ipsec_dns as assigned_dns
import openros_names as names


BASE = "ip/ipsec/"
PROFILE = BASE + "profile"
PROPOSAL = BASE + "proposal"
PEER = BASE + "peer"
IDENTITY = BASE + "identity"
POLICY = BASE + "policy"
GROUP = BASE + "policy/group"
MODE = BASE + "mode-config"
KEY = BASE + "key"
ACTIVE = BASE + "active-peers"
# How many packets back a packet may be late.
REPLAY = 128
SA = BASE + "installed-sa"
STATS = BASE + "statistics"
SETTINGS = BASE + "settings"
STATE = Path("/etc/openros/ipsec.json")
RUN = Path("/run/openros-ipsec")
CONFIG = RUN / "swanctl.conf"
VICI = Path("/run/charon.vici")
CERTS = Path("/etc/openros/certs")
COUNTERS = {
    "in-errors": "XfrmInError", "in-buffer-errors": "XfrmInBufferError", "in-header-errors": "XfrmInHdrError",
    "in-no-states": "XfrmInNoStates", "in-state-protocol-errors": "XfrmInStateProtoError",
    "in-state-mode-errors": "XfrmInStateModeError", "in-state-sequence-errors": "XfrmInStateSeqError",
    "in-state-expired": "XfrmInStateExpired", "in-state-mismatches": "XfrmInStateMismatch",
    "in-state-invalid": "XfrmInStateInvalid", "in-template-mismatches": "XfrmInTmplMismatch",
    "in-no-policies": "XfrmInNoPols", "in-policy-blocked": "XfrmInPolBlock", "in-policy-errors": "XfrmInPolError",
    "out-errors": "XfrmOutError", "out-bundle-errors": "XfrmOutBundleGenError",
    "out-bundle-check-errors": "XfrmOutBundleCheckError", "out-no-states": "XfrmOutNoStates",
    "out-state-protocol-errors": "XfrmOutStateProtoError", "out-state-mode-errors": "XfrmOutStateModeError",
    "out-state-sequence-errors": "XfrmOutStateSeqError", "out-state-expired": "XfrmOutStateExpired",
    "out-policy-blocked": "XfrmOutPolBlock", "out-policy-dead": "XfrmOutPolDead", "out-policy-errors": "XfrmOutPolError",
}
EDIT = "add set remove"
SWITCH = EDIT + " enable disable"
SCHEMAS = {
    SETTINGS: ("set", "?enabled #ddos-cookie-threshold !running !status !connections !waiting-for-key !start-action"),
    PROFILE: (EDIT, "*name hash-algorithms prf-algorithms encryption-algorithm dh-group lifetime dpd-interval"),
    PROPOSAL: (SWITCH, "*name auth-algorithms encr-algorithms lifetime pfs-group ?disabled"),
    PEER: (SWITCH, "*name *address #port local-address profile exchange-mode ?passive ?send-initial-contact "
           "?disabled comment !connection !status"),
    IDENTITY: (SWITCH, "*peer !auth-method my-id remote-id secret !has-secret certificate remote-certificate key remote-key "
               "policy-template-group mode-configuration notrack-chain keymat-provider ppk-id ?disabled comment"),
    POLICY: (SWITCH + " move", "peer ?tunnel src-address src-port dst-address dst-port protocol ?template group action level "
             "ipsec-protocols proposal ?disabled comment !active !ph2-count !ph2-state !sa-src-address !sa-dst-address"),
    GROUP: (EDIT, "*name !identities !members !active-peers"),
    MODE: (EDIT, "*name ?responder address address-pool split-include split-dns static-dns ?system-dns #address-prefix-length "
           "src-address-list connection-mark use-responder-dns "
           "!members !pool-size !pool-online !pool-offline !assigned-addresses"),
    KEY: ("add set remove generate-key import-key export-public-key", "*name ~public-key #key-size algorithm "
          "!fingerprint !local !identities"),
    ACTIVE: ("remove kill-connections", "!id !state !connection !side !local-address !local-port !remote-address "
             "!remote-port !dynamic-address !uptime !last-seen !ph2-total !tx-bytes !rx-bytes !tx-packets !rx-packets "
             "!natt-peer !ppk !initiator-spi !responder-spi !tunnel"),
    SA: ("flush", "sa-type !spi !src-address !src-port !dst-address !dst-port !protocol !mode !state !auth-algorithm "
         "!encr-algorithm !encr-key-size !expires-in !add-lifetime !current-addtime !current-bytes "
         "!current-packets !replay-window"),
    STATS: ("", " ".join("!" + name for name in COUNTERS)),
}
SINGLE = {STATS, SETTINGS}
SECRET_FIELDS = {IDENTITY: {"secret"}, KEY: {"private"}}
HINTS = {
    SETTINGS: "strongSwan runs while an enabled peer has an identity and a policy. Switching this off stops all tunnels "
              "and removes the traffic protection rules. Use the firewall if traffic must remain blocked.",
    PROFILE: "How two peers protect their negotiation. Lists are offered to the other end in full. "
             "MD5, SHA-1, DES and DH groups below 2048 bits are refused.",
    PROPOSAL: "How the tunnel protects its traffic. GCM needs no authentication algorithm. pfs-group=none reuses the peers' key.",
    PEER: "Set the address or host name of the other endpoint, then add an identity and a policy for this peer. "
          "exchange-mode=ike2 is the default, main is IKEv1. Allow IKE, NAT traversal and ESP in the firewall.",
    POLICY: "Traffic between src-address and dst-address passes through the peer's tunnel or not at all. "
            "Set tunnel=yes for networks behind the endpoints. Each policy has an SA of its own. "
            "With template=yes an entry says what the identities of a group may have: networks within its own, its protocol and "
            "its proposal. One of the enabled templates of the group has to fit.",
    GROUP: "Limit the policies of the identities that name this group. Add its templates among the policies. Without one that is "
           "enabled, a group allows nothing.",
    MODE: "Select one host address, or an /ip pool or a private CIDR for the clients of a responder. A responder's remote selector must match "
          "the pool or host. Set up to eight split-include CIDRs within the opposite selector. Offer up to two "
          "protected DNS addresses, or with system-dns=yes those of this router that the tunnel carries.",
    KEY: "Generate ecdsa-p256, ecdsa-p384 or RSA (2048, 3072 or 4096 bits), or import one public PEM or DER base64 "
         "SubjectPublicKeyInfo. Set renames a key and updates identity references. Verify fingerprints separately.",
    IDENTITY: "notrack-chain adds rules to a chain of /ip firewall raw that keep the traffic of the policies out of connection tracking. "
              "Use a unique random secret of 32–128 printable ASCII characters, a certificate, or a local key and the pinned "
              "remote-key. IDs default to the endpoint addresses. They may be an IP address, a DNS name, "
              "user-fqdn:name@host or key-id:text. The secret is write-only.",
    ACTIVE: "Established IKEv2 connections reported by local strongSwan. Kill connections closes them all. Initiators connect again.",
    SA: "The keys in use, one entry per direction. Flush replaces them.",
    STATS: "Inbound policy and state errors and outbound bundle counters from the Linux XFRM subsystem.",
}
DEFAULTS = {
    PROFILE: {"hash-algorithms": "sha256", "prf-algorithms": "sha256", "encryption-algorithm": "aes-256",
              "dh-group": "ecp256", "lifetime": "8h", "dpd-interval": "30s"},
    PROPOSAL: {"auth-algorithms": "sha256", "encr-algorithms": "aes-256-gcm", "pfs-group": "ecp256", "lifetime": "1h",
               "disabled": False},
    PEER: {"profile": "default", "exchange-mode": "ike2", "passive": False, "send-initial-contact": True, "disabled": False},
    IDENTITY: {"disabled": False},
    POLICY: {"tunnel": False, "src-port": "any", "dst-port": "any", "protocol": "all", "action": "encrypt",
             "level": "require", "ipsec-protocols": "esp", "proposal": "default", "disabled": False},
    MODE: {"responder": False, "use-responder-dns": "exclusively"},
    GROUP: {},
    KEY: {},
}
# Entries that every router has, with fixed identifiers.
BUILT_IN = {PROFILE: "*00000001", PROPOSAL: "*00000002", GROUP: "*00000003"}
INITIAL = {
    PROFILE: {"hash-algorithms": "sha256", "prf-algorithms": "auto", "encryption-algorithm": "aes-256,aes-192,aes-128",
              "dh-group": "ecp256,modp2048", "lifetime": "1d", "dpd-interval": "30s"},
    PROPOSAL: {"auth-algorithms": "sha256", "encr-algorithms": "aes-256-gcm,aes-128-gcm,aes-256-cbc,aes-128-cbc",
               "pfs-group": "modp2048", "lifetime": "30m"},
    GROUP: {},
}
FIELDS = {
    PROFILE: {"name"},
    PROPOSAL: {"name"},
    PEER: {"name", "address", "local-address", "port", "comment"},
    IDENTITY: {"peer", "my-id", "remote-id", "secret", "comment", "key", "remote-key", "certificate", "remote-certificate",
               "policy-template-group", "mode-configuration", "notrack-chain", "keymat-provider", "ppk-id"},
    POLICY: {"peer", "src-address", "dst-address", "comment"},
    GROUP: {"name"},
    MODE: {"name", "address", "address-pool", "pool-range", "system-dns", "system-servers",
           "address-prefix-length", "split-include", "split-dns", "static-dns", "src-address-list", "connection-mark"},
    KEY: {"name", "public-key", "private"},
}
FLAGS = {"disabled", "responder", "system-dns", "passive", "send-initial-contact", "tunnel", "template"}
# The templates stand among the policies, as both have one order. The entries of a template and what a new one has.
TEMPLATE = "template"
FRESH = {"template": True, "group": "default", "src-address": "::/0", "dst-address": "::/0", "protocol": "all",
         "proposal": "default", "disabled": False}
# Properties that an empty value removes, and the entries that name another one.
OPTIONAL = {
    PEER: ("local-address", "port", "comment"),
    IDENTITY: tuple(sorted(FIELDS[IDENTITY] - {"peer"})),
    POLICY: ("comment",),
    MODE: ("static-dns", "split-include", "split-dns", "address", "address-pool", "address-prefix-length", "src-address-list",
           "connection-mark"),
}
REFERENCES = {
    PROFILE: ((PEER, "profile"),), PROPOSAL: ((POLICY, "proposal"),),
    PEER: ((IDENTITY, "peer"), (POLICY, "peer")), GROUP: ((IDENTITY, "policy-template-group"), (POLICY, "group")),
    MODE: ((IDENTITY, "mode-configuration"),), KEY: ((IDENTITY, "key"), (IDENTITY, "remote-key")),
}
GROUPS = ("ecp256", "ecp384", "ecp521", "x25519", "modp2048", "modp3072", "modp4096", "modp6144", "modp8192")
CIPHERS = {"aes-256": "aes256", "aes-192": "aes192", "aes-128": "aes128"}
HASHES = ("sha256", "sha384", "sha512")
ESP = {f"aes-{bits}-{mode}": f"aes{bits}{suffix}" for mode, suffix in (("gcm", "gcm16"), ("cbc", ""), ("ctr", "ctr"))
       for bits in (256, 192, 128)}
ESP_HASHES = ("sha256", "sha512")
WEAK = {"md5", "sha1", "null", "des", "3des", "blowfish", "modp768", "modp1024", "modp1536"}
RSA_SIZES = (2048, 3072, 4096)
PROTOCOLS = {"all": 0, "icmp": 1, "igmp": 2, "ggp": 3, "ip-encap": 4, "st": 5, "tcp": 6, "egp": 8, "pup": 12, "udp": 17, "hmp": 20,
             "xns-idp": 22, "rdp": 27, "iso-tp4": 29, "dccp": 33, "xtp": 36, "ddp": 37, "idpr-cmtp": 38, "ipv6-encap": 41,
             "ipv6-route": 43, "ipv6-frag": 44, "rsvp": 46, "gre": 47, "ipsec-esp": 50, "ipsec-ah": 51, "icmpv6": 58, "ipv6-nonxt": 59,
             "ipv6-opts": 60, "rspf": 73, "vmtp": 81, "ospf": 89, "ipip": 94, "etherip": 97, "encap": 98, "pim": 103, "vrrp": 112,
             "l2tp": 115, "sctp": 132, "udp-lite": 136}
SA_CIPHERS = {"AES_CBC": "aes-cbc", "AES_CTR": "aes-ctr", "AES_GCM_16": "aes-gcm"}
SA_HASHES = {"HMAC_SHA2_256_128": "sha256", "HMAC_SHA2_512_256": "sha512"}


def _interval(value, minimum, maximum):
    match = re.fullmatch(r"(?:(\d{1,3})d)?(?:(\d{1,4})h)?(?:(\d{1,5})m)?(?:(\d{1,6})s?)?", value)
    if match and value:
        seconds = sum(int(part or 0) * unit for part, unit in zip(match.groups(), (86400, 3600, 60, 1)))
        if minimum <= seconds <= maximum:
            return seconds
    raise ValueError(f"Expected a duration between {minimum} and {maximum} seconds, such as 30m or 8h")


def _dpd(profile):
    value = profile["dpd-interval"]
    return 0 if value in ("0", "0s", "disable-dpd") else _interval(value, 2, 3600)


def _endpoint(value):
    if "%" in value:
        raise ValueError("Scoped addresses cannot be used as IPsec endpoints")
    addr = ipaddress.ip_address(value)
    if addr.is_unspecified or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
        raise ValueError("Expected a unicast IPsec endpoint")
    return addr


def _host_name(value):
    if len(value) > 253 or "." not in value or not all(
            re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part) for part in value.split(".")):
        raise ValueError("Invalid IPsec host name")
    return value.lower()


# The address of the peer that stands for all clients of a server of this router. Only a tunnel can ask for one.
ANYONE = "0.0.0.0/0"


def _remote(value):
    """The other endpoint: an address, or a DNS name. The daemon only gets the address that was found for it."""
    if not value:
        raise ValueError("Set the address of the other endpoint")
    if value == ANYONE:
        return "%any"
    value = value.removesuffix("/32").removesuffix("/128")
    if "/" in value:
        raise ValueError("An IPsec peer has one known address. A whole network of peers is not supported")
    if names.is_name(value):
        return value.lower().rstrip(".")
    return _endpoint(value)


def _named(end):
    return end == "%any" or names.is_name(end)


def _family(peer):
    """What the name of a peer has to stand for: an address of the family of its local address, or of any."""
    return _endpoint(peer["local-address"]).version if "local-address" in peer else 0


def _selector(value):
    if "/" not in value or "%" in value:
        raise ValueError("Specify a network with an explicit prefix length")
    network = ipaddress.ip_network(value)
    if not network.prefixlen or network.is_multicast or network.is_loopback or network.is_link_local:
        raise ValueError("Specify a non-default unicast subnet for the tunnel")
    return network


def _auth_id(value):
    # Restrict IKE identities to concrete IPs, DNS labels, mail names or key IDs. Wildcards,
    # quotes, line breaks, config delimiters and swanctl expansion syntax are excluded.
    kind, sep, rest = value.partition(":")
    if value == "auto":
        return None
    if sep and kind == "address":
        return str(_endpoint(rest))
    if sep and kind == "user-fqdn":
        user, at, host = rest.partition("@")
        if not at or not re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", user):
            raise ValueError("Invalid IPsec user name")
        return f"{user}@{_host_name(host)}"
    if sep and kind == "key-id":
        if not re.fullmatch(r"[ -~]{1,64}", rest):
            raise ValueError("Invalid IPsec key ID")
        return "@#" + rest.encode("ascii").hex()
    if sep and kind == "fqdn":
        return "@" + _host_name(rest)
    if any(c.isalpha() for c in value) and "." in value and ":" not in value:
        return "@" + _host_name(value)
    return str(_endpoint(value))


def _ids(peer, identity):
    """Both identities, or None where the daemon takes it from the address or the certificate. The key of a tunnel is for its
    address, and a server behind address translation tells another one as its name."""
    here = identity.get("my-id", "auto" if "certificate" in identity else peer.get("local-address", "auto"))
    if identity.get("dynamic"):
        return _auth_id(here), None
    there = identity.get("remote-id", "auto")
    if there == "auto" and "certificate" not in identity and peer["address"] != ANYONE:
        there = peer["address"].removesuffix("/32").removesuffix("/128")
        if _named(there):
            # Nobody connects to a peer without an address. With one, the address is what the other end has to show.
            return _auth_id(here), "@" + _remote(there)
    return _auth_id(here), _auth_id(there)


def _spki(key):
    from cryptography.hazmat.primitives import serialization as ser
    return key.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)


def _generate(row, algorithm, size):
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    if not algorithm:
        algorithm = {256: "ecdsa-p256", 384: "ecdsa-p384"}.get(size or 256, "rsa")
    if algorithm == "rsa" and (size is None or size in RSA_SIZES):
        key = rsa.generate_private_key(public_exponent=65537, key_size=size or 3072)
    elif algorithm in ("ecdsa-p256", "ecdsa-p384") and size in (None, int(algorithm[-3:])):
        key = ec.generate_private_key(ec.SECP384R1() if algorithm.endswith("384") else ec.SECP256R1())
    else:
        raise ValueError("Select ECDSA P-256 or P-384, or RSA with 2048, 3072 or 4096 bits")
    der = key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    row["private"] = base64.b64encode(der).decode("ascii")
    row["public-key"] = base64.b64encode(_spki(key.public_key())).decode("ascii")


def _algorithm(public):
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    if isinstance(public, ec.EllipticCurvePublicKey) and isinstance(public.curve, (ec.SECP256R1, ec.SECP384R1)):
        return "ecdsa-p" + str(public.key_size)
    if (isinstance(public, rsa.RSAPublicKey) and public.key_size in RSA_SIZES
            and public.public_numbers().e == 65537):
        return "rsa"
    raise ValueError("Unsupported public key")


def _decode_key(row):
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization as ser
    try:
        public_der = base64.b64decode(row["public-key"], validate=True)
        public = ser.load_der_public_key(public_der)
        _algorithm(public)
        if public_der != _spki(public):
            raise ValueError
        private = None
        if "private" in row:
            der = base64.b64decode(row["private"], validate=True)
            private = ser.load_der_private_key(der, password=None)
            if (_spki(private.public_key()) != public_der
                    or der != private.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())):
                raise ValueError
    except (ValueError, TypeError, UnsupportedAlgorithm, KeyError):
        raise ValueError("Invalid or unsupported IPsec key or key pair") from None
    return public, private


def _dns(row):
    if "static-dns" not in row:
        return []
    servers = [_endpoint(item.strip()) for item in row["static-dns"].split(",")]
    if not row["responder"] or len(servers) > 2 or len(set(servers)) != len(servers):
        raise ValueError("Only responders can offer up to two distinct DNS servers")
    return servers


def _offered(index, mode):
    """The DNS servers a client gets. One of this router's own is left out where a tunnel does not carry it."""
    if not mode.get("system-dns"):
        return _dns(mode)
    reach = [_prefixes(mode["split-include"])] if mode.get("split-include") else [
        [_selector(policy["src-address"]) for policy in _policies(index, index[PEER][identity["peer"]])]
        for identity in index[IDENTITY].values() if identity.get("mode-configuration") == mode["name"]]
    servers = [ipaddress.ip_address(item) for item in mode.get("system-servers", "").split(",") if item]
    return [server for server in servers if all(any(server in net for net in nets) for nets in reach)][:2]


def _own_servers():
    from openros_network import load
    return ",".join(load()["dns"].get("servers", []))


def _domains(row):
    """The domains whose names a client asks the offered DNS servers for."""
    names = [item.strip().lower() for item in row.get("split-dns", "").split(",")] if row.get("split-dns") else []
    part = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?"
    if (names and not row["responder"] or len(names) > 8 or len(set(names)) != len(names)
            or any(len(name) > 253 or not re.fullmatch(rf"{part}(?:\.{part})*", name) for name in names)):
        raise ValueError("Only responders can offer split-dns, with up to eight different domains")
    return names


def _mask(row):
    """The network mask a client is told, or none when nobody chose one."""
    if "address-prefix-length" not in row:
        if "pool-range" not in row:
            return None
        row = {**row, "address-prefix-length": "24"}
    length = str(row["address-prefix-length"])
    version = _virtual(row).version
    if not re.fullmatch("[0-9]{1,3}", length) or not 1 <= int(length) <= (32 if version == 4 else 128):
        raise ValueError("Choose a prefix length the address can have")
    return str(ipaddress.IPv4Network((0, int(length))).netmask) if version == 4 else None


def _prefixes(raw):
    items = [_selector(value.strip()) for value in raw.split(",")]
    if len(items) > 8 or any(a.version == b.version and a.overlaps(b)
                             for i, a in enumerate(items) for b in items[i+1:]):
        raise ValueError("Choose up to eight disjoint IPsec prefixes")
    return items


def _ends(template):
    """The networks of a template for either end. The usual ::/0 stands for every address, also those of IPv4."""
    found = [[ipaddress.ip_network(value)] if value in ("::/0", "0.0.0.0/0") else _prefixes(value)
             for value in (template["src-address"], template["dst-address"])]
    here, there = ({4, 6} if str(nets[0]) == "::/0" else {net.version for net in nets} for nets in found)
    if not here & there:
        raise ValueError("Both ends of a policy template need addresses of the same family")
    return found


def _tidy(template):
    """Write every address of the one end as the family of the other end needs it, and a host with its length."""
    for key in ("src-address", "dst-address"):
        hosts = [value.strip() for value in (template[key] or "::/0").split(",")]
        template[key] = ",".join(value if "/" in value else str(ipaddress.ip_network(value)) for value in hosts)
    for key, other in (("src-address", "dst-address"), ("dst-address", "src-address")):
        if template[key] == "::/0" and ":" not in template[other]:
            template[key] = "0.0.0.0/0"


def _limits(tables):
    """The templates of settings that kept the limits in the groups, one set in each. None of them allows more than its group did."""
    groups = {row["peer"]: row["policy-template-group"] for row in tables[IDENTITY] if "policy-template-group" in row}
    here = next((row for row in tables[POLICY] if row[".id"] == BUILT_IN_TEMPLATE), None)
    usual = here or {".id": BUILT_IN_TEMPLATE, **FRESH}
    found = [] if here else [usual]
    for group in tables[GROUP]:
        limits = {key: group.pop(key) for key in ("src-address", "dst-address", "proposal") if key in group}
        if group["name"] == "default":
            if not limits:
                continue
            usual["disabled"] = True
        elif here and not limits:
            continue
        # A group without a proposal allowed each one. Those that its members use stay allowed.
        used = [limits["proposal"]] if "proposal" in limits else dict.fromkeys(["default", *(
            policy["proposal"] for policy in tables[POLICY] if groups.get(policy.get("peer")) == group["name"])])
        for number, proposal in enumerate(used):
            row = {".id": _template_id(group, proposal if number or group["name"] == "default" else ""), **FRESH,
                   "group": group["name"], **limits, "proposal": proposal}
            _tidy(row)
            try:
                _ends(row)
            except ValueError:
                # The networks of its two ends had nothing in common, so it allowed nothing.
                row.update({"src-address": "::/0", "dst-address": "::/0", "disabled": True})
            found.append(row)
    return found


def _allows(template, policy):
    if (template["disabled"] or template["proposal"] != policy["proposal"] and not _untouched(template)
            or _protocol(template["protocol"]) not in (0, _protocol(policy["protocol"]))):
        return False
    return all(any(str(bound) == "::/0" or bound.version == net.version and net.subnet_of(bound) for bound in bounds)
               for net, bounds in zip((_selector(policy["src-address"]), _selector(policy["dst-address"])), _ends(template)))


def _untouched(template):
    """The template that every router has sets no limits while it is as it came. Its proposal is then only the usual one."""
    return template[".id"] == BUILT_IN_TEMPLATE and all(template[key] == value for key, value in FRESH.items())


def _unfit(index, identity, policy):
    """What keeps a policy out of the group that the identity of its peer names, in words, or None."""
    name = identity.get("policy-template-group")
    if name is None or any(row["group"] == name and _allows(row, policy) for row in index[TEMPLATE].values()):
        return None
    return (f"no enabled template of the policy group {name} allows {policy['src-address']} to {policy['dst-address']} "
            f"with the proposal {policy['proposal']}")


def unfit(values):
    """The same for a policy that is not saved yet."""
    with _locked() as data:
        index = validate_settings(data)
    try:
        return _unfit(index, index[IDENTITY].get(values.get("peer"), {}), {**DEFAULTS[POLICY], **values})
    except (KeyError, ValueError):
        return None  # Saving it tells what is wrong.


def _span(mode):
    """The first and the last address of a pool with a name."""
    first, last = map(ipaddress.IPv4Address, mode["pool-range"].split("-"))
    if int(last) - int(first) not in range(4096):
        raise ValueError("Use an address pool of up to 4096 addresses")
    return first, last


def _resolve(mode):
    """Keep the range of an address pool with a name, so that the tunnels never wait for the settings of the pools."""
    from openros_access import _pools
    mode.pop("pool-range", None)
    name = mode.get("address-pool", "/")
    if "/" not in name:
        ranges = _pools().get(name, ())
        if not ranges:
            raise ValueError("Choose an address pool that exists and that no DHCP server uses")
        if len(ranges) != 1:
            raise ValueError("Choose an address pool with one range")
        mode["pool-range"] = "-".join(map(str, ranges[0]))


def _virtual(mode):
    if bool(mode.get("address")) == bool(mode.get("address-pool")):
        raise ValueError("Use one address or one responder address-pool")
    if mode.get("address"):
        return ipaddress.ip_network(_endpoint(mode["address"]))
    ends = _span(mode) if "pool-range" in mode else None
    # A pool with a name stands for the smallest network around it.
    network = (ipaddress.ip_network((int(ends[0]), 32 - (int(ends[0]) ^ int(ends[1])).bit_length()), strict=False) if ends
               else _selector(mode["address-pool"]))
    private = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16") if network.version == 4 else ("fc00::/7",)
    if (not mode["responder"] or not ends and not 4 <= network.num_addresses <= 4096
            or not any(network.subnet_of(ipaddress.ip_network(n)) for n in private)):
        raise ValueError("Use a responder pool of 4 to 4096 private IPv4 or unique-local IPv6 addresses")
    return network


def _choices(value, allowed, label):
    """A list of algorithms, strongest use left to the peers, without the ones that are broken."""
    items = [item.strip() for item in value.split(",")] if value else []
    wrong = [item for item in items if item not in allowed]
    if wrong or len(set(items)) != len(items):
        weak = ", ".join(item for item in wrong if item in WEAK)
        raise ValueError(f"{weak} is not secure. {label}: " + ", ".join(allowed) if weak else
                         f"{label}: " + ", ".join(allowed))
    return items


def _port(value):
    if value in ("any", "0"):
        return 0
    if not re.fullmatch(r"[0-9]{1,5}", value) or not 0 < int(value) < 65536:
        raise ValueError("Expected one port number or any")
    return int(value)


def _protocol(value):
    if value in PROTOCOLS:
        return PROTOCOLS[value]
    if not re.fullmatch(r"[1-9][0-9]{0,2}", value) or int(value) > 254:
        raise ValueError("Expected a protocol name or a number from 1 to 254")
    return int(value)


def _pair(policy):
    anyone = policy.get("dynamic") and policy["dst-address"] == ANYONE
    there = ipaddress.ip_network(ANYONE) if anyone else _selector(policy["dst-address"])
    if policy.get("dynamic") and not policy["src-address"]:
        # The tunnel has no address of its own, and the way to the other end decides.
        return ipaddress.ip_network("::/0" if there.version == 6 else "0.0.0.0/0"), there
    return _selector(policy["src-address"]), there


def _meets(a, b):
    """Whether some traffic falls under both policies."""
    for side in (0, 1):
        x, y = _pair(a)[side], _pair(b)[side]
        if x.version != y.version or not x.overlaps(y):
            return False
    if _protocol(a["protocol"]) and _protocol(b["protocol"]) and _protocol(a["protocol"]) != _protocol(b["protocol"]):
        return False
    return all(not _port(a[key]) or not _port(b[key]) or _port(a[key]) == _port(b[key])
               for key in ("src-port", "dst-port"))


def _validate_row(path, row):
    fields, usual = ({"comment"}, FRESH) if path == TEMPLATE else (FIELDS[path], DEFAULTS[path])
    if (not isinstance(row, dict) or row.keys() - fields - usual.keys() - {".id"}
            or usual.keys() - row.keys() or ".id" not in row):
        raise ValueError("Invalid IPsec row")
    for key, value in row.items():
        if key in FLAGS:
            if type(value) is not bool:
                raise ValueError(f"Expected {key}=yes or {key}=no")
        elif (not isinstance(value, str) or not value.isprintable() or len(value) >
              (4096 if path == KEY and key in ("public-key", "private") else
               512 if key in ("split-include", "src-address", "dst-address") else 256)):
            raise ValueError("Invalid IPsec field")
    if not re.fullmatch(r"\*[0-9A-F]{8}", row[".id"]):
        raise ValueError("Invalid IPsec ID")
    if path not in (IDENTITY, POLICY, TEMPLATE) and not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}", row.get("name", "")):
        raise ValueError("Invalid IPsec profile, proposal or peer name")
    if path == PROFILE:
        for key, allowed, label in (("encryption-algorithm", CIPHERS, "Encryption"), ("dh-group", GROUPS, "DH groups")):
            if not _choices(row[key], allowed, label):
                raise ValueError(f"{label}: choose at least one of " + ", ".join(allowed))
        if len(_choices(row["hash-algorithms"], HASHES, "Hash")) != 1:
            raise ValueError("Hash: choose one of " + ", ".join(HASHES))
        if row["prf-algorithms"] != "auto" and len(_choices(row["prf-algorithms"], HASHES, "PRF")) != 1:
            raise ValueError("PRF: choose auto or one of " + ", ".join(HASHES))
        _interval(row["lifetime"], 600, 86400)
        _dpd(row)
    elif path == PROPOSAL:
        ciphers = _choices(row["encr-algorithms"], ESP, "Encryption")
        hashes = _choices(row["auth-algorithms"], ESP_HASHES, "Authentication")
        if not ciphers or not hashes and not all(cipher.endswith("gcm") for cipher in ciphers):
            raise ValueError("Choose an encryption algorithm, and an authentication algorithm for all but GCM")
        if row["pfs-group"] != "none" and len(_choices(row["pfs-group"], GROUPS, "PFS group")) != 1:
            raise ValueError("PFS group: choose none or one of " + ", ".join(GROUPS))
        _interval(row["lifetime"], 300, 86400)
    elif path == PEER:
        if row.get("address") == ANYONE:
            raise ValueError("An IPsec peer has one known address. The server of L2TP takes all clients with its ipsec-secret")
        remote = _remote(row.get("address", ""))
        local = _endpoint(row["local-address"]) if "local-address" in row else None
        if local and not isinstance(remote, str) and (local.version != remote.version or local == remote):
            raise ValueError("Specify distinct IPsec endpoints of the same address family")
        if row["exchange-mode"] not in ("ike2", "main"):
            raise ValueError("Exchange mode: choose ike2 or main. Aggressive mode exposes the pre-shared key")
        if "port" in row and not _port(row["port"]):
            raise ValueError("Expected the port of the other endpoint")
    elif path == POLICY:
        if not row.get("src-address") or not row.get("dst-address"):
            raise ValueError("Set the source and the destination network of the policy")
        src, dst = _pair(row)
        if src.version != dst.version or src.overlaps(dst):
            raise ValueError("Specify non-overlapping source and destination networks of the same address family")
        ports = _port(row["src-port"]), _port(row["dst-port"])
        if any(ports) and _protocol(row["protocol"]) not in (6, 17):
            raise ValueError("Ports need protocol=tcp or protocol=udp")
        if row["action"] != "encrypt":
            raise ValueError("Only action=encrypt is supported. Use a firewall rule to block or permit other traffic")
        if row["level"] not in ("require", "unique"):
            raise ValueError("Level: choose require or unique. Level use would let the traffic out unprotected")
        if row["ipsec-protocols"] != "esp":
            raise ValueError("Only ipsec-protocols=esp is supported")
    elif path == KEY:
        _decode_key(row)
    elif path == TEMPLATE:
        _ends(row)
        _protocol(row["protocol"])
    elif path == GROUP:
        pass
    elif path == MODE:
        _virtual(row)
        if "split-include" in row:
            _prefixes(row["split-include"])
        _dns(row)
        _domains(row)
        _mask(row)
        if row["use-responder-dns"] not in ("no", "yes", "exclusively"):
            raise ValueError("use-responder-dns: choose no, yes or exclusively")
        for field, what in (("src-address-list", "address list"), ("connection-mark", "connection mark")):
            if field in row:
                from openros_firewall_rules import label
                label(row[field], what)
                if row["responder"]:
                    raise ValueError(f"{field} is for the end that asks for an address, with responder=no")
                if row[field] != "no-mark" and _virtual(row).version != 4:
                    raise ValueError(f"{field} translates IPv4 addresses. Use it with an IPv4 address")
    else:
        secret = row.get("secret", "")
        if "keymat-provider" in row or "ppk-id" in row:
            from openros_keymat import TOKEN
            if not TOKEN.fullmatch(row.get("ppk-id", "")) or not TOKEN.fullmatch(row.get("keymat-provider", "")):
                raise ValueError("Specify both keymat-provider and the paired PPK ID")
        if "certificate" in row or "remote-certificate" in row:
            if {"secret", "key", "remote-key"} & row.keys() or not row.get("certificate"):
                raise ValueError("Select the router's own certificate without a shared secret or key")
            for key in ("certificate", "remote-certificate"):
                if key in row and not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,95}", row[key]):
                    raise ValueError("Invalid certificate name")
            if "remote-certificate" not in row and _auth_id(row.get("remote-id", "auto")) is None:
                raise ValueError("Set remote-certificate or remote-id, to know the other endpoint by its certificate")
        elif "key" in row or "remote-key" in row:
            if "secret" in row or not row.get("key") or not row.get("remote-key"):
                raise ValueError("Select a local key and remote-key without a shared secret")
        elif not re.fullmatch(r"[ -~]{32,128}", secret) or not secret.strip():
            raise ValueError("Supply a unique pre-shared key of 32–128 printable ASCII characters")
        for key in ("my-id", "remote-id"):
            if key in row:
                _auth_id(row[key])
        if "notrack-chain" in row:
            from openros_firewall_rules import label
            label(row["notrack-chain"], "chain")


# ---- tunnels with a secret of their own ----
def _seal(kind, *ends):
    """The identifier of an entry that a tunnel asks for. It stays when the tunnel gets another name."""
    return "*" + hashlib.sha256("/".join(("tunnel", kind, *ends)).encode()).hexdigest()[:8].upper()


def _asked(data):
    """The tunnels with an ipsec-secret and the addresses of their other ends: those that were given one, those that a name
    has now, and the other ones of the names that are just moving."""
    given, found, moving = [], [], []
    for name, item in sorted(((name, item) for table in data.get("tunnels", {}).values() for name, item in table.items()),
                             key=lambda pair: pair[0]):
        if not names.is_name(item["remote"]):
            given.append((name, item))
            continue
        for look, place in ((names.current, found), (names.former, moving)):
            address = look(item["remote"], item.get("family", 4))
            if address:
                place.append((name, {**item, "remote": address}))
    return given, found, moving


def _sealed(tunnels):
    """What the tunnels with an ipsec-secret ask for: {path: entries}. All tunnels between the same two ends share a peer."""
    rows, owners = {PEER: [], IDENTITY: [], POLICY: []}, {}
    for name, item in tunnels:
        here, there = (str(_endpoint(item[side])) if item.get(side) else "" for side in ("local", "remote"))
        owner, secret = owners.setdefault((here, there), (name, item["secret"]))
        if secret != item["secret"]:
            raise ValueError(f"{owner} and {name} have the same two ends, so they need the same ipsec-secret")
        if owner == name:
            # The other end may be a router that starts these with IKEv1 only.
            rows[PEER].append({".id": _seal("peer", here, there), **DEFAULTS[PEER], "name": name, "address": there or ANYONE, "passive": not there,
                               **({"local-address": here} if here else {}), "exchange-mode": "main", "dynamic": True})
            rows[IDENTITY].append({".id": _seal("identity", here, there), **DEFAULTS[IDENTITY], "peer": name, "secret": secret,
                                   "dynamic": True})
        size = "/128" if ":" in there else "/32"
        for protocol in item["protocols"]:
            # The port belongs to the server, which is this router when anyone may call.
            rows[POLICY].append({".id": _seal("policy", here, there, protocol, item["port"]), **DEFAULTS[POLICY], "peer": owner,
                                 "src-address": here and here + size, "dst-address": there + size if there else ANYONE,
                                 "protocol": protocol, "dst-port" if there else "src-port": item["port"], "dynamic": True})
    # Tunnels of one kind between the same ends share the policy too.
    rows[POLICY] = list({row[".id"]: row for row in rows[POLICY]}.values())
    return rows


def _check_tunnels(tables):
    if not isinstance(tables, dict) or not all(isinstance(table, dict) for table in tables.values()):
        raise ValueError("Invalid IPsec tunnels")
    for table in tables.values():
        for name, item in table.items():
            # A tunnel that moves has its former ends under its name and a "~" until it is there.
            if (not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}~?", name) or not isinstance(item, dict)
                    or item.keys() - {"local", "family", "optional"} != {"secret", "remote", "protocols", "port"}
                    or item.get("optional", True) is not True
                    or item.get("family", 6) not in (4, 6)
                    or not isinstance(item["protocols"], list) or set(item["protocols"]) - PROTOCOLS.keys()):
                raise ValueError("Invalid IPsec tunnel")
            _port(item["port"])
            if not re.fullmatch(r"[ -~]{32,128}", item["secret"]) or not item["secret"].strip():
                raise ValueError("Use an ipsec-secret of 32–128 printable ASCII characters")


def moving(before, after):
    """The tunnels while a change is under way. Neither the former ends nor the new ones are ever without protection."""
    def ends(item):
        return item["remote"], item.get("local")
    former = {name + "~": item for name, item in before.items() if name in after and ends(item) != ends(after[name])}
    return {**former, **before, **after}


def tunnels(kind, wanted):
    """Protect the tunnels of one kind that have an ipsec-secret, and no others of that kind.

    wanted: {name: {"secret", "remote", "protocols", "port", "local", "family", "optional"}}. Without a remote it is a server
    for any client, and an optional one takes clients without IPsec too. A remote with a name is protected at the addresses
    that openros_names has for it."""
    if not wanted and not STATE.exists():
        return
    with _locked() as before:
        tables = {**before.get("tunnels", {}), kind: wanted}
        if not wanted:
            del tables[kind]
        if tables == before.get("tunnels", {}):
            return
        updated = {**deepcopy(before), "tunnels": tables}
        if not tables:
            del updated["tunnels"]
        _commit(before, updated)


def _check_policy(peer, policy):
    local, remote = _pair(policy)
    there = _remote(peer["address"])
    if policy["tunnel"]:
        return
    here = peer.get("local-address")
    if (local.num_addresses != 1 or remote.num_addresses != 1 or here and _endpoint(here) != local.network_address
            or not isinstance(there, str) and there != remote.network_address):
        raise ValueError("Without tunnel=yes a policy protects only traffic between the two endpoints. "
                         "Set tunnel=yes to connect the networks behind them")


def _check_identity(index, peer, identity, policies):
    if "key" in identity:
        local = index[KEY].get(identity["key"])
        remote = index[KEY].get(identity["remote-key"])
        if not local or "private" not in local or not remote or "private" in remote:
            raise ValueError("Choose a generated local IPsec key and an imported remote public key")
        if None in _ids(peer, identity):
            raise ValueError("Set local-address on the peer, or my-id on the identity, to use a key")
    if peer["exchange-mode"] == "main" and {"mode-configuration", "ppk-id"} & identity.keys():
        raise ValueError("Mode configuration and PPK need a peer with exchange-mode=ike2")
    if "notrack-chain" in identity and policies and all(_pair(policy)[0].version == 6 for policy in policies):
        raise ValueError("notrack-chain makes rules for IPv4, and all policies of this peer are for IPv6")
    if "policy-template-group" in identity:
        if identity["policy-template-group"] not in index[GROUP]:
            raise ValueError("Choose an existing policy group")
        for policy in policies:
            if not policy["disabled"] and (reason := _unfit(index, identity, policy)):
                raise ValueError(reason[0].upper() + reason[1:])
    if "mode-configuration" in identity:
        mode = index[MODE].get(identity["mode-configuration"])
        if not mode:
            raise ValueError("Choose an existing IPsec mode configuration")
        host, subnet = ("dst-address", "src-address") if mode["responder"] else ("src-address", "dst-address")
        for policy in policies:
            virtual, side = _virtual(mode), _selector(policy[host])
            if side != virtual and not ("pool-range" in mode and side.version == 4 and virtual.subnet_of(side)):
                raise ValueError(f"The policy's {host} must equal the VIP or address pool")
            scope = _selector(policy[subnet])
            protected = _prefixes(mode["split-include"]) if mode.get("split-include") else [scope]
            if any(net.version != scope.version or not net.subnet_of(scope) for net in protected):
                raise ValueError(f"IPsec split-include must stay within the policy's {subnet}")
            if any(not any(server in net for net in protected) for server in _dns(mode)):
                raise ValueError("The offered DNS servers must be within the protected local network")


def _upgrade(data):
    """Bring saved settings to the current layout, and add the entries that every router has."""
    data = deepcopy(data)
    tables = data["tables"]
    for path in FIELDS:
        tables.setdefault(path, [])
    # Peers once held their only policy themselves, and nothing ran before the service was switched on.
    old = [peer for peer in tables[PEER] if "local-ts" in peer]
    data.setdefault("enabled", not old)
    for peer in old:
        name = hashlib.sha256(b"policy" + peer[".id"].encode()).hexdigest()[:8].upper()
        tables[POLICY].append({".id": "*" + name, "peer": peer["name"], "src-address": peer.pop("local-ts"),
                               "dst-address": peer.pop("remote-ts"), "proposal": peer.pop("proposal"), "tunnel": True})
    for path, number in BUILT_IN.items():
        if not any(row.get("name") == "default" for row in tables[path]):
            tables[path].insert(0, {".id": number, "name": "default", **INITIAL[path]})
    for row in tables[MODE]:
        # Before there was a choice, the servers of the other end were not used.
        row.setdefault("use-responder-dns", "no")
    for path, rows in tables.items():
        for row in rows:
            for key, value in ({} if row.get("template") else DEFAULTS[path]).items():
                row.setdefault(key, value)
    tables[POLICY][:0] = _limits(tables)
    return data


def validate_settings(data):
    return _index(data)[1]


def _cookies(data):
    return data.get("cookie-threshold", 20)


def _index(data):
    """The settings in the current layout, and their entries by name."""
    if (not isinstance(data, dict) or set(data) - {"schema", "tables", "enabled", "tunnels", "cookie-threshold"}
            or type(_cookies(data)) is not int or not 1 <= _cookies(data) < 1 << 31
            or type(data.get("enabled", False)) is not bool or type(data.get("schema")) is not int
            or data["schema"] != 1 or not isinstance(data.get("tables"), dict)
            or set(data["tables"]) - set(FIELDS) or not {PROFILE, PROPOSAL, PEER, IDENTITY} <= set(data["tables"])):
        raise ValueError("Invalid IPsec configuration")
    for rows in data["tables"].values():
        if (not isinstance(rows, list) or not all(isinstance(row, dict) and isinstance(row.get(".id"), str) for row in rows)
                or len([row for row in rows if not row.get("template")]) > 128 or len(rows) > 384):
            raise ValueError("Invalid IPsec table")
    if any("local-ts" in peer and not {"name", "remote-ts", "proposal"} <= peer.keys() for peer in data["tables"][PEER]):
        raise ValueError("Invalid IPsec row")
    data = _upgrade(data)
    index, ids = {p: {} for p in (*FIELDS, TEMPLATE)}, set()
    for table, rows in data["tables"].items():
        for row in rows:
            path = TEMPLATE if table == POLICY and row.get("template") else table
            _validate_row(path, row)
            key = row[".id"] if table == POLICY else row.get("peer") if path == IDENTITY else row["name"]
            if path == IDENTITY and key in index[path]:
                raise ValueError("This peer already has an identity")
            if not key or key in index[path] or row[".id"] in ids:
                raise ValueError("Duplicate or missing IPsec identifier")
            index[path][key] = row
            ids.add(row[".id"])
    if index[IDENTITY].keys() - index[PEER].keys():
        raise ValueError("Each IPsec identity must reference an existing peer")
    ppks = [v["ppk-id"] for v in index[IDENTITY].values() if "ppk-id" in v]
    if len(set(ppks)) != len(ppks):
        raise ValueError("Select a distinct PPK identifier per identity")
    if len({base64.b64decode(row["public-key"]) for row in index[KEY].values()}) != len(index[KEY]):
        raise ValueError("Each IPsec public key may be registered only once")
    for template in index[TEMPLATE].values():
        if template["group"] not in index[GROUP] or template["proposal"] not in index[PROPOSAL]:
            raise ValueError("Each policy template requires an existing group and proposal")
    for policy in index[POLICY].values():
        if policy.get("peer") not in index[PEER] or policy["proposal"] not in index[PROPOSAL]:
            raise ValueError("Each policy requires an existing peer and proposal")
        _check_policy(index[PEER][policy["peer"]], policy)
    _check_tunnels(data.get("tunnels", {}))
    given, found, _ = _asked(data)
    index = _with(index, _sealed(given))
    _check_peers(index)
    return data, _located(index, given, found)


def _with(index, sealed):
    """The entries with others for the tunnels that have an ipsec-secret."""
    index = {path: {key: row for key, row in rows.items() if not row.get("dynamic")} for path, rows in index.items()}
    for path, rows in sealed.items():
        for row in rows:
            key = row[{PEER: "name", IDENTITY: "peer", POLICY: ".id"}[path]]
            if path == PEER and key in index[path]:
                raise ValueError(f"There is an IPsec peer with the name of the tunnel {key}")
            index[path][key] = row
    return index


def _located(index, given, found):
    """The entries with the addresses that the names have now. Whoever answers for a name decides where it points to. So
    a peer whose address does not go together with the others is held back, and the others stay as they are."""
    called = {name: peer for name, peer in index[PEER].items() if _named(peer["address"]) and not peer["disabled"]}
    if not called and not found:
        return index
    index = {**index, PEER: {**index[PEER], **{name: {**peer, "held": f"the address of {peer['address']} is not known yet"}
                                               for name, peer in called.items()}}}
    for name, peer in called.items():
        address = names.current(peer["address"], _family(peer))
        if not address:
            continue
        try:
            moved = {**peer, "address": address}
            _validate_row(PEER, moved)
            trial = {**index, PEER: {**index[PEER], name: moved}}
            _check_peers(trial)
            index = trial
        except ValueError:
            index[PEER][name] = {**peer, "held": f"the address {address} of {peer['address']} belongs to another peer"}
    tunnels = [*given]
    for item in found:
        try:
            trial = _with(index, _sealed([*tunnels, item]))
            _check_peers(trial)
            index, tunnels = trial, [*tunnels, item]
        except ValueError:
            continue  # covers() tells the tunnel, which stays down.
    return index


def _check_peers(index):
    """What the peers that are on must not have in common."""
    identities, active, pinned, assigned = {}, [], {}, {}
    remote_ids, pinned_ids = set(), set()
    for name, peer in index[PEER].items():
        if peer["profile"] not in index[PROFILE]:
            raise ValueError("Each peer requires an existing profile")
        policies = [row for row in index[POLICY].values() if row["peer"] == name]
        if peer["exchange-mode"] == "main":
            profile = index[PROFILE][peer["profile"]]
            groups = [profile["dh-group"], *(index[PROPOSAL][row["proposal"]]["pfs-group"] for row in policies)]
            if profile["prf-algorithms"] not in ("auto", profile["hash-algorithms"]) or "x25519" in ",".join(groups):
                raise ValueError("IKEv1 has no x25519 and no PRF of its own. Use exchange-mode=ike2 or another profile")
        identity = index[IDENTITY].get(name)
        if identity:
            _check_identity(index, peer, identity, policies)
        if peer["disabled"] or peer.get("held"):
            continue
        shared = None
        if identity and not identity["disabled"]:
            pair = _ids(peer, identity)
            # Raw public keys are bound to the remote IKE identity by strongSwan.
            # Never allow another connection to associate that ID with another key.
            if pair[1] and (pair[1] in pinned_ids or "key" in identity and pair[1] in remote_ids):
                raise ValueError("Use a distinct remote IKE identity for each public key")
            remote_ids.add(pair[1])
            if "key" in identity:
                pinned_ids.add(pair[1])
            if pair[0] and pair[0] == pair[1]:
                raise ValueError(f"The peer {name} has the same identity at both ends. Set my-id or remote-id")
            # The version of IKE comes first in every exchange. After that only the address and the identities tell peers apart.
            version = 1 if peer["exchange-mode"] == "main" else 2
            twin = identities.setdefault((version, pair), name)
            if pair[1] and twin != name:
                raise ValueError(f"The peers {twin} and {name} have the same address and identities, so this router could not "
                                 "tell them apart. Set another my-id or remote-id, or disable one of them")
            # Many peers may have one pre-shared key. A public key or a certificate stands for one end only.
            credential = next(((key, identity[key]) for key in ("remote-key", "remote-certificate") if key in identity), None)
            twin = pinned.setdefault(credential, name) if credential else name
            if twin != name:
                raise ValueError(f"The peers {twin} and {name} have the same {credential[0]}. Each end needs its own")
            if "mode-configuration" in identity:
                mode = index[MODE][identity["mode-configuration"]]
                vip = _virtual(mode)
                shared = mode["name"] if mode.get("address-pool") else None
                ends = [_remote(peer["address"]), peer.get("local-address")]
                if (any(vip.version == n.version and vip.overlaps(n) and (not shared or shared != owner)
                        for n, owner in assigned.items())
                        or any(ipaddress.ip_address(end) in vip for end in ends if end and not _named(end))):
                    raise ValueError("Use a distinct VIP or shared responder pool outside the IKE endpoints")
                assigned[vip] = shared
        for policy in policies:
            if policy["disabled"]:
                continue
            for other, pool in active:
                # A server for any client has no part in what other policies say about a known host.
                anyone = ANYONE in (index[PEER][policy["peer"]]["address"], index[PEER][other["peer"]]["address"])
                if not anyone and _meets(policy, other) and (not shared or shared != pool or _pair(policy) != _pair(other)):
                    raise ValueError("IPsec traffic selectors conflict with another enabled policy")
            active.append((policy, shared))
    if len({ike.reqid(policy) for policy, _ in active}) != len(active):
        raise ValueError("Recreate one of the policies with a conflicting request ID")


def _name(peer):
    return "openros-" + peer[".id"][1:]


def _child(policy):
    return "policy-" + policy[".id"][1:]


def _policies(index, peer):
    return [row for row in index[POLICY].values() if row["peer"] == peer["name"] and not row["disabled"]
            and not index[PROPOSAL][row["proposal"]]["disabled"]]


def _waiting(index, peer, missing=()):
    """Why an enabled peer cannot connect yet. Its traffic stays blocked in the meantime."""
    identity = index[IDENTITY].get(peer["name"])
    if not identity or identity["disabled"]:
        return "waiting for identity"
    if peer["name"] in missing:
        return "waiting for key material"
    if not _policies(index, peer):
        return "waiting for policy"
    return peer.get("held")


def _translation(index, peer):
    """What goes into the tunnel of a peer with the address that the other end gave this router, as matches of a NAT rule."""
    identity = index[IDENTITY].get(peer["name"], {})
    mode = index[MODE].get(identity.get("mode-configuration"), {})
    name, mark = mode.get("src-address-list"), mode.get("connection-mark", "no-mark")
    return [*([{"src-address-list": name, "dst-address-list": "!" + name}] if name else ()),
            *([{"connection-mark": mark}] if mark != "no-mark" else ())]


def _firewall(data, index):
    """The rules that belong to the settings: {table: rows}."""
    nat, raw = [], []
    for peer in index[PEER].values() if data["enabled"] else ():
        if peer["disabled"] or _waiting(index, peer, _missing(data)):
            continue
        identity = index[IDENTITY][peer["name"]]
        for match in _translation(index, peer):
            address = str(_virtual(index[MODE][identity["mode-configuration"]]).network_address)
            nat.append({"chain": "srcnat", "action": "src-nat", "to-addresses": address, **match, "comment": "ipsec mode-config"})
        for policy in _policies(index, peer) if "notrack-chain" in identity else ():
            local, remote = _pair(policy)
            if local.version == 6:
                continue
            number, port = _protocol(policy["protocol"]), (policy["src-port"], policy["dst-port"])
            for ends, ports in (((local, remote), port), ((remote, local), port[::-1])):
                raw.append({"chain": identity["notrack-chain"], "action": "notrack", "src-address": str(ends[0]), "dst-address": str(ends[1]),
                            **({"protocol": policy["protocol"] if policy["protocol"] in ("tcp", "udp", "icmp") else str(number)} if number else {}),
                            **{key: value for key, value in zip(("src-port", "dst-port"), ports) if value != "any"}})
    return {"nat": nat, "raw": raw}


def firewall_rules(table):
    """The rules of the running settings in the table nat or raw, for the firewall."""
    try:
        return json.loads((RUN / "firewall.json").read_text())[table]
    except (OSError, ValueError, KeyError):
        return []


def _follow(rules):
    """Load the firewall again when the rules of the policies changed."""
    if rules != {table: firewall_rules(table) for table in rules}:
        atomic(RUN / "firewall.json", json.dumps(rules) + "\n")
        from openros_firewall import reload
        reload()


def _guarded(data, index):
    """The traffic that must not leave or enter unprotected. That is also what a tunnel still sends to the former address of
    a name, or already to the next one. There is no connection to it, so it does not leave at all."""
    result = []
    if data["enabled"]:
        pairs = [(policy, index[PEER][policy["peer"]]) for policy in index[POLICY].values()]
        for item in _asked(data)[2]:
            rows = _sealed([item])
            pairs += [(policy, rows[PEER][0]) for policy in rows[POLICY]]
        optional = {policy[".id"] for table in data.get("tunnels", {}).values() for name, item in table.items()
                    if item.get("optional") for policy in _sealed([(name, item)])[POLICY]}
        for policy, peer in pairs:
            if policy["disabled"] or peer["disabled"]:
                continue
            local, remote = _pair(policy)
            there = _remote(peer["address"])
            carrier = None
            if not isinstance(there, str) and there in remote:
                carrier = (_endpoint(peer["local-address"]) if "local-address" in peer else None, there)
            result.append({".id": policy[".id"], "local": local, "remote": remote, "carrier": carrier,
                           "translated": bool(_translation(index, peer)), "own": peer["address"] == ANYONE, "optional": policy[".id"] in optional,
                           "protocol": _protocol(policy["protocol"]), "local-port": _port(policy["src-port"]),
                           "remote-port": _port(policy["dst-port"])})
    return result


def _policy_of(data, index, kind, name):
    """The policy that protects a tunnel at the address it has now, with the secret of that tunnel. None: there is none."""
    item = data.get("tunnels", {}).get(kind, {}).get(name)
    there = names.current(item["remote"], item.get("family", 4)) if item else None
    if there is None or not data["enabled"]:
        return None
    here, there = (str(_endpoint(end)) if end else "" for end in (item.get("local"), there))
    policy = index[POLICY].get(_seal("policy", here, there, item["protocols"][0], item["port"]))
    return policy if policy and index[IDENTITY][policy["peer"]]["secret"] == item["secret"] else None


def covers(kind, name):
    """Whether nothing leaves a tunnel in the clear at the address it has now."""
    with _locked() as data:
        return _policy_of(data, validate_settings(data), kind, name) is not None


def covering(kind, name):
    """The request ID of the policy of a tunnel with one protocol and a secret of its own, or None when it cannot work."""
    with _locked() as data:
        index = validate_settings(data)
        policy = _policy_of(data, index, kind, name)
        if not policy or not ike.running():
            return None
        return ike.reqid(policy) if not _waiting(index, index[PEER][policy["peer"]], _missing(data)) else None


def protecting(name, src, dst, protocol="udp", port=1701):
    """The request ID of a peer's policy that seals this traffic, or None. For services that accept no other transport."""
    with _locked() as data:
        index = validate_settings(data)
        peer = index[PEER].get(name)
        if not data["enabled"] or not ike.running() or not peer or peer["disabled"] or _waiting(index, peer, _missing(data)):
            return None
        wanted = ipaddress.ip_network(src), ipaddress.ip_network(dst)
        for policy in _policies(index, peer):
            if (_pair(policy) == wanted and _protocol(policy["protocol"]) in (0, PROTOCOLS[protocol])
                    and all(_port(policy[key]) in (0, port) for key in ("src-port", "dst-port"))):
                return ike.reqid(policy)


def _template_id(group, part=""):
    return "*" + hashlib.sha256(b"template" + (group[".id"] + part).encode()).hexdigest()[:8].upper()


# It has this identifier in the settings of every router.
BUILT_IN_TEMPLATE = _template_id({".id": BUILT_IN[GROUP]})


def _public(path, row):
    if row.get("template"):
        return {**row, "dynamic": False}
    public = {k: v for k, v in row.items() if k not in ("secret", "private", "pool-range", "system-servers")}
    if path == IDENTITY:
        public.update({"auth-method": "pre-shared-key" if "secret" in row else "digital-signature" if "certificate" in row
                       else "rsa-key", "has-secret": "secret" in row})
    elif path == MODE:
        public["system-dns"] = row.get("system-dns", False)
        public["address-prefix-length"] = int(row.get("address-prefix-length")
                                              or (24 if "pool-range" in row else _virtual(row).prefixlen))
    elif path == KEY:
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        key = load_der_public_key(base64.b64decode(row["public-key"]))
        public.update({"key-size": key.key_size, "algorithm": _algorithm(key), "local": "private" in row,
                       "fingerprint": hashlib.sha256(base64.b64decode(row["public-key"])).hexdigest()})
    elif path == PEER:
        if "port" in row:
            public["port"] = int(row["port"])
        public["connection"] = _name(row)
    elif path == POLICY:
        public["template"] = False
        public["src-address"] = str(_pair(row)[0])
    if path in (PEER, IDENTITY, POLICY):
        public["dynamic"] = row.get("dynamic", False)
    return public


def _traffic(network, policy, port):
    protocol, port = _protocol(policy["protocol"]), _port(policy[port])
    return str(network) + (f"[{protocol}/{port or 'any'}]" if protocol else "")


def _esp(proposal):
    """GCM protects integrity itself, so it is offered apart from the other ciphers."""
    ciphers = _choices(proposal["encr-algorithms"], ESP, "")
    group = [] if proposal["pfs-group"] == "none" else [proposal["pfs-group"]]
    sealed = [ESP[item] for item in ciphers if item.endswith("gcm")]
    others = [ESP[item] for item in ciphers if not item.endswith("gcm")]
    offers = [sealed + group] if sealed else []
    if others:
        offers.append(others + _choices(proposal["auth-algorithms"], ESP_HASHES, "") + group)
    return ", ".join("-".join(offer) for offer in offers)


def _sides(peer, identity):
    """What the daemon knows of this end and of the other one while it looks for a pre-shared key. With IKEv1 this is before
    anybody told a name, so it has the addresses only. None is any."""
    if peer["exchange-mode"] == "main":
        there = _remote(peer["address"])
        return (str(_endpoint(peer["local-address"])) if "local-address" in peer else None), None if _named(there) else str(there)
    return _ids(peer, identity)


def _keyed(data, index):
    """The peers in use that have a pre-shared key: (name, this end, other end). The last one is a server for any client."""
    missing = _missing(data)
    found = [(name, *_sides(peer, index[IDENTITY][name])) for name, peer in index[PEER].items()
             if not peer["disabled"] and not _waiting(index, peer, missing) and "secret" in index[IDENTITY][name]]
    return sorted(found, key=lambda row: index[PEER][row[0]]["address"] == ANYONE)


def _owners(keyed, peer, identity):
    """Whom a pre-shared key is for. The daemon takes the key that fits the other end best, and only among those that fit it
    alike the one that fits this end. So the key of a server for any client also has the address of every peer that has
    a key of its own for another end of this router. For the end of the peer, the key of the peer still fits better."""
    here, there = _sides(peer, identity)
    owners = [*(name for name in _ids(peer, identity) if name), *(end for end in (here, there) if end)]
    if peer["address"] == ANYONE:
        owners += ["%any", *(other for name, side, other in keyed if other and side and side != here and name != peer["name"])]
    return list(dict.fromkeys(owners))


def _shared(keyed, name):
    """The peers whose key the clients of a server get at their address: (name, address, the end of this router that they
    call then, or None for each). A name as its identity tells the daemon enough, and so does another address here."""
    here = next((side for other, side, _ in keyed if other == name), None)
    return [(other, there, side) for other, side, there in keyed if other != name and there
            and (not side or side == here or not here and side[0] != "@" and "@" not in side)]


def _alike(data):
    """Pairs of peers with one known address and different keys, where the daemon could take either key."""
    index = validate_settings(data)
    known = [row for row in _keyed(data, index) if row[2]] if data["enabled"] else []
    secret = {name: index[IDENTITY][name]["secret"] for name, *_ in known}
    return {(first[0], second[0], first[2]) for n, first in enumerate(known) for second in known[n + 1:]
            if first[2] == second[2] and (not first[1] or not second[1]) and secret[first[0]] != secret[second[0]]}


def _render(data):
    data, index = _index(data)
    keyed = _keyed(data, index)
    connections, keys, pools = [], [], {}
    missing = _missing(data)
    for peer in index[PEER].values():
        if peer["disabled"] or _waiting(index, peer, missing):
            continue
        profile, identity = index[PROFILE][peer["profile"]], index[IDENTITY][peer["name"]]
        local_id, remote_id = _ids(peer, identity)
        tag = _name(peer)
        mode = index[MODE].get(identity.get("mode-configuration"))
        there = _remote(peer["address"])
        lines = [f"version = {1 if peer['exchange-mode'] == 'main' else 2}", f"remote_addrs = {there}"]
        if "local-address" in peer:
            lines.append(f"local_addrs = {_endpoint(peer['local-address'])}")
        if "port" in peer:
            lines.append(f"remote_port = {_port(peer['port'])}")
        if not peer["send-initial-contact"]:
            lines.append("unique = never")
        if mode and mode["responder"]:
            pool = "vip-" + mode[".id"][1:]
            vip, dns = _virtual(mode), ", ".join(map(str, _offered(index, mode)))
            source = mode["pool-range"] if "pool-range" in mode else str(vip) if vip.num_addresses == 1 else f"{vip[1]}-{vip[-2]}"
            # 25 is the attribute of IKEv2 for the domains the DNS servers are for.
            offered = {"addrs": source, "dns": dns, "netmask": _mask(mode), "25": ", ".join(_domains(mode))}
            pools[pool] = f"  {pool} {{\n" + "".join(f"    {key} = {value}\n" for key, value in offered.items() if value) + "  }"
            lines.append(f"pools = {pool}")
        elif mode:
            lines.append(f"vips = {_virtual(mode).network_address}")
        if "keymat-provider" in identity:
            from openros_keymat import ppk
            token = identity["ppk-id"]
            value = ppk(identity["keymat-provider"], token)
            lines += [f"ppk_id = {token}", "ppk_required = yes"]
            keys.append(f"  ppk-{tag} {{\n    id = {token}\n    secret = 0x{value.hex()}\n  }}")
        prf = "" if profile["prf-algorithms"] == "auto" else f"-prf{profile['prf-algorithms']}"
        ciphers = "-".join(CIPHERS[item] for item in _choices(profile["encryption-algorithm"], CIPHERS, ""))
        groups = "-".join(_choices(profile["dh-group"], GROUPS, ""))
        lines += [f"proposals = {ciphers}-{profile['hash-algorithms']}{prf}-{groups}", "mobike = no",
                  # A peer that is away now may answer later.
                  f"keyingtries = {1 if peer['passive'] else 0}",
                  f"rekey_time = {_interval(profile['lifetime'], 600, 86400)}s", f"dpd_delay = {_dpd(profile)}s"]
        sides = {"local": ["auth = psk"], "remote": ["auth = psk"]}
        if "key" in identity:
            for side, field in (("local", "key"), ("remote", "remote-key")):
                ref = index[KEY][identity[field]][".id"][1:]
                sides[side] = ["auth = pubkey", f"pubkeys = {RUN}/pins/ike-{ref}.pem"]
        elif "certificate" in identity:
            sides["local"] = ["auth = pubkey", f"certs = {RUN}/pins/own-{tag}.pem"]
            pinned = "certs" if "remote-certificate" in identity else "cacerts"
            sides["remote"] = ["auth = pubkey", f"{pinned} = {RUN}/pins/peer-{tag}.pem"]
        for side, name in (("local", local_id), ("remote", remote_id)):
            lines += [f"{side} {{", *("  " + line for line in sides[side]), *([f"  id = {name}"] if name else []), "}"]
        # No trap-based initiation for unassigned VIPs. The nft guard
        # covers the fixed selectors before and after negotiation.
        silent = peer["passive"] or mode and mode["responder"]
        # With the service off the file is there to be loaded by hand.
        action = "none" if silent or not data["enabled"] else "start" if mode else "trap|start"
        children = []
        for policy in _policies(index, peer):
            local, remote = _pair(policy)
            local_ts = _traffic(local if local.prefixlen else "dynamic", policy, "src-port")
            remote_ts = _traffic(remote if remote.prefixlen or policy["tunnel"] else "dynamic", policy, "dst-port")
            if mode:
                split = ", ".join(map(str, _prefixes(mode["split-include"]))) if mode.get("split-include") else ""
                local_ts, remote_ts = (split or local_ts, "dynamic") if mode["responder"] else (local_ts, split or remote_ts)
            hook = [f"updown = {assigned_dns.command(mode['use-responder-dns'], _child(policy))}"] if (
                mode and not mode["responder"] and mode["use-responder-dns"] != "no") else []
            esp = index[PROPOSAL][policy["proposal"]]
            lifetime = _interval(esp["lifetime"], 300, 86400)
            children += [f"{_child(policy)} {{", *("  " + line for line in (
                f"mode = {'tunnel' if policy['tunnel'] else 'transport'}", f"local_ts = {local_ts}", f"remote_ts = {remote_ts}",
                f"esp_proposals = {_esp(esp)}", f"rekey_time = {lifetime * 9 // 10}s", f"life_time = {lifetime}s",
                f"reqid = {ike.reqid(policy)}", f"replay_window = {REPLAY}", f"start_action = {action}",
                f"close_action = {'none' if silent else 'start' if mode else 'trap'}", f"dpd_action = {'clear' if silent else 'restart'}", *hook)), "}"]
        lines += ["children {", *("  " + line for line in children), "}"]
        # Use only canonical IPs, networks, integer durations, IDs and fixed
        # algorithm names. No profile names or comments enter swanctl syntax.
        connections.append("\n".join([f"  {tag} {{", *("    " + line for line in lines), "  }"]))
        if "secret" in identity:
            ids = _owners(keyed, peer, identity)
            keys.append("\n".join([f"  ike-{tag} {{", *(f"    id-{i} = {name}" for i, name in enumerate(ids, 1)),
                                   f"    secret = 0x{identity['secret'].encode('ascii').hex()}", "  }"]))
    pool_config = ["pools {", *pools.values(), "}"] if pools else []
    return "\n".join(["connections {", *connections, "}", "secrets {", *keys, "}", *pool_config, ""])


@contextmanager
def _locked():
    RUN.mkdir(mode=0o700, exist_ok=True)
    with (RUN / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        data = json.loads(STATE.read_text()) if STATE.exists() else {"schema": 1, "tables": {p: [] for p in FIELDS}}
        yield _index(data)[0]


def _sessions():
    """What strongSwan reports of our connections, keyed by its own numbers."""
    if not ike.running():
        return {}
    _, events = ike.ask("list-sas", {"noblock": "yes"}, event="list-sa")
    return {int(sa["uniqueid"]): {**sa, "name": name} for event in events for name, sa in event.items()
            if re.fullmatch(r"openros-[0-9A-F]{8}", name) and str(sa.get("uniqueid", "")).isdecimal()}


def _whole(sa, key):
    value = sa.get(key, "")
    return int(value) if value.isdecimal() else 0


def _children(sa):
    return [child for child in sa.get("child-sas", {}).values() if child.get("state") == "INSTALLED"]


def _active():
    # Return only identifiers, endpoints and counters. Never forward key material or daemon diagnostics.
    rows = []
    for number, sa in sorted(_sessions().items()):
        if sa.get("state") != "ESTABLISHED":
            continue
        children = _children(sa)
        identity = "".join(c for c in sa.get("remote-id", "") if c.isprintable())[:128]
        row = {".id": f"*{number:X}", "id": identity, "state": "established", "connection": sa["name"],
               "side": "initiator" if sa.get("initiator") == "yes" else "responder",
               "uptime": f"{_whole(sa, 'established')}s", "ph2-total": len(children),
               "natt-peer": sa.get("nat-any") == "yes", "ppk": sa.get("ppk") == "yes",
               **{f"{end}-spi": sa[f"{end}-spi"].zfill(16) for end in ("initiator", "responder")
                  if re.fullmatch(r"[0-9a-f]{1,16}", sa.get(f"{end}-spi", ""))}}
        for side, host in (("local", "local-host"), ("remote", "remote-host")):
            try:
                row[side + "-address"] = str(ipaddress.ip_address(sa[host]))
                row[side + "-port"] = _whole(sa, side + "-port")
            except (KeyError, ValueError):
                continue
        for name, key in (("tx", "out"), ("rx", "in")):
            for unit in ("bytes", "packets"):
                row[f"{name}-{unit}"] = sum(_whole(child, f"{unit}-{key}") for child in children)
        used = [_whole(child, "use-in") for child in children if child.get("use-in")]
        if used:
            row["last-seen"] = f"{min(used)}s"
        if sa.get("remote-vips"):
            row["dynamic-address"] = sa["remote-vips"][0]
        rows.append(row)
    return rows


def _installed():
    """The two directions of each tunnel or transport SA, without their keys."""
    rows = []
    for sa in _sessions().values():
        ends = (sa.get("local-host", ""), sa.get("local-port", "")), (sa.get("remote-host", ""), sa.get("remote-port", ""))
        for child in _children(sa):
            for way, (src, dst) in (("out", ends), ("in", ends[::-1])):
                spi = child.get("spi-" + way, "")
                if not re.fullmatch(r"[0-9a-f]{1,8}", spi):
                    continue
                cipher = SA_CIPHERS.get(child.get("encr-alg"), child.get("encr-alg", "").lower())
                row = {".id": "*" + hashlib.sha256(f"{spi} {way}".encode()).hexdigest()[:8].upper(), "spi": f"0x{int(spi, 16):X}",
                       "src-address": src[0], "dst-address": dst[0], "protocol": child.get("protocol", "").lower(),
                       "mode": child.get("mode", "").lower(), "state": "mature", "encr-algorithm": cipher,
                       "encr-key-size": _whole(child, "encr-keysize"),
                       "auth-algorithm": SA_HASHES.get(child.get("integ-alg"), "none"),
                       "expires-in": f"{_whole(child, 'life-time')}s", "current-bytes": _whole(child, "bytes-" + way),
                       "current-packets": _whole(child, "packets-" + way), "replay-window": REPLAY,
                       "add-lifetime": f"{_whole(child, 'rekey-time') + _whole(child, 'install-time')}s/"
                                       f"{_whole(child, 'life-time') + _whole(child, 'install-time')}s",
                       "current-addtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(
                           time.time() - _whole(child, "install-time")))}
                if child.get("encap") == "yes":
                    row.update({"src-port": int(src[1] or 0), "dst-port": int(dst[1] or 0)})
                rows.append(row)
    return rows


def _end(path, verb, attrs):
    """Close connections or their SAs. The initiator of an enabled peer connects again."""
    sessions = _sessions()
    if verb == "remove":
        number = attrs.get(".id", "")
        if set(attrs) != {".id"} or not re.fullmatch(r"\*[0-9A-F]{1,8}", number) or int(number[1:], 16) not in sessions:
            raise ValueError("Select an active IPsec peer")
        sessions = {int(number[1:], 16): sessions[int(number[1:], 16)]}
    elif path == SA:
        if attrs.keys() - {"sa-type"} or attrs.get("sa-type", "all") not in ("all", "ah", "esp"):
            raise ValueError("Expected sa-type=all, sa-type=ah or sa-type=esp")
        if attrs.get("sa-type") == "ah":
            return {}
    elif attrs:
        raise ValueError("Unexpected IPsec operation arguments")
    _close(sessions, path)
    return {}


def _close(sessions, path=ACTIVE):
    for number, sa in sessions.items():
        again = []
        if path == SA:
            for child in _children(sa):
                again.append(child["name"])
                ike.ask("terminate", {"child-id": child["uniqueid"], "timeout": "2000", "loglevel": "-1"}, timeout=6)
        else:
            again = [child["name"] for child in _children(sa)]
            ike.ask("terminate", {"ike-id": str(number), "force": "yes", "timeout": "2000", "loglevel": "-1"}, timeout=6)
        if sa.get("initiator") == "yes":
            for name in dict.fromkeys(again):
                ike.ask("initiate", {"child": name, "ike": sa["name"], "timeout": "-1", "loglevel": "-1"})


def _settled(data):
    """What the connections of each peer that is on stand for: the peer with its identity and profile, and its policies."""
    if not data["enabled"]:
        return {}
    index, found = _index(data)[1], {}
    # A new name changes nothing, and what else is left out does not decide who is at the other end.
    aside = {"comment", "name", "peer", "profile", "proposal", "group", "policy-template-group", "mode-configuration", "notrack-chain"}
    def plain(row):
        return {key: value for key, value in row.items() if key not in aside}
    for peer in index[PEER].values():
        identity = index[IDENTITY].get(peer["name"], {})
        if peer["disabled"] or peer.get("held") or identity.get("disabled", True):
            continue
        found[_name(peer)] = ([plain(row) for row in (peer, identity, index[PROFILE][peer["profile"]])], {
            row[".id"]: [plain(row), plain(index[PROPOSAL][row["proposal"]])] for row in _policies(index, peer)})
    return found


def _outdated(before, updated):
    """The open connections that a change ends. strongSwan ends those that it started by itself, and only when the text of
    their settings changed. One that the other end started would go on although its peer is off or has another secret."""
    sessions = _sessions()
    old, new = (_settled(data) for data in (before, updated)) if sessions else ({}, {})
    return {number: sa for number, sa in sessions.items() if sa["name"] in old and (
        sa["name"] not in new or new[sa["name"]][0] != old[sa["name"]][0]
        or any(new[sa["name"]][1].get(ident) != policy for ident, policy in old[sa["name"]][1].items()))}


def _statistics():
    try:
        stats = dict(line.split() for line in Path("/proc/net/xfrm_stat").read_text().splitlines())
    except (OSError, ValueError):
        raise ValueError("Kernel XFRM counters unavailable") from None
    return [{key: int(stats[field]) for key, field in COUNTERS.items() if stats.get(field, "").isdigit()}]


def _missing(data):
    wanted = {r["peer"]:(r["keymat-provider"],r["ppk-id"]) for r in data["tables"][IDENTITY]
              if "keymat-provider" in r}
    if not wanted:
        return {}
    from openros_keymat import available
    present = available()
    return {r["name"]:wanted[r["name"]] for r in data["tables"][PEER]
            if not r["disabled"] and r["name"] in wanted and wanted[r["name"]] not in present}


def _ready(data, index):
    missing = _missing(data)
    return [peer for peer in index[PEER].values() if data["enabled"] and not peer["disabled"]
            and not _waiting(index, peer, missing)]


def _settings(data):
    index = validate_settings(data)
    ready, running = _ready(data, index), data["enabled"] and ike.running()
    waiting = _missing(data)
    actions = set()
    for peer in ready:
        mode = index[MODE].get(index[IDENTITY][peer["name"]].get("mode-configuration"))
        actions.add("none" if peer["passive"] or mode and mode["responder"] else "start" if mode else "trap|start")
    return {".id": "*1", "enabled": data["enabled"], "running": running, "ddos-cookie-threshold": _cookies(data),
            "connections": sum(not x["disabled"] for x in data["tables"][PEER]),
            "waiting-for-key": ",".join(sorted(waiting)),
            "status": ("disabled" if not data["enabled"] else "failed" if ready and not running else
                       "waiting for key material" if waiting else "running" if running else "idle"),
            "start-action": (",".join(sorted(actions)) or "none") if data["enabled"] else "manual"}


def _signed(cert, authority):
    try:
        cert.verify_directly_issued_by(authority)
        return True
    except Exception:
        return False


def _certificates(peer, identity):
    """The files of a certificate identity: our certificate and key, and what the other endpoint has to show."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization as ser
    from datetime import datetime, timezone
    from openros_x509 import same_key, valid_at

    def load(name):
        try:
            return x509.load_pem_x509_certificate((CERTS / (name + ".crt")).read_bytes())
        except (OSError, ValueError):
            raise ValueError(f"The certificate {name} is not stored on the router") from None

    def pem(cert):
        return cert.public_bytes(ser.Encoding.PEM)
    own, tag = load(identity["certificate"]), _name(peer)
    try:
        key = ser.load_pem_private_key((CERTS / (identity["certificate"] + ".key")).read_bytes(), password=None)
    except (OSError, ValueError, TypeError):
        raise ValueError(f"The certificate {identity['certificate']} has no private key here") from None
    if not same_key(own, key) or not valid_at(own, datetime.now(timezone.utc)):
        raise ValueError(f"The certificate {identity['certificate']} is not valid now, or has another key")
    if "remote-certificate" in identity:
        remote = load(identity["remote-certificate"])
    else:
        remote = next((cert for cert in map(load, sorted(path.stem for path in CERTS.glob("*.crt")))
                       if cert.subject == own.issuer and _signed(own, cert)), None)
        if remote is None:
            raise ValueError(f"Store the CA certificate that signed {identity['certificate']} first")
    return {RUN / "pins" / f"own-{tag}.pem": pem(own), RUN / "pins" / f"peer-{tag}.pem": pem(remote),
            RUN / "pkcs8" / f"own-{tag}.pem": key.private_bytes(
                ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())}


def _stage(data):
    """Load only credentials in use, relative to the private swanctl directory. Returns whether anything changed."""
    data, index = _index(data)
    rendered = _render(data)
    files = {}
    ready = _ready({**data, "enabled": True}, index)
    selected = set()
    for peer in ready:
        identity = index[IDENTITY][peer["name"]]
        selected.update(identity[field] for field in ("key", "remote-key") if field in identity)
        if "certificate" in identity:
            files.update(_certificates(peer, identity))
    for row in data["tables"][KEY]:
        if row["name"] not in selected:
            continue
        from cryptography.hazmat.primitives import serialization as ser
        name = "ike-" + row[".id"][1:] + ".pem"
        public, private = _decode_key(row)
        files[RUN / "pins" / name] = public.public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)
        if private:
            files[RUN / "pkcs8" / name] = private.private_bytes(
                ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    changed = False
    for target, payload in [*files.items(), (CONFIG, rendered.encode())]:
        if not target.is_file() or target.read_bytes() != payload:
            changed = True
            atomic(target, payload.decode("ascii"))
    for directory in (RUN / "pins", RUN / "pkcs8"):
        for path in directory.glob("*.pem"):
            if path not in files and re.fullmatch(r"(?:ike-|(?:own|peer)-openros-)[0-9A-F]{8}\.pem", path.name):
                path.unlink()
                changed = True
    return changed


def _activate(data, *, apply=True):
    # The key cache is volatile. A missing PPK excludes only that connection
    # from swanctl. The traffic guards stay for every enabled policy.
    data, index = _index(data)
    changed = _stage(data)
    if apply:
        ike.apply(_guarded(data, index), bool(_ready(data, index)), changed, _cookies(data))
        _follow(_firewall(data, index))


def _commit(before, updated):
    updated = _index(updated)[0]
    active = before["enabled"] or updated["enabled"]
    if clash := sorted(_alike(updated) - _alike(before)):
        first, second, address = clash[0]
        raise ValueError(f"{first} and {second} have the address {address} and a key each, and the wrong one would be taken. Give "
                         "each a local address of its own, or a peer with exchange-mode=ike2 names as my-id and remote-id")
    if updated["enabled"]:
        absent = _missing(updated)
        prior = _missing(before) if before["enabled"] else {}
        if any(prior.get(peer)!=key for peer,key in absent.items()):
            raise ValueError("Obtain matching key material before enabling or changing a protected peer")
    outdated = _outdated(before, updated)
    try:
        _activate(updated,apply=active)
        atomic(STATE, json.dumps(updated, sort_keys=True) + "\n")
    except Exception:
        _activate(before,apply=active)
        raise
    if outdated:
        try:
            # What strongSwan ended by itself is gone, and has begun again with the new settings.
            left = _sessions()
            _close({number: sa for number, sa in outdated.items() if number in left})
        except ValueError:
            # Nothing may go on with settings that are no longer there.
            ike.apply(_guarded(updated, _index(updated)[1]), False)
            _activate(updated, apply=active)
    return updated


def _leases():
    if not ike.running():
        return {}
    try:
        result = subprocess.run(["swanctl", "--list-pools", "--leases", "--uri", "unix://" + str(VICI)],
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=3,
                                text=True, errors="replace", env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    except (OSError, subprocess.TimeoutExpired):
        return {}
    if result.returncode:
        return {}
    pools, current = {}, None
    for line in result.stdout.splitlines():
        header = re.fullmatch(r"(vip-[0-9A-F]{8}):?\s+\S+\s+(\d+)\s*/\s*(\d+)\s*/\s*(\d+)\s*", line)
        if header:
            current = pools[header[1]] = {"pool-online": int(header[2]), "pool-offline": int(header[3]),
                                          "pool-size": int(header[4]), "_leases": []}
        elif not line.startswith(" "):
            current = None
        elif current is not None:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == "online":
                try:
                    current["_leases"].append(str(_endpoint(parts[0])))
                except ValueError:
                    continue
    return pools


def _clients(policy, item, carriers):
    """The policy of a tunnel server as it is in use: one for each client."""
    rows = []
    for sa in carriers:
        for child in _children(sa):
            if child["name"] != _child(policy):
                continue
            port = re.search(r"\[udp/([a-z0-9]+)\]", " ".join(child.get("remote-ts", ())))
            port = {"l2f": "1701", "l2tp": "1701"}.get(port[1], port[1]) if port else "any"
            ends = [f"{sa[host]}/{ipaddress.ip_address(sa[host]).max_prefixlen}" for host in ("local-host", "remote-host")]
            rows.append({**item, ".id": _seal("client", policy[".id"], *ends, port), "src-address": ends[0], "dst-address": ends[1],
                         "dst-port": port if port.isdecimal() else "any", "level": "unique", "active": True, "ph2-count": 1,
                         "ph2-state": "established", "sa-src-address": "", "sa-dst-address": ""})
    return list({row[".id"]: row for row in rows}.values())


def _edit_template(row, attrs):
    """Change a template, or make one of a policy or of an entry that is new. It can then not become a policy again."""
    if attrs.pop("template", True) is not True:
        raise ValueError("A policy template cannot become a policy")
    if wrong := sorted(attrs.keys() - FRESH.keys() - {"comment"}):
        raise ValueError(f"A policy template has no {wrong[0]}")
    for key in row.keys() - FRESH.keys() - {".id", "comment"}:
        del row[key]
    row.update({**FRESH, **row, **{key: value if value != "" or key == "comment" else FRESH[key] for key, value in attrs.items()},
                "template": True})
    if row.get("comment") == "":
        del row["comment"]
    _tidy(row)


def read(path):
    if path == STATS:
        return _statistics()
    if path == ACTIVE:
        rows = _active()
        with _locked() as data:
            made = {_name(peer): peer for peer in (_index(data)[1][PEER].values() if rows else ()) if peer.get("dynamic")}
        for row in rows:
            if row["connection"] in made:
                row["tunnel"] = made[row["connection"]]["name"]
        return rows
    if path == SA:
        return _installed()
    if path != SETTINGS and path not in FIELDS:
        raise ValueError("Unsupported IPsec menu")
    with _locked() as data:
        if path == SETTINGS:
            return [_settings(data)]
        live = validate_settings(data)
        data = {**data, "tables": {name: rows + [row for row in live[name].values() if row.get("dynamic")]
                                   for name, rows in data["tables"].items()}}
        rows = [_public(path, row) for row in data["tables"][path]]
        if path in (PEER, POLICY, GROUP):
            sessions = _sessions() if data["enabled"] else {}
            online = {sa["name"] for sa in sessions.values() if sa.get("state") == "ESTABLISHED"}
            installed = {}
            for sa in sessions.values():
                for child in _children(sa):
                    installed.setdefault(child["name"], []).append(sa)
        if path == PEER:
            missing = _missing(data)
            keyed = _keyed(data, live)
            for row, item in zip(data["tables"][PEER], rows):
                if row["address"] == ANYONE:
                    # An IKEv1 peer has the clients at its address on every router. IKEv2 is told apart by others only.
                    item["shared"] = [entry for entry in _shared(keyed, row["name"]) if live[PEER][entry[0]]["exchange-mode"] != "main"
                                      and live[IDENTITY][entry[0]].get("secret") != live[IDENTITY][row["name"]].get("secret")]
                item["status"] = "disabled"
                if not row["disabled"]:
                    item["held"] = live[PEER][row["name"]].get("held", "")
                    item["status"] = (_waiting(live, live[PEER][row["name"]], missing) or "service disabled" * (not data["enabled"]) or
                                      ("established" if _name(row) in online else "connecting"
                                       if ike.running() else "service stopped"))
        elif path == POLICY:
            peers, clients = live[PEER], []
            for row, item in zip(data["tables"][POLICY], rows):
                if row.get("template"):
                    continue
                carriers = installed.get(_child(row), [])
                peer = peers[row["peer"]]
                if row.get("dynamic") and peer["address"] == ANYONE:
                    clients += _clients(row, item, carriers)
                    continue
                item.update({"active": bool(carriers), "ph2-count": len(carriers),
                             "ph2-state": "established" if carriers else "no-phase2",
                             "sa-src-address": carriers[0]["local-host"] if carriers else peer.get("local-address", ""),
                             "sa-dst-address": carriers[0]["remote-host"] if carriers else
                             "" if _named(peer["address"]) or peer["address"] == ANYONE else str(_remote(peer["address"]))})
            # The policy of a server for anyone stands for one with each client.
            rows = [row for row in rows if row["template"] or not row["dynamic"] or peers[row["peer"]]["address"] != ANYONE] + clients
        elif path == KEY:
            for row in rows:
                row["identities"] = ",".join(i["peer"] for i in data["tables"][IDENTITY]
                                             if row["name"] in (i.get("key"), i.get("remote-key")))
        elif path in (GROUP, MODE):
            pools = _leases() if path == MODE and data["enabled"] else {}
            reference = "policy-template-group" if path == GROUP else "mode-configuration"
            enabled = {p["name"] for p in data["tables"][PEER] if not p["disabled"] and _name(p) in online
                       } if path == GROUP else set()
            for row in rows:
                members = [i for i in data["tables"][IDENTITY] if i.get(reference) == row["name"]]
                row["members"] = ",".join(i[".id"] for i in members)
                if path == MODE and row["responder"]:
                    saved = next(item for item in data["tables"][MODE] if item[".id"] == row[".id"])
                    network, ends = _virtual(saved), _span(saved) if "pool-range" in saved else None
                    row["pool-size"] = int(ends[1]) - int(ends[0]) + 1 if ends else max(1, network.num_addresses - 2)
                    current = pools.get("vip-" + row[".id"][1:])
                    if current:
                        row.update({k: v for k, v in current.items() if not k.startswith("_")})
                        row["assigned-addresses"] = ",".join(address for address in current["_leases"]
                                                              if ipaddress.ip_address(address) in network)
                if path == GROUP:
                    row["identities"] = len(members)
                    row["active-peers"] = ",".join(sorted({i["peer"] for i in members
                                                          if not i["disabled"] and i["peer"] in enabled}))
        return rows


def change(path, verb, attrs):
    if path in (ACTIVE, SA) and verb in SCHEMAS[path][0].split():
        with _locked():
            return _end(path, verb, attrs)
    if path == SETTINGS:
        attrs = attrs.copy()
        if (verb != "set" or attrs.pop(".id", "*1") != "*1" or not attrs or set(attrs) - {"enabled", "ddos-cookie-threshold"}
                or type(attrs.get("enabled", False)) is not bool):
            raise ValueError("Specify enabled=yes or enabled=no")
        cookies = attrs.get("ddos-cookie-threshold", 20)
        if type(cookies) is not int or not 1 <= cookies < 1 << 31:
            raise ValueError("Expected a number of connections from 1 to 2147483647 for ddos-cookie-threshold")
        with _locked() as before:
            return _settings(_commit(before, {**before, "enabled": attrs.get("enabled", before["enabled"]),
                                              "cookie-threshold": attrs.get("ddos-cookie-threshold", _cookies(before))}))
    if path not in FIELDS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported IPsec operation")
    attrs = attrs.copy()
    algorithm, bits = None, None
    if path == KEY and verb in ("add", "generate-key", "import-key"):
        algorithm, bits = attrs.pop("algorithm", None), attrs.pop("key-size", None)
        if bits is not None and (type(bits) is not int or bits not in (256, 384, *RSA_SIZES)):
            raise ValueError("Key size must be 256, 384, 2048, 3072 or 4096")
    if path == KEY and verb == "set" and attrs.keys() != {".id", "name"}:
        raise ValueError("Set changes the key name only")
    if path == MODE and type(attrs.get("address-prefix-length")) is int:
        attrs["address-prefix-length"] = str(attrs["address-prefix-length"])
    if path == KEY and verb in ("generate-key", "import-key"):
        if verb == "generate-key" and set(attrs) != {"name"}:
            raise ValueError("Supply a new key name and optional algorithm and key-size")
        if verb == "import-key" and (set(attrs) != {"name", "public-key"} or not attrs["public-key"]):
            raise ValueError("Supply name and public-key")
        verb = "add"
    if path == KEY and verb == "add" and attrs.get("public-key"):
        raw = attrs["public-key"].strip()
        if not raw or len(raw) > 2048:
            raise ValueError("Expected a bounded public key")
        if raw.startswith("-----"):
            match = re.fullmatch(r"-----BEGIN PUBLIC KEY-----\s+([a-zA-Z0-9+/=\s]+)\s+-----END PUBLIC KEY-----", raw)
            if not match:
                raise ValueError("Select one PEM public key")
            raw = match[1]
        attrs["public-key"] = "".join(raw.split())
        if not attrs["public-key"]:
            raise ValueError("Empty public key")
    if path == PEER and type(attrs.get("port")) is int:
        attrs["port"] = str(attrs["port"] or "")  # 0 stands for the usual port.
    with _locked() as before:
        updated = deepcopy(before)
        rows = updated["tables"][path]
        template = path == POLICY and (attrs.get("template") is True or any(
            row.get("template") and row[".id"] == attrs.get(".id") for row in rows))
        if path == POLICY and not template:
            attrs.pop("template", None)
            if attrs.pop("group", None):
                raise ValueError("Only a policy template belongs to a group")
        if verb == "add":
            row = {".id": "*" + secrets.token_hex(4).upper(), **({} if template else DEFAULTS[path])}
            rows.append(row)
        else:
            ref = attrs.pop(".id", "")
            row = next((r for r in rows if r[".id"] == ref), None)
            dynamic = {r[".id"] for r in validate_settings(before)[path].values() if r.get("dynamic")}
            if ref in dynamic:
                raise ValueError("A tunnel with an ipsec-secret made this entry. Change the tunnel")
            if row is None:
                raise ValueError("Select an existing IPsec entry")
        old = row.get("name")
        if verb == "move":
            others = [other for other in rows if other is not row]
            # The entries of the tunnels come after all others.
            place = next((n for n, other in enumerate(others) if other[".id"] == attrs.get("destination")), len(others))
            if attrs.keys() != {"destination"} or place == len(others) and attrs["destination"] not in {"end", *dynamic}:
                raise ValueError("Move a policy in front of another one, or to the end")
            rows[:] = [*others[:place], row, *others[place:]]
        elif template and verb in ("add", "set"):
            _edit_template(row, attrs)
        elif verb in ("add", "set"):
            if not attrs or attrs.keys() & {"private", "pool-range", "system-servers"} or attrs.keys() - FIELDS[path] - DEFAULTS[path].keys():
                raise ValueError("Expected writable IPsec fields")
            if old == "default" and path in BUILT_IN and attrs.get("name", old) != old:
                raise ValueError("The default entry keeps its name")
            if verb == "set" and "name" in attrs:
                for table, reference in REFERENCES.get(path, ()):
                    for other in updated["tables"][table]:
                        if other.get(reference) == old:
                            other[reference] = attrs["name"]
            row.update(attrs)
            if path == IDENTITY and verb == "set":
                # One way to authenticate replaces the other.
                for ways in (("secret",), ("key", "remote-key"), ("certificate", "remote-certificate")):
                    if any(attrs.get(key) for key in ways):
                        for key in {"secret", "key", "remote-key", "certificate", "remote-certificate"} - set(ways):
                            if not attrs.get(key):
                                row.pop(key, None)
            if path == MODE and attrs.get("responder"):
                for field in {"src-address-list", "connection-mark"} - attrs.keys():
                    row.pop(field, None)
            for field in OPTIONAL.get(path, ()):
                if row.get(field) == "":
                    row.pop(field)
            if "address-pool" in attrs:
                _resolve(row)
            if path == MODE and row.get("system-dns"):
                row["system-servers"] = _own_servers()
            if path == KEY and not row.get("public-key"):
                _generate(row, algorithm, bits)
            elif path == KEY and (algorithm or bits):
                _decode_key(row)
                actual = _public(path, row)
                if algorithm and actual["algorithm"] != algorithm or bits and actual["key-size"] != bits:
                    raise ValueError("The selected algorithm or size does not match the imported public key")
        elif attrs:
            raise ValueError("Unexpected IPsec operation arguments")
        elif path == KEY and verb == "export-public-key":
            public = _public(path, row)
            from cryptography.hazmat.primitives import serialization as ser
            key = ser.load_der_public_key(base64.b64decode(row["public-key"]))
            public["pem"] = key.public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
            return {k: public[k] for k in ("name", "algorithm", "key-size", "public-key", "fingerprint", "pem")}
        elif verb == "remove":
            if old == "default" and path in BUILT_IN or row[".id"] == BUILT_IN_TEMPLATE:
                raise ValueError("The default entry cannot be removed")
            user = next((table for table, reference in REFERENCES.get(path, ()) for other in updated["tables"][table]
                         if other.get(reference) == old), None)
            if user:
                raise ValueError(f"{old} is in use by an entry of /{user}")
            rows.remove(row)
        else:
            row["disabled"] = verb == "disable"
        updated = _commit(before, updated)
        return next((_public(path, r) for r in updated["tables"][path] if r[".id"] == row[".id"]), _public(path, row))


def renew(before, after):
    """Follow the address pools: the new name of one, and its range when that still suits the policies. Follow the DNS
    servers of this router, which some clients get."""
    if not STATE.exists():
        return
    from openros_network import renamed_pools
    renamed = renamed_pools(before, after)
    with _locked() as saved:
        named = deepcopy(saved)
        for row in named["tables"][MODE]:
            if "pool-range" in row:
                row["address-pool"] = renamed.get(row["address-pool"], row["address-pool"])
            if row.get("system-dns"):
                row["system-servers"] = _own_servers()
        updated = deepcopy(named)
        try:
            for row in updated["tables"][MODE]:
                if row.get("address-pool") in after and "pool-range" in row:
                    _resolve(row)
            if updated != saved:
                _commit(saved, updated)
        except ValueError:
            # The clients keep the addresses they have. The pool itself has changed already.
            if named != saved:
                _commit(saved, named)


def import_private(name, pem, passphrase=None):
    """Keep a private key that the router's own files hold. It never comes from a command line or a request."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization as ser
    try:
        key = ser.load_pem_private_key(pem.encode(), password=passphrase.encode() if passphrase else None)
        _algorithm(key.public_key())
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise ValueError("The file has no supported private key, or the passphrase is wrong") from None
    row = {".id": "*" + secrets.token_hex(4).upper(), "name": name,
           "public-key": base64.b64encode(_spki(key.public_key())).decode("ascii"),
           "private": base64.b64encode(key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8,
                                                         ser.NoEncryption())).decode("ascii")}
    with _locked() as before:
        updated = deepcopy(before)
        updated["tables"][KEY].append(row)
        _commit(before, updated)
        return _public(KEY, row)


def secret_of(ident):
    """The pre-shared key of an identity, for the history of changes. A client never gets it."""
    with _locked() as data:
        return next((row.get("secret") for row in data["tables"][IDENTITY] if row[".id"] == ident), None)


def protect():
    if STATE.exists():
        with _locked() as data:
            ike.protect(_guarded(data, validate_settings(data)))


def called():
    """The names of the peers and of the protected tunnels that are on, for openros_names."""
    with _locked() as data:
        return ([(peer["address"], _family(peer)) for peer in data["tables"][PEER] if not peer["disabled"] and _named(peer["address"])]
                + [(item["remote"], item.get("family", 4)) for table in data.get("tunnels", {}).values() for item in table.values()
                   if names.is_name(item["remote"])])


def follow():
    """Bring the guard and the daemon to the addresses that the names have now. No connection goes on at another one."""
    if not STATE.exists():
        return
    with _locked() as data:
        _activate(data, apply=data["enabled"])
        if not data["enabled"]:
            return
        index, stale = validate_settings(data), {}
        moving = {_name(peer): index[PEER][peer["name"]] for peer in data["tables"][PEER] if _named(peer["address"])}
        known = {_name(peer) for peer in index[PEER].values()}
        for number, sa in _sessions().items():
            peer = moving.get(sa["name"])
            if sa["name"] not in known or peer and peer.get("held"):
                stale[number] = {**sa, "initiator": "no"}  # There is nothing to begin again.
            elif peer and ipaddress.ip_address(sa.get("remote-host", "0.0.0.0")) != _remote(peer["address"]):
                stale[number] = sa
        _close(stale)


def replay():
    with _locked() as data:
        if STATE.exists():
            _activate(data,apply=data["enabled"])
        else:
            _stage(data)
            CONFIG.unlink(missing_ok=True)


if __name__ == "__main__":
    if sys.argv[1:] != ["replay"]:
        raise SystemExit("usage: openros_ipsec.py replay")
    try:
        replay()
    except (ValueError, OSError):
        raise SystemExit("Could not render the OpenROS IPsec configuration") from None
