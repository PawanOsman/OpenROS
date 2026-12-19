# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""IKEv2 site-to-site profiles with explicit local service activation."""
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

from openros_network import atomic
import openros_ike as ike


BASE = "ip/ipsec/"
PROFILE = BASE + "profile"
PROPOSAL = BASE + "proposal"
PEER = BASE + "peer"
IDENTITY = BASE + "identity"
GROUP = BASE + "policy/group"
MODE = BASE + "mode-config"
KEY = BASE + "key"
ACTIVE = BASE + "active-peers"
STATS = BASE + "statistics"
SETTINGS = BASE + "settings"
STATE = Path("/etc/openros/ipsec.json")
RUN = Path("/run/openros-ipsec")
CONFIG = RUN / "swanctl.conf"
VICI = Path("/run/charon.vici")
COUNTERS = {
    "errors": "XfrmInError", "buffer-errors": "XfrmInBufferError", "header-errors": "XfrmInHdrError",
    "no-states": "XfrmInNoStates", "state-protocol-errors": "XfrmInStateProtoError",
    "state-mode-errors": "XfrmInStateModeError", "state-sequence-errors": "XfrmInStateSeqError",
    "state-expired": "XfrmInStateExpired", "state-mismatches": "XfrmInStateMismatch",
    "state-invalid": "XfrmInStateInvalid", "template-mismatches": "XfrmInTmplMismatch",
    "no-policies": "XfrmInNoPols", "policy-blocked": "XfrmInPolBlock", "policy-errors": "XfrmInPolError",
    "bundle-errors": "XfrmOutBundleGenError", "bundle-check-errors": "XfrmOutBundleCheckError",
    "policy-dead": "XfrmOutPolDead",
}
EDIT = "add set remove"
SWITCH = EDIT + " enable disable"
SCHEMAS = {
    SETTINGS: ("set", "?enabled !running !status !connections !waiting-for-key !start-action"),
    PROFILE: (EDIT, "*name hash-algorithms prf-algorithms encryption-algorithm dh-group lifetime dpd-interval"),
    PROPOSAL: (SWITCH, "*name !auth-algorithms encr-algorithms lifetime pfs-group ?disabled"),
    PEER: (SWITCH, "*name *address *local-address *profile *proposal *local-ts *remote-ts !exchange-mode "
           "?disabled comment !connection !child !status"),
    IDENTITY: (SWITCH, "*peer !auth-method my-id remote-id secret !has-secret key remote-key "
               "policy-template-group mode-configuration keymat-provider ppk-id ?disabled comment"),
    GROUP: (EDIT, "*name src-address dst-address proposal !identities !members !active-peers"),
    MODE: (EDIT, "*name ?responder address address-pool split-include static-dns ?system-dns #address-prefix-length "
           "!members !pool-size !pool-online !pool-offline !assigned-addresses"),
    KEY: ("add set remove generate-key import-key export-public-key", "*name ~public-key #key-size algorithm "
          "!fingerprint !local !identities"),
    ACTIVE: ("", "!id !state !connection !local-address !local-port !remote-address !remote-port !uptime !ph2-total"),
    STATS: ("", " ".join("!" + name for name in COUNTERS)),
}
SINGLE = {STATS, SETTINGS}
SECRET_FIELDS = {IDENTITY: {"secret"}, KEY: {"private"}}
HINTS = {
    SETTINGS: "Enable to let OpenROS own strongSwan and initiate enabled peers. Changes restart managed tunnels. Turning the service off also removes its traffic protection rules. Use separate firewall policy if traffic must remain blocked.",
    PROFILE: "IKEv2 with aes-256, sha256 or sha384 integrity and PRF, and ecp256, ecp384 or modp3072. "
             "Lifetime defaults to 8h and DPD to 30s.",
    PROPOSAL: "Tunnel ESP uses authenticated aes-256-gcm or aes-128-gcm and ecp256, ecp384 or modp3072 PFS. "
              "Lifetime defaults to 1h.",
    PEER: "Create a profile and proposal first. Use literal endpoint IPs and explicit, disjoint local and remote "
          "CIDRs. Peers start disabled. Add an identity, then enable to include it in /run/openros-ipsec/swanctl.conf. "
          "Use IPsec Settings to activate the service. Allow IKE, NAT traversal and ESP in the firewall.",
    GROUP: "Constrain which site-to-site selectors and ESP proposal an identity may use. Optional source and "
           "destination CIDRs bound the local and remote selectors respectively.",
    MODE: "Select one host address or a private responder pool CIDR. A responder's remote selector must match "
          "the pool or host. Set up to eight split-include CIDRs within the opposite selector. Offer up to two "
          "protected DNS addresses or copy current DNS once with system-dns=yes.",
    KEY: "Generate ecdsa-p256, ecdsa-p384 or RSA (3072 or 4096 bits), or import one public PEM or DER base64 "
         "SubjectPublicKeyInfo. Set renames a key and updates identity references. Verify fingerprints separately.",
    IDENTITY: "Use a local key and pinned remote-key pair, or a unique random secret of 32–128 printable ASCII characters. "
              "IDs default to the endpoint addresses and may be IPs or fully qualified DNS names. "
              "The secret is write-only. Disable the peer before removing its identity.",
    ACTIVE: "Established IKEv2 connections reported by local strongSwan. An absent VICI socket yields no rows.",
    STATS: "Inbound policy and state errors and outbound bundle counters from the Linux XFRM subsystem.",
}
DEFAULTS = {
    PROFILE: {"hash-algorithms": "sha256", "prf-algorithms": "sha256", "encryption-algorithm": "aes-256",
              "dh-group": "ecp256", "lifetime": "8h", "dpd-interval": "30s"},
    PROPOSAL: {"encr-algorithms": "aes-256-gcm", "pfs-group": "ecp256", "lifetime": "1h", "disabled": False},
    PEER: {"disabled": True},
    IDENTITY: {"disabled": False},
    MODE: {"responder": False},
    GROUP: {},
    KEY: {},
}
FIELDS = {
    PROFILE: {"name"},
    PROPOSAL: {"name"},
    PEER: {"name", "address", "local-address", "profile", "proposal", "local-ts", "remote-ts", "comment"},
    IDENTITY: {"peer", "my-id", "remote-id", "secret", "comment", "key", "remote-key",
               "policy-template-group", "mode-configuration", "keymat-provider", "ppk-id"},
    GROUP: {"name", "src-address", "dst-address", "proposal"},
    MODE: {"name", "address", "address-pool", "split-include", "static-dns"},
    KEY: {"name", "public-key", "private"},
}
GROUPS = ("ecp256", "ecp384", "modp3072")
ESP = {"aes-256-gcm": "aes256gcm16", "aes-128-gcm": "aes128gcm16"}


def _interval(value, minimum, maximum):
    match = re.fullmatch(r"([1-9][0-9]{0,5})([smh]?)", value)
    if match:
        seconds = int(match[1]) * {"": 1, "s": 1, "m": 60, "h": 3600}[match[2]]
        if minimum <= seconds <= maximum:
            return seconds
    raise ValueError(f"Expected a duration between {minimum} and {maximum} seconds, optionally suffixed s, m or h")


def _endpoint(value):
    if "%" in value:
        raise ValueError("Scoped addresses cannot be used as IPsec endpoints")
    addr = ipaddress.ip_address(value)
    if addr.is_unspecified or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
        raise ValueError("Expected a unicast IPsec endpoint")
    return addr


def _selector(value):
    if "/" not in value or "%" in value:
        raise ValueError("Specify a network with an explicit prefix length")
    network = ipaddress.ip_network(value)
    if not network.prefixlen or network.is_multicast or network.is_loopback or network.is_link_local:
        raise ValueError("Specify a non-default unicast subnet for the tunnel")
    return network


def _auth_id(value):
    # Restrict IKE identities to concrete IPs or DNS labels. Wildcards, quotes,
    # line breaks, config delimiters and swanctl expansion syntax are excluded.
    if any(c.isalpha() for c in value) and "." in value and ":" not in value:
        if len(value) > 253 or not all(
                re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                for label in value.split(".")):
            raise ValueError("Invalid IPsec identity name")
        return "@" + value.lower()
    return str(_endpoint(value))


def _ids(peer, identity):
    return (_auth_id(identity.get("my-id", peer["local-address"])),
            _auth_id(identity.get("remote-id", peer["address"])))


def _spki(key):
    from cryptography.hazmat.primitives import serialization as ser
    return key.public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)


def _generate(row, algorithm, size):
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    if not algorithm:
        algorithm = {256: "ecdsa-p256", 384: "ecdsa-p384", 3072: "rsa", 4096: "rsa"}.get(size or 256)
    if algorithm == "rsa" and (size is None or size in (3072, 4096)):
        key = rsa.generate_private_key(public_exponent=65537, key_size=size or 3072)
    elif algorithm in ("ecdsa-p256", "ecdsa-p384") and size in (None, int(algorithm[-3:])):
        key = ec.generate_private_key(ec.SECP384R1() if algorithm.endswith("384") else ec.SECP256R1())
    else:
        raise ValueError("Select ECDSA P-256 or P-384, or RSA with 3072 or 4096 bits")
    der = key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    row["private"] = base64.b64encode(der).decode("ascii")
    row["public-key"] = base64.b64encode(_spki(key.public_key())).decode("ascii")


def _algorithm(public):
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    if isinstance(public, ec.EllipticCurvePublicKey) and isinstance(public.curve, (ec.SECP256R1, ec.SECP384R1)):
        return "ecdsa-p" + str(public.key_size)
    if (isinstance(public, rsa.RSAPublicKey) and public.key_size in (3072, 4096)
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


def _prefixes(raw):
    items = [_selector(value.strip()) for value in raw.split(",")]
    if len(items) > 8 or any(a.version == b.version and a.overlaps(b)
                             for i, a in enumerate(items) for b in items[i+1:]):
        raise ValueError("Choose up to eight disjoint IPsec prefixes")
    return items


def _virtual(mode):
    if bool(mode.get("address")) == bool(mode.get("address-pool")):
        raise ValueError("Use one address or one responder address-pool CIDR")
    if mode.get("address"):
        return ipaddress.ip_network(_endpoint(mode["address"]))
    network = _selector(mode["address-pool"])
    private = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16") if network.version == 4 else ("fc00::/7",)
    if (not mode["responder"] or not 4 <= network.num_addresses <= 4096
            or not any(network.subnet_of(ipaddress.ip_network(n)) for n in private)):
        raise ValueError("Use a responder pool of 4 to 4096 private IPv4 or unique-local IPv6 addresses")
    return network


def _validate_row(path, row):
    if (not isinstance(row, dict) or row.keys() - FIELDS[path] - DEFAULTS[path].keys() - {".id"}
            or DEFAULTS[path].keys() - row.keys() or ".id" not in row):
        raise ValueError("Invalid IPsec row")
    for key, value in row.items():
        if key in ("disabled", "responder"):
            if type(value) is not bool:
                raise ValueError(f"Expected {key}=yes or {key}=no")
        elif (not isinstance(value, str) or not value.isprintable() or len(value) >
              (4096 if path == KEY and key in ("public-key", "private") else
               512 if key in ("split-include", "src-address", "dst-address") else 256)):
            raise ValueError("Invalid IPsec field")
    if not re.fullmatch(r"\*[0-9A-F]{8}", row[".id"]):
        raise ValueError("Invalid IPsec ID")
    if path != IDENTITY and not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}", row.get("name", "")):
        raise ValueError("Invalid IPsec profile, proposal or peer name")
    if path == PROFILE:
        if (row["dh-group"] not in GROUPS or row["encryption-algorithm"] != "aes-256"
                or row["hash-algorithms"] not in ("sha256", "sha384")
                or row["prf-algorithms"] not in ("sha256", "sha384")):
            raise ValueError("Unsupported IKEv2 algorithm")
        _interval(row["lifetime"], 600, 86400)
        _interval(row["dpd-interval"], 10, 3600)
    elif path == PROPOSAL:
        if row["encr-algorithms"] not in ESP or row["pfs-group"] not in GROUPS:
            raise ValueError("Unsupported ESP algorithm")
        _interval(row["lifetime"], 300, 86400)
    elif path == PEER:
        local, remote = (_endpoint(row.get(key, "")) for key in ("local-address", "address"))
        if local.version != remote.version or local == remote:
            raise ValueError("Specify distinct IPsec endpoints of the same address family")
        src, dst = (_selector(row.get(key, "")) for key in ("local-ts", "remote-ts"))
        if src.version != dst.version or src.overlaps(dst):
            raise ValueError("Specify non-overlapping local and remote networks of the same address family")
    elif path == KEY:
        _decode_key(row)
    elif path == GROUP:
        for field in ("src-address", "dst-address"):
            if field in row:
                _prefixes(row[field])
    elif path == MODE:
        _virtual(row)
        if "split-include" in row:
            _prefixes(row["split-include"])
        _dns(row)
    else:
        secret = row.get("secret", "")
        if "keymat-provider" in row or "ppk-id" in row:
            from openros_keymat import TOKEN
            if not TOKEN.fullmatch(row.get("ppk-id", "")) or not TOKEN.fullmatch(row.get("keymat-provider", "")):
                raise ValueError("Specify both keymat-provider and the paired PPK ID")
        if "key" in row or "remote-key" in row:
            if "secret" in row or not row.get("key") or not row.get("remote-key"):
                raise ValueError("Select a local key and remote-key without a shared secret")
        elif not re.fullmatch(r"[ -~]{32,128}", secret) or not secret.strip():
            raise ValueError("Supply a unique pre-shared key of 32–128 printable ASCII characters")
        for key in ("my-id", "remote-id"):
            if key in row:
                _auth_id(row[key])


def _check_identity(index, peer, identity):
    if "key" in identity:
        local = index[KEY].get(identity["key"])
        remote = index[KEY].get(identity["remote-key"])
        if not local or "private" not in local or not remote or "private" in remote:
            raise ValueError("Choose a generated local IPsec key and an imported remote public key")
    if "policy-template-group" in identity:
        group = index[GROUP].get(identity["policy-template-group"])
        if not group or group.get("proposal", peer["proposal"]) != peer["proposal"]:
            raise ValueError("Choose an existing policy group matching this peer's proposal")
        for field, side in (("src-address", "local-ts"), ("dst-address", "remote-ts")):
            if field in group:
                network = _selector(peer[side])
                if not any(network.version == bound.version and network.subnet_of(bound)
                           for bound in _prefixes(group[field])):
                    raise ValueError("The IPsec selectors must be inside the policy group bounds")
    if "mode-configuration" in identity:
        mode = index[MODE].get(identity["mode-configuration"])
        if not mode:
            raise ValueError("Choose an existing IPsec mode configuration")
        host, subnet = ("remote-ts", "local-ts") if mode["responder"] else ("local-ts", "remote-ts")
        if _selector(peer[host]) != _virtual(mode):
            raise ValueError(f"The {host} selector must equal the VIP or address pool")
        scope = _selector(peer[subnet])
        protected = _prefixes(mode["split-include"]) if mode.get("split-include") else [scope]
        if any(net.version != scope.version or not net.subnet_of(scope) for net in protected):
            raise ValueError(f"IPsec split-include must stay within {subnet}")
        if any(not any(server in net for net in protected) for server in _dns(mode)):
            raise ValueError("The offered DNS servers must be within the protected local network")


def validate_settings(data):
    if (not isinstance(data, dict) or set(data) - {"schema", "tables", "enabled"}
            or type(data.get("enabled", False)) is not bool or type(data.get("schema")) is not int
            or "tables" not in data
            or data["schema"] != 1 or not isinstance(data["tables"], dict)
            or set(data["tables"]) not in (set(FIELDS), set(FIELDS) - {MODE, GROUP, KEY})):
        raise ValueError("Invalid IPsec configuration")
    index, ids = {p: {} for p in FIELDS}, set()
    for path, rows in data["tables"].items():
        if not isinstance(rows, list) or len(rows) > 128:
            raise ValueError("Invalid IPsec table")
        index[path] = {}
        for row in rows:
            _validate_row(path, row)
            key = row.get("peer") if path == IDENTITY else row["name"]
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
    for group in index[GROUP].values():
        if "proposal" in group and group["proposal"] not in index[PROPOSAL]:
            raise ValueError("Select an existing policy group proposal")
    identities, selectors, secrets_seen, assigned = set(), [], set(), {}
    pooled_pairs = {}
    remote_ids, pinned_ids = set(), set()
    for name, peer in index[PEER].items():
        proposal = index[PROPOSAL].get(peer.get("proposal"))
        if not proposal or peer.get("profile") not in index[PROFILE]:
            raise ValueError("Each peer requires an existing profile and proposal")
        identity = index[IDENTITY].get(name)
        if identity:
            _check_identity(index, peer, identity)
        if peer["disabled"]:
            continue
        if not identity or identity["disabled"] or proposal["disabled"]:
            raise ValueError("An enabled IPsec peer needs an enabled identity and proposal")
        pair = _ids(peer, identity)
        # Raw public keys are bound to the remote IKE identity by strongSwan.
        # Never allow another connection to associate that ID with another key.
        if pair[1] in pinned_ids or ("key" in identity and pair[1] in remote_ids):
            raise ValueError("Use a distinct remote IKE identity for each public key")
        remote_ids.add(pair[1])
        if "key" in identity:
            pinned_ids.add(pair[1])
        credential = ("psk", identity["secret"]) if "secret" in identity else ("key", identity["remote-key"])
        if pair[0] == pair[1] or pair in identities or credential in secrets_seen:
            raise ValueError("Use distinct identities and a unique key for each active peer")
        identities.add(pair)
        secrets_seen.add(credential)
        local, remote = _selector(peer["local-ts"]), _selector(peer["remote-ts"])
        shared = None
        if "mode-configuration" in identity:
            mode = index[MODE][identity["mode-configuration"]]
            vip = _virtual(mode)
            shared = mode["name"] if mode.get("address-pool") else None
            if (any(vip.version == n.version and vip.overlaps(n) and (not shared or shared != owner)
                    for n, owner in assigned.items()) or any(_endpoint(peer[k]) in vip for k in ("local-address", "address"))):
                raise ValueError("Use a distinct VIP or shared responder pool outside the IKE endpoints")
            assigned[vip] = shared
        for a, b in selectors:
            if local.version == a.version and local.overlaps(a) and remote.overlaps(b):
                if not shared or (a, b) != (local, remote) or pooled_pairs.get((a, b)) != shared:
                    raise ValueError("IPsec traffic selectors conflict with another enabled peer")
        pooled_pairs[local, remote] = shared
        selectors.append((local, remote))
    if data.get("enabled"):
        active = [p for p in index[PEER].values() if not p["disabled"]]
        if len({ike.reqid(p) for p in active}) != len(active):
            raise ValueError("Recreate one of the peers with a conflicting request ID")
        for p in active:
            for local, remote in selectors:
                if _endpoint(p["local-address"]) in local and _endpoint(p["address"]) in remote:
                    raise ValueError("Exclude IKE endpoints from protected selector pairs")
    return index


def _name(peer):
    return "openros-" + peer[".id"][1:]


def _public(path, row, managed=False):
    public = {k: v for k, v in row.items() if k not in ("secret", "private")}
    if path == IDENTITY:
        public.update({"auth-method": "pre-shared-key" if "secret" in row else "digital-signature",
                       "has-secret": "secret" in row})
    elif path == MODE:
        public["address-prefix-length"] = _virtual(row).prefixlen
    elif path == KEY:
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        key = load_der_public_key(base64.b64decode(row["public-key"]))
        public.update({"key-size": key.key_size, "algorithm": _algorithm(key), "local": "private" in row,
                       "fingerprint": hashlib.sha256(base64.b64decode(row["public-key"])).hexdigest()})
    elif path == PEER:
        public.update({"connection": _name(row), "child": _name(row) + "-net", "exchange-mode": "ike2",
                       "status": "disabled" if row["disabled"] else
                       ("loaded" if ike.running() else "inactive") if managed else "manual-load"})
    elif path == PROPOSAL:
        public["auth-algorithms"] = "aead"
    return public


def _render(data):
    index = validate_settings(data)
    connections, keys, pools = [], [], {}
    for name, peer in index[PEER].items():
        if peer["disabled"]:
            continue
        profile, esp = index[PROFILE][peer["profile"]], index[PROPOSAL][peer["proposal"]]
        identity = index[IDENTITY][name]
        local_id, remote_id = _ids(peer, identity)
        tag = _name(peer)
        mode = index[MODE].get(identity.get("mode-configuration"))
        config = ""
        local_ts, remote_ts = str(_selector(peer["local-ts"])), str(_selector(peer["remote-ts"]))
        if mode:
            vip = _virtual(mode)
            split = ", ".join(map(str, _prefixes(mode["split-include"]))) if mode.get("split-include") else ""
            if mode["responder"]:
                pool = "vip-" + mode[".id"][1:]
                config = f"\n    pools = {pool}"
                dns = ", ".join(map(str, _dns(mode)))
                dns_line = f"\n    dns = {dns}" if dns else ""
                source = str(vip) if vip.num_addresses == 1 else f"{vip[1]}-{vip[-2]}"
                pools[pool] = f"  {pool} {{\n    addrs = {source}{dns_line}\n  }}"
                local_ts, remote_ts = split or local_ts, "dynamic"
            else:
                config = f"\n    vips = {vip.network_address}"
                remote_ts = split or remote_ts
        if "keymat-provider" in identity:
            from openros_keymat import ppk
            token = identity["ppk-id"]
            value = ppk(identity["keymat-provider"], token)
            config += f"\n    ppk_id = {token}\n    ppk_required = yes"
            keys.append(f"  ppk-{tag} {{\n    id = {token}\n    secret = 0x{value.hex()}\n  }}")
        local_auth = remote_auth = "psk"
        if "key" in identity:
            def auth(field):
                ref = index[KEY][identity[field]][".id"][1:]
                return f"pubkey\n      pubkeys = {RUN}/pins/ike-{ref}.pem"
            local_auth, remote_auth = auth("key"), auth("remote-key")
        ike_alg = f"aes256-{profile['hash-algorithms']}-prf{profile['prf-algorithms']}-{profile['dh-group']}"
        esp_alg = ESP[esp["encr-algorithms"]] + "-" + esp["pfs-group"]
        lifetime = _interval(esp["lifetime"], 300, 86400)
        lifecycle = (f"reqid = {ike.reqid(peer)}\n        start_action = trap|start\n"
                     "        close_action = trap\n        dpd_action = restart"
                     if data.get("enabled") else
                     "start_action = none\n        close_action = none\n        dpd_action = clear")
        if mode and data.get("enabled"):
            # No trap-based initiation for unassigned VIPs. The existing nft
            # guard covers the fixed selectors before and after negotiation.
            action = "none" if mode["responder"] else "start"
            dpd = "clear" if mode["responder"] else "restart"
            lifecycle = (f"reqid = {ike.reqid(peer)}\n        start_action = {action}\n"
                         f"        close_action = none\n        dpd_action = {dpd}")
        # Use only canonical IPs, networks, integer durations, IDs and fixed
        # algorithm names. No profile names or comments enter swanctl syntax.
        connections.append(f"""  {tag} {{
    version = 2
    local_addrs = {_endpoint(peer['local-address'])}
    remote_addrs = {_endpoint(peer['address'])}
    proposals = {ike_alg}
    mobike = no{config}
    rekey_time = {_interval(profile['lifetime'], 600, 86400)}s
    dpd_delay = {_interval(profile['dpd-interval'], 10, 3600)}s
    local {{
      auth = {local_auth}
      id = {local_id}
    }}
    remote {{
      auth = {remote_auth}
      id = {remote_id}
    }}
    children {{
      {tag}-net {{
        mode = tunnel
        local_ts = {local_ts}
        remote_ts = {remote_ts}
        esp_proposals = {esp_alg}
        rekey_time = {lifetime * 9 // 10}s
        life_time = {lifetime}s
        {lifecycle}
      }}
    }}
  }}""")
        if "secret" not in identity:
            continue
        key = identity["secret"].encode("ascii").hex()
        keys.append(f"""  ike-{tag} {{
    id-1 = {local_id}
    id-2 = {remote_id}
    secret = 0x{key}
  }}""")
    pool_config = ["pools {", *pools.values(), "}"] if pools else []
    return "\n".join(["connections {", *connections, "}", "secrets {", *keys, "}", *pool_config, ""])


@contextmanager
def _locked():
    RUN.mkdir(mode=0o700, exist_ok=True)
    with (RUN / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        data = json.loads(STATE.read_text()) if STATE.exists() else {"schema": 1, "tables": {p: [] for p in FIELDS}}
        validate_settings(data)
        for path in (KEY, GROUP, MODE):
            data["tables"].setdefault(path, [])
        yield data


def _active():
    if not VICI.is_socket():
        return []
    try:
        proc = subprocess.run(["swanctl", "--list-sas", "--noblock", "--uri", "unix://" + str(VICI)],
                              capture_output=True, text=True, errors="replace", timeout=4)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("Local IKEv2 status unavailable") from None
    if proc.returncode:
        raise ValueError("Local IKEv2 status unavailable")
    # Return only parsed identifiers, endpoints and counters. Never forward SA
    # records, key material, remote identity strings or daemon diagnostics.
    rows, row = [], None
    for line in proc.stdout.splitlines():
        if line and not line[0].isspace():
            row = None
            found = re.fullmatch(r"[^:]+: #(\d+), ESTABLISHED, IKEv2,.*", line)
            if found:
                row = {".id": "*" + format(int(found[1]), "X"), "id": found[1],
                       "state": "established", "ph2-total": 0}
                name = line.partition(":")[0]
                if re.fullmatch(r"openros-[0-9A-F]{8}", name):
                    row["connection"] = name
                rows.append(row)
        elif row:
            addr = re.fullmatch(r"\s*(local|remote)\s+.* @ ([0-9a-fA-F.:]+)\[(\d{1,5})\]\s*", line)
            age = re.match(r"\s*established (\d+)s ago", line)
            if addr:
                try:
                    row[addr[1] + "-address"] = str(ipaddress.ip_address(addr[2]))
                    row[addr[1] + "-port"] = int(addr[3])
                except ValueError:
                    continue
            elif age:
                row["uptime"] = age[1] + "s"
            elif re.search(r"reqid \d+, INSTALLED,", line):
                row["ph2-total"] += 1
    return rows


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


def _settings(data):
    count = sum(not x["disabled"] for x in data["tables"][PEER])
    enabled = data.get("enabled", False)
    running = enabled and ike.running()
    peers = {p["name"] for p in data["tables"][PEER] if not p["disabled"]}
    waiting = _missing(data)
    peers.difference_update(waiting)
    roles = {mode["name"]: mode["responder"] for mode in data["tables"].get(MODE, ())}
    actions = {"none" if roles[i["mode-configuration"]] else "start"
               for i in data["tables"][IDENTITY] if i["peer"] in peers and "mode-configuration" in i}
    if any(i["peer"] in peers and "mode-configuration" not in i for i in data["tables"][IDENTITY]):
        actions.add("trap|start")
    return {".id": "*1", "enabled": enabled, "running": running, "connections": count,
            "waiting-for-key":",".join(sorted(waiting)),
            "status": ("disabled" if not enabled else "failed" if peers and not running else
                       "waiting for key material" if waiting else "running" if running else "idle"),
            "start-action": (",".join(sorted(actions)) or "none") if enabled else "manual"}


def _stage(data):
    """Load only credentials in use, relative to the private swanctl directory."""
    rendered = _render(data)
    files = {}
    peers = {p["name"] for p in data["tables"][PEER] if not p["disabled"]}
    selected = {identity[field] for identity in data["tables"].get(IDENTITY, ())
                if identity["peer"] in peers and "key" in identity for field in ("key", "remote-key")}
    for row in data["tables"].get(KEY, ()):
        if row["name"] not in selected:
            continue
        from cryptography.hazmat.primitives import serialization as ser
        name = "ike-" + row[".id"][1:] + ".pem"
        public, private = _decode_key(row)
        files[RUN / "pins" / name] = public.public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)
        if private:
            files[RUN / "pkcs8" / name] = private.private_bytes(
                ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
    for target, payload in files.items():
        atomic(target, payload.decode("ascii"))
    for directory in (RUN / "pins", RUN / "pkcs8"):
        for path in directory.glob("ike-????????.pem"):
            if path not in files and re.fullmatch(r"ike-[0-9A-F]{8}\.pem", path.name):
                path.unlink()
    atomic(CONFIG, rendered)


def _activate(data, *, apply=True):
    # The key cache is volatile. A missing PPK excludes only that connection
    # from swanctl. Keep the original traffic guards for all protected peers.
    waiting = _missing(data)
    staged = data
    if waiting:
        staged = deepcopy(data)
        for peer in staged["tables"][PEER]:
            if peer["name"] in waiting:
                peer["disabled"] = True
    _stage(staged)
    if apply:
        if waiting and data.get("enabled") and not ike._peers(staged):
            ike.protect(data)
            ike._stop()
        else:
            ike.apply(data)


def _commit(before, updated):
    validate_settings(updated)
    active = before.get("enabled") or updated.get("enabled")
    if updated.get("enabled"):
        absent = _missing(updated)
        prior = _missing(before) if before.get("enabled") else {}
        if any(prior.get(peer)!=key for peer,key in absent.items()):
            raise ValueError("Obtain matching key material before enabling or changing a protected peer")
    try:
        _activate(updated,apply=active)
        atomic(STATE, json.dumps(updated, sort_keys=True) + "\n")
    except Exception:
        _activate(before,apply=active)
        raise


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


def read(path):
    if path == SETTINGS:
        with _locked() as data:
            return [_settings(data)]
    if path == STATS:
        return _statistics()
    if path == ACTIVE:
        return _active()
    if path not in FIELDS:
        raise ValueError("Unsupported IPsec menu")
    with _locked() as data:
        rows = [_public(path, row, data.get("enabled")) for row in data["tables"][path]]
        if path==PEER:
            missing = _missing(data)
            for item in rows:
                if item["name"] in missing:
                    item["status"] = "waiting for key material"
        if path == KEY:
            for row in rows:
                row["identities"] = ",".join(i["peer"] for i in data["tables"][IDENTITY]
                                             if row["name"] in (i.get("key"), i.get("remote-key")))
        if path in (GROUP, MODE):
            pools = _leases() if path == MODE and data.get("enabled") else {}
            reference = "policy-template-group" if path == GROUP else "mode-configuration"
            installed = ({s.get("connection") for s in _active() if s["ph2-total"]}
                         if path == GROUP and data.get("enabled") and ike.running() else set())
            enabled = {p["name"] for p in data["tables"][PEER] if not p["disabled"] and _name(p) in installed}
            for row in rows:
                members = [i for i in data["tables"][IDENTITY] if i.get(reference) == row["name"]]
                row["members"] = ",".join(i[".id"] for i in members)
                if path == MODE and row["responder"]:
                    network = _virtual(row)
                    row["pool-size"] = max(1, network.num_addresses - 2)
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
    if path == SETTINGS:
        attrs = attrs.copy()
        if (verb != "set" or attrs.pop(".id", "*1") != "*1" or set(attrs) != {"enabled"}
                or type(attrs["enabled"]) is not bool):
            raise ValueError("Specify enabled=yes or enabled=no")
        with _locked() as before:
            updated = {**before, "enabled": attrs["enabled"]}
            _commit(before, updated)
            return _settings(updated)
    if path not in FIELDS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported IPsec operation")
    attrs = attrs.copy()
    algorithm, bits, prefix = None, None, None
    if path == KEY and verb in ("add", "generate-key", "import-key"):
        algorithm, bits = attrs.pop("algorithm", None), attrs.pop("key-size", None)
        if bits is not None and (type(bits) is not int or bits not in (256, 384, 3072, 4096)):
            raise ValueError("Key size must be 256, 384, 3072 or 4096")
    if path == KEY and verb == "set" and attrs.keys() != {".id", "name"}:
        raise ValueError("Set changes the key name only")
    if path == MODE and verb in ("add", "set"):
        prefix = attrs.pop("address-prefix-length", None)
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
    if path == MODE and verb in ("add", "set") and attrs.pop("system-dns", False):
        from openros_network import load
        servers = load()["dns"].get("servers", [])
        if not servers or len(servers) > 2 or attrs.get("static-dns") not in (None, "", ",".join(servers)):
            raise ValueError("Use one or two configured system DNS servers, or set static-dns separately")
        attrs["static-dns"] = ",".join(servers)
    with _locked() as before:
        updated = deepcopy(before)
        rows = updated["tables"][path]
        if verb == "add":
            row = {".id": "*" + secrets.token_hex(4).upper(), **DEFAULTS[path]}
            rows.append(row)
        else:
            ref = attrs.pop(".id", "")
            row = next((r for r in rows if r[".id"] == ref), None)
            if row is None:
                raise ValueError("Select an existing IPsec entry")
        if verb in ("add", "set"):
            if not attrs or "private" in attrs or attrs.keys() - FIELDS[path] - DEFAULTS[path].keys():
                raise ValueError("Expected writable IPsec fields")
            if path in (GROUP, MODE) and verb == "set" and "name" in attrs:
                reference = "policy-template-group" if path == GROUP else "mode-configuration"
                for identity in updated["tables"][IDENTITY]:
                    if identity.get(reference) == row["name"]:
                        identity[reference] = attrs["name"]
            if path == KEY and verb == "set":
                for identity in updated["tables"][IDENTITY]:
                    for reference in ("key", "remote-key"):
                        if identity.get(reference) == row["name"]:
                            identity[reference] = attrs["name"]
            row.update(attrs)
            for field in {IDENTITY: ("policy-template-group", "mode-configuration", "key", "remote-key",
                                     "secret", "my-id", "remote-id", "keymat-provider", "ppk-id"),
                          GROUP: ("proposal", "src-address", "dst-address"),
                          MODE: ("static-dns", "split-include", "address", "address-pool")}.get(path, ()):
                if row.get(field) == "":
                    row.pop(field)
            if path == KEY and not row.get("public-key"):
                _generate(row, algorithm, bits)
            elif path == KEY and (algorithm or bits):
                _decode_key(row)
                actual = _public(path, row)
                if algorithm and actual["algorithm"] != algorithm or bits and actual["key-size"] != bits:
                    raise ValueError("The selected algorithm or size does not match the imported public key")
            if path == MODE and prefix is not None:
                if type(prefix) is not int or prefix != _virtual(row).prefixlen:
                    raise ValueError("The prefix length must match the host address or responder pool CIDR")
        elif attrs:
            raise ValueError("Unexpected IPsec operation arguments")
        elif path == KEY and verb == "export-public-key":
            public = _public(path, row)
            from cryptography.hazmat.primitives import serialization as ser
            key = ser.load_der_public_key(base64.b64decode(row["public-key"]))
            public["pem"] = key.public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode("ascii")
            return {k: public[k] for k in ("name", "algorithm", "key-size", "public-key", "fingerprint", "pem")}
        elif verb == "remove":
            rows.remove(row)
        else:
            row["disabled"] = verb == "disable"
        _commit(before, updated)
        return _public(path, row, updated.get("enabled"))


def protect():
    if STATE.exists():
        with _locked() as data:
            ike.protect(data)


def replay():
    with _locked() as data:
        if STATE.exists():
            _activate(data,apply=data.get("enabled",False))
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
