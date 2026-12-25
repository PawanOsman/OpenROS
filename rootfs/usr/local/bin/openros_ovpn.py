# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Dedicated OpenVPN TUN/TAP instances with certificate-bound clients and optional pools."""
from contextlib import suppress
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import time

import openros_access as access
import openros_crl as crl
import openros_names as names
import openros_network as net
import openros_ovpn_auth as auth_callback
import openros_ovpn_dns as peer_dns
import openros_provider as provider
import openros_storage as storage
from openros_ppp_options import credential, device
from openros_x509 import valid_at, same_key

CLIENT = "interface/ovpn-client"
BIND = "interface/ovpn-server"
SERVER = BIND + "/server"
CERTS = Path("/etc/openros/certs")
RUN = Path("/run/openros-ovpn")
DIAL = Path("/usr/local/bin/openros-ovpn-dial")
# Seconds after which openros_names looks for programs that ended.
REDIAL = 10
ALL = "0.0.0.0"
COMMON = ("*name #max-mtu #port protocol cipher #keepalive-timeout "
          "?disabled comment mode mac-address !actual-mac-address tls-version #key-renegotiate-sec "
          "!running !status !actual-interface !rx-bytes !tx-bytes")
SCHEMAS = {
    CLIENT: (provider.EDIT, COMMON + " ca-certificate certificate *connect-to server-name user password !password-set "
             "?verify-server-certificate ?don-t-add-pushed-routes-route-nopull ?add-default-route ?disconnect-notify auth "
             "?use-peer-dns !dns-servers profile !assigned-address !assigned-ipv6-address !connected-since"),
    SERVER: (provider.EDIT + " generate", COMMON + " *ca-certificate *certificate *local-address *network ?require-client-certificate !clients netmask "
             "?enable-tun-ipv6 tun-server-ipv6 #server-ipv6-prefix-length push-routes push-routes-ipv6 "
             "authentication redirect-gateway vrf user-authentication-method default-profile "
             "address-pool ipv6-pool-start !pool-size !pool-used !pool-free"),
    BIND: (provider.EDIT + " disconnect", "*server name *user address ipv6-address password !password-set "
           "?disabled comment !connected !rx-bytes !tx-bytes !client-id !peer-id "
           "routes ipv6-routes !connected-since !real-address !virtual-address !virtual-ipv6 !data-channel-cipher "
           "!tunnel-mtu !server-address"),
}
SECRET_FIELDS = {CLIENT: {"password"}, BIND: {"password"}}
HINTS = {
    CLIENT: "Use ip (TUN) or ethernet (TAP) with an IPv4 or IPv6 address or a DNS name. Any server certificate of the "
            "selected CA is accepted unless Server Name gives the exact Common Name. Without a certificate the client logs in "
            "with its user name and password, and checks the server only with verify-server-certificate=yes. "
            "Pushed routes are ignored by default. "
            "Accept them only from a trusted server. Peer DNS overrides default resolvers while connected. "
            "The IPv4 default route is an independent local choice.",
    SERVER: "Bind to an IPv4 or IPv6 address on main or a named VRF, or to all with 0.0.0.0. Use a dedicated private /16 to /29 "
            "network. The local-address of the profile is the server in it, or else the first host. Use Address Pool first-last for dynamic bindings and IPv6 Pool Start "
            "for matching dual-stack leases. With pap or mschap2 the PPP secrets for ovpn or any service log in too, each with an address "
            "inside the network. A client needs its certificate as well unless require-client-certificate=no. Generate creates an .ovpn "
            "profile in Files. Supply client.crt and client.key separately. No bridge or firewall changes.",
    BIND: "One certificate Common Name per client. Use fixed addresses or address=dynamic for a server pool. "
          "Routes and IPv6 Routes delegate private prefixes behind this client on a routed tunnel. "
          "On a server with pap or mschap2 an enabled binding with an address needs a password. One without an address names "
          "a user of the PPP secrets. Stop a server without passwords before editing its enabled bindings.",
}
COMMON_DEFAULT = {"max-mtu": 1500, "disabled": True, "protocol": "udp", "cipher": "aes256-gcm",
                  "port": 1194, "keepalive-timeout": 60}
DEFAULTS = {SERVER: COMMON_DEFAULT, CLIENT: COMMON_DEFAULT, BIND: {"disabled": True}}
MOST = 128
PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
NO_PULL = "don-t-add-pushed-routes-route-nopull"
EXTRA = {CLIENT: {NO_PULL: True, "add-default-route": False, "disconnect-notify": False, "auth": "sha256",
                  "use-peer-dns": False, "certificate": "none"},
         SERVER: {"enable-tun-ipv6": False, "server-ipv6-prefix-length": 64, "authentication": "sha256",
                  "redirect-gateway": "disabled", "vrf": "main", "user-authentication-method": "certificate",
                  "require-client-certificate": True}}
# The two names the reference has for a login with a name and a password. OpenVPN sends both inside TLS.
PASSWORD = ("pap", "mschap2")
CIPHERS = {"aes256-gcm": "AES-256-GCM", "aes192-gcm": "AES-192-GCM", "aes128-gcm": "AES-128-GCM",
           "chacha20-poly1305": "CHACHA20-POLY1305"}


def _settings(path, row):
    return {"tls-version": "any", "mode": "ip", "key-renegotiate-sec": 3600, **EXTRA[path], **row}


def _network(row):
    value = ipaddress.IPv4Network(row["network"])
    if row.get("netmask"):
        mask = row["netmask"]
        value = ipaddress.IPv4Network((value.network_address, mask))
        if mask not in (str(value.netmask), str(value.prefixlen)):
            raise ValueError("Use a dotted IPv4 netmask or prefix length")
    return value


def _here(row):
    """The address a server listens on. None is all of them."""
    return None if row["local-address"] == ALL else _transport(row["local-address"])


def _own(row, profile):
    """The address of the server inside the tunnel."""
    network = _network(row)
    address = ipaddress.IPv4Address(profile["local-address"]) if profile.get("local-address") else network[1]
    if address not in network or address in (network[0], network[-1]):
        raise ValueError(f"The local-address {address} of the PPP profile is not a host of the network {network}")
    return address


def _transport(value):
    return _v6(value) if ":" in value else _address(value)


def _remote(value):
    """The address of the server a client calls. None while its DNS name has none."""
    address = names.current(value, 0)
    return None if address is None else _transport(address)


def _pool(row):
    """Return the exact two address sets OpenVPN can assign by offset."""
    raw = row.get("address-pool")
    if not raw:
        if row.get("ipv6-pool-start"):
            raise ValueError("Configure the IPv4 pool first")
        return (), ()
    network = _network(row)
    start, sep, end = raw.partition("-")
    if not sep:
        raise ValueError("Enter the first and last pool addresses separated by a hyphen")
    first, last = _address(start), _address(end)
    count = int(last) - int(first) + 1
    if not 1 <= count <= 256 or first < network[2] or last >= network[-1]:
        raise ValueError("Use 1–256 contiguous IPv4 hosts outside the server and broadcast addresses")
    v4 = tuple(first + n for n in range(count))
    if not row.get("enable-tun-ipv6"):
        if row.get("ipv6-pool-start"):
            raise ValueError("Enable the IPv6 tunnel before configuring its pool")
        return v4, ()
    server = _v6(row["tun-server-ipv6"])
    prefix = ipaddress.IPv6Network((server, row.get("server-ipv6-prefix-length", 64)), strict=False)
    base = _v6(row.get("ipv6-pool-start", ""))
    if base <= prefix[0] or base + count - 1 not in prefix or base <= server <= base + count - 1:
        raise ValueError("Select an IPv6 pool start with space for every IPv4 lease, excluding the server")
    return v4, tuple(base + n for n in range(count))


def _delegated(binding):
    for family, key in ((4, "routes"), (6, "ipv6-routes")):
        raw = binding.get(key)
        if not raw:
            continue
        prefixes = raw.split(",")
        if len(prefixes) > 8:
            raise ValueError("Delegate at most eight prefixes per address family")
        for value in prefixes:
            prefix = ipaddress.ip_network(value.strip())
            if (prefix.version != family or family == 4 and (prefix.prefixlen < 16 or
                    not any(prefix.subnet_of(n) for n in PRIVATE)) or family == 6 and (
                    prefix.prefixlen < 48 or not prefix.subnet_of(ipaddress.IPv6Network("fc00::/7")))):
                raise ValueError("Delegate private IPv4 /16–32 or ULA IPv6 /48–128 prefixes only")
            yield prefix


def _profile(path, row, profiles):
    name = row.get("profile" if path == CLIENT else "default-profile")
    if not name:
        return {}
    profile = next((p for p in profiles if p["name"] == name), None)
    if not profile:
        raise ValueError("Select an existing OpenVPN PPP profile")
    if any(profile.get(k) for k in ("session-timeout", "on-up", "on-down")):
        raise ValueError("OpenVPN profiles cannot enforce PPP hooks or session limits")
    if path == CLIENT:
        if any(profile.get(k) for k in ("dns-server", "local-address", "remote-address")):
            raise ValueError("An OpenVPN client profile can set the idle timeout only")
    else:
        if profile.get("idle-timeout"):
            raise ValueError("OpenVPN cannot enforce the idle-timeout of a profile for the users of a server")
        _own(row, profile)
    return profile


def guard_profiles(before, after):
    if not DB.path.exists() or before == after:
        return
    tables = DB.load()
    for path in (CLIENT, SERVER):
        for row in tables[path]:
            name = row.get("profile" if path == CLIENT else "default-profile")
            if not name:
                continue
            new = _profile(path, row, after)
            prev = next((p for p in before if p["name"] == name), None)
            if access.settled(new, path == SERVER) != access.settled(prev, path == SERVER) and not row["disabled"]:
                raise ValueError("Disable the OpenVPN instance before changing its PPP profile")


def _v6(value):
    address = ipaddress.IPv6Address(value)
    if ("%" in value or address.is_link_local or address.is_multicast or address.is_unspecified
            or address.is_loopback or address.ipv4_mapped):
        raise ValueError("Use an unscoped IPv6 unicast address")
    return address


def _prefixes(row, family):
    values = row.get("push-routes-ipv6" if family == 6 else "push-routes", "")
    if not values:
        return []
    routes = [ipaddress.ip_network(s.strip()) for s in values.split(",")]
    if (len(routes) > 32 or len(set(routes)) != len(routes)
            or any(n.version != family or not n.prefixlen or n.is_link_local or n.is_multicast or n.is_loopback
                   for n in routes)):
        raise ValueError("Push up to 32 distinct, non-default routes of the correct address family")
    return routes


def _address(value):
    addr = ipaddress.IPv4Address(value)
    if addr.is_multicast or addr.is_reserved or addr.is_loopback or addr.is_unspecified or not int(addr) >> 24:
        raise ValueError("Use a unicast IPv4 address")
    return addr


def _validate(tables):
    if len(tables[CLIENT]) + len(tables[SERVER]) > 16 or len(tables[BIND]) > 256:
        raise ValueError("OpenVPN instance or binding limit exceeded")
    if sum(1 for r in tables[CLIENT] if r.get("use-peer-dns") and not r["disabled"]) > 1:
        raise ValueError("Only one active OpenVPN client may control default DNS")
    networks, users, seen, endpoints = {}, set(), set(), set()
    tunnels, macs, pap_servers, logins, pools = {}, set(), set(), set(), {}
    servers = {s["name"]: s for s in tables[SERVER]}
    for path in (SERVER, CLIENT):
        for row in tables[path]:
            row = _settings(path, row)
            if row["tls-version"] not in ("any", "only-1.2", "only-1.3"):
                raise ValueError("Use any (TLS 1.2 or newer), only-1.2 or only-1.3")
            if row["auth" if path == CLIENT else "authentication"] not in ("sha256", "sha384", "sha512"):
                raise ValueError("Choose SHA256, SHA384 or SHA512")
            net.number(row["key-renegotiate-sec"], 60, 86400)
            for key in ("certificate", "ca-certificate"):
                if path == SERVER or row.get(key):
                    provider.label(row[key])
            if row["certificate"] == row.get("ca-certificate"):
                raise ValueError("Choose distinct identity and CA certificates")
            ciphers = row["cipher"].split(",")
            if (row["protocol"] not in ("udp", "tcp") or set(ciphers) - CIPHERS.keys() or len(set(ciphers)) != len(ciphers)
                    or path == CLIENT and len(ciphers) > 1):
                raise ValueError("Choose UDP or TCP with AES-GCM or ChaCha20-Poly1305")
            if row["mode"] not in ("ip", "ethernet"):
                raise ValueError("Choose ip or ethernet mode")
            if row.get("mac-address"):
                mac = row["mac-address"].lower()
                if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac) or int(mac[:2], 16) & 3 != 2 or mac in macs:
                    raise ValueError("Use a unique locally administered unicast MAC address")
                macs.add(mac)
            net.number(row["port"], 1, 65535)
            net.number(row["max-mtu"], 1280, 1500)
            net.number(row["keepalive-timeout"], 20, 3600)
            if path == CLIENT:
                if row["disconnect-notify"] and row["protocol"] != "udp":
                    raise ValueError("Explicit disconnect notification needs UDP")
                if row["use-peer-dns"] and row[NO_PULL]:
                    raise ValueError("OpenVPN route-nopull blocks peer DNS options")
                if not names.is_name(row["connect-to"]):
                    _transport(row["connect-to"])
                if row.get("server-name"):
                    provider.label(row["server-name"])
                if bool(row.get("user")) != bool(row.get("password")):
                    raise ValueError("Specify both username and password or neither")
                if row["certificate"] == "none" and not row.get("user"):
                    raise ValueError("Set the user and the password, or the certificate of this client")
                if row["certificate"] != "none" and not row.get("ca-certificate"):
                    raise ValueError("Set the ca-certificate that signed the certificate of this client")
                if row.get("user"):
                    # They are lines of a file that OpenVPN reads as they are.
                    credential(row["user"], "user name")
                    credential(row["password"], "password")
                continue
            network = _network(row)
            net.name(row["vrf"])
            if row["user-authentication-method"] not in ("certificate", *PASSWORD):
                raise ValueError("Choose certificate, pap or mschap2")
            if row["user-authentication-method"] in PASSWORD:
                logins.add(row["name"])
                if not row["disabled"]:
                    pap_servers.add(row["name"])
            elif not row["require-client-certificate"]:
                raise ValueError("A server without client certificates needs user-authentication-method=pap or mschap2")
            if row["redirect-gateway"] not in ("disabled", "def1", "ipv6", "both"):
                raise ValueError("Choose disabled, def1, ipv6 or both for redirect-gateway")
            _prefixes(row, 4)
            net.number(row["server-ipv6-prefix-length"], 64, 112)
            if row.get("tun-server-ipv6"):
                _v6(row["tun-server-ipv6"])
            if row["enable-tun-ipv6"]:
                server = _v6(row.get("tun-server-ipv6", ""))
                prefix = ipaddress.IPv6Network((server, row["server-ipv6-prefix-length"]), strict=False)
                if server == prefix[0] or any(prefix.overlaps(n) for n in tunnels.values()):
                    raise ValueError("Choose a unique VPN prefix and a usable server address")
                tunnels[row["name"]] = prefix
                seen.add(server)
            elif row["redirect-gateway"] in ("ipv6", "both") or row.get("push-routes-ipv6"):
                raise ValueError("Enable the IPv6 tunnel before pushing IPv6 routes")
            _prefixes(row, 6)
            endpoint = (_here(row), row["port"], row["protocol"], row["vrf"])
            if not 16 <= network.prefixlen <= 29 or not any(network.subnet_of(n) for n in PRIVATE):
                raise ValueError(f"The network {network} is not a private one from /16 to /29")
            if other := next((name for name, n in networks.items() if network.overlaps(n)), None):
                raise ValueError(f"The servers {other} and {row['name']} have the same network {network}. Give each its own, "
                                 "with a PPP profile that has another local-address")
            if endpoint[0] and endpoint[0] in network or endpoint in endpoints:
                raise ValueError("Use distinct listener addresses outside the tunnel networks")
            networks[row["name"]] = network
            v4, v6 = pools[row["name"]] = _pool(row)
            seen.update(v4)
            seen.update(v6)
            endpoints.add(endpoint)
    delegated = {4: list(networks.values()), 6: list(tunnels.values())}
    for row in tables[BIND]:
        name, user = row["server"], provider.label(row["user"])
        if row.get("password") and not re.fullmatch(r"[0-9a-f]{32}\$[0-9a-f]{64}", row["password"]):
            raise ValueError("Invalid OpenVPN binding verifier")
        if not row.get("address"):
            if name not in logins or any(row.get(key) for key in ("password", "ipv6-address", "routes", "ipv6-routes")):
                raise ValueError("Set the address of a binding with a password, an IPv6 address or routes, and of every binding of "
                                 "a server without user-auth-method")
            if user.upper() == "DEFAULT" or (name, user) in users:
                raise ValueError(f"The server {name} has another binding for the user {user}")
            users.add((name, user))
            continue  # The PPP secret of the user has the rest.
        if name in pap_servers and not row["disabled"] and not row.get("password"):
            raise ValueError("Set a password on each enabled binding of a server with pap or mschap2")
        network = networks.get(name)
        if user.upper() == "DEFAULT" or not network or (name, user) in users:
            raise ValueError("Choose an existing server and unique client certificate name")
        users.add((name, user))
        for prefix in _delegated(row):
            if (servers[name].get("mode", "ip") != "ip" or prefix.version == 6 and name not in tunnels
                    or any(prefix.overlaps(other) for other in delegated[prefix.version])):
                raise ValueError("Use non-overlapping routed prefixes outside every tunnel network")
            delegated[prefix.version].append(prefix)
        if row["address"] == "dynamic":
            if not pools[name][0] or row.get("ipv6-address"):
                raise ValueError("Dynamic bindings require a server pool and no fixed IPv6 address")
            continue
        address = _address(row["address"])
        if row.get("ipv6-address"):
            address6 = _v6(row["ipv6-address"])
            if (name not in tunnels or address6 not in tunnels[name] or address6 == tunnels[name][0]
                    or address6 in seen):
                raise ValueError("Specify an unused IPv6 client address in the server prefix")
            seen.add(address6)
        elif name in tunnels and not row["disabled"] and any(s["name"] == name and not s["disabled"] for s in tables[SERVER]):
            raise ValueError("Each enabled binding on a dual-stack server requires an IPv6 assignment")
        if address not in network or address in (network[0], network[1], network[-1]) or address in seen:
            raise ValueError("Use a unique fixed client address outside the server pool")
        seen.add(address)
    for row in tables[SERVER]:
        if (not row["disabled"] and row["name"] not in logins
                and not any(b["server"] == row["name"] and b.get("address") and not b["disabled"] for b in tables[BIND])):
            raise ValueError("Enable at least one binding before starting this server")


DB = provider.Database("ovpn", SCHEMAS, DEFAULTS, set(), _validate, secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def in_use():
    return any(not r["disabled"] for p, rows in DB.load().items() if p != BIND for r in rows)


def check_certificate(name):
    if name in crl._names(crl.DB.load()):
        raise ValueError("A signed revocation list still refers to this certificate")
    tables = DB.load()
    if any(name in (r.get("certificate"), r.get("ca-certificate")) for p in (CLIENT, SERVER) for r in tables[p]):
        raise ValueError("The selected certificate is referenced by OpenVPN")


def validate_archive(files):
    # Only active profiles are replayed at startup. Disabled profiles may
    # legitimately be saved while waiting for the operator to install a key.
    tables = json.loads(files["openros/ovpn.json"])["tables"]
    for path in (SERVER, CLIENT):
        for row in tables[path]:
            if row["disabled"] or not row.get("ca-certificate"):
                continue
            ca = "openros/certs/" + row["ca-certificate"]
            own = "openros/certs/" + row["certificate"]
            if any(not files.get(key) for key in (ca + ".crt", own + ".crt", own + ".key")):
                raise ValueError("An enabled OpenVPN profile is missing a certificate or private key")
            if "openros/crl.json" in files:
                cfg = json.loads(files["openros/crl.json"])["tables"]["certificate/settings"][0]
                if cfg["use-crl"] and cfg.get("crl-store") == "ram":
                    raise ValueError("Use system CRL storage for enabled OpenVPN profiles in a backup")
                if cfg["use-crl"] and not files.get(ca + ".crl.pem"):
                    raise ValueError("An enabled OpenVPN profile requires a signed revocation list")


def _id(path, row):
    return ("ovc" if path == CLIENT else "ovs") + row[".id"][1:].lower()


def _device(path, row):
    """The interface of a client has the name of the client. That of a server has the name of the server, for all of its
    users, and keeps what it had at the start."""
    spare = _id(path, row)
    if path == SERVER:
        with suppress(OSError, ValueError, KeyError):
            return json.loads(storage._read(RUN / spare / "owner", 1024))["device"]
        return row["name"] if own(row) else spare
    return device(row["name"], spare)


def own(row):
    """Whether the interface of a server can have the name of the server. RouterOS has no interface for it, so another
    one may have the same name."""
    return bool(device(row["name"], "")) and not _elsewhere(row["name"])


def _elsewhere(name):
    from openros_rename import SERVICES, service
    return name in net.load()["links"] or service(name, SERVICES.keys() - {SERVER}) is not None


def served():
    """{device: name} of the servers. The users of one share its device."""
    return {_device(SERVER, row): row["name"] for row in DB.load()[SERVER]}


def shared():
    """The same of the servers whose device has another name. While another interface has the name, the device keeps its own."""
    return {dev: name for dev, name in served().items()
            if dev != name and not (Path("/sys/class/net") / name).exists() and not _elsewhere(name)}


def _listener(row, network):
    endpoint = _here(row)
    vrf = row["vrf"]
    active_vrfs = {entry["ifname"] for entry in json.loads(net.command("ip", "-j", "link", "show", "type", "vrf"))}
    if vrf != "main" and vrf not in active_vrfs:
        raise ValueError("OpenVPN listener VRF is unavailable")
    ready = endpoint is None
    for link in json.loads(net.command("ip", "-j", "addr", "show")):
        scope = link["ifname"] if link["ifname"] in active_vrfs else link.get("master")
        scope = scope if scope in active_vrfs else "main"
        for addr in link.get("addr_info", []):
            if not addr.get("local"):
                continue
            address = ipaddress.ip_address(addr["local"])
            # The users of the other PPP servers may have single addresses of the same pool.
            if address.version == 4 and addr["prefixlen"] < 32 and network.overlaps(
                    ipaddress.IPv4Network((address, addr["prefixlen"]), strict=False)):
                raise ValueError(f"The network {network} of the server is also on {link['ifname']}")
            if address == endpoint and scope == vrf and not addr.get("tentative") and not addr.get("dadfailed"):
                ready = True
    if not ready:
        raise ValueError(f"This router has no address {endpoint} in the VRF {vrf}")


def _route_guard(bindings):
    # Never take over an existing connected, local, or explicitly routed
    # network just because a certificate binding was configured.
    service_routes = [prefix for b in bindings for prefix in _delegated(b)]
    for family in {r.version for r in service_routes}:
        routes = json.loads(net.command("ip", "-j", "-" + str(family), "route", "show", "table", "all"))
        for route in routes:
            dst = route.get("dst")
            if not dst or dst == "default":
                continue
            target = ipaddress.ip_network(dst, strict=False)
            if target.prefixlen and any(n.version == family and n.overlaps(target) for n in service_routes):
                raise ValueError("The delegated client prefix overlaps an existing route")


def _public(name):
    from cryptography import x509
    try:
        # Exactly one. The daemon must not find a second trust anchor in the file that nobody looked at.
        return crl._single_pem(crl._read(CERTS / (name + ".crt"), 131072), "CERTIFICATE", 131072, x509.load_der_x509_certificate)
    except FileNotFoundError:
        raise ValueError(f"The certificate {name} is not on this router") from None


def _in_time(name, cert):
    from datetime import datetime, timezone
    if not valid_at(cert, datetime.now(timezone.utc)):
        raise ValueError(f"The certificate {name} is valid from {cert.not_valid_before_utc:%Y-%m-%d %H:%M} to "
                         f"{cert.not_valid_after_utc:%Y-%m-%d %H:%M} UTC, and it is {datetime.now(timezone.utc):%Y-%m-%d %H:%M} now")


def _signs(cert):
    from cryptography import x509
    basic, usage = crl._extension(cert, x509.BasicConstraints), crl._extension(cert, x509.KeyUsage)
    return basic is not None and basic.ca and (usage is None or usage.key_cert_sign)


def _authority(name):
    cert = _public(name)
    if not _signs(cert):
        raise ValueError(f"The certificate {name} is not for signing others")
    _in_time(name, cert)
    return cert


def _identity(path, row):
    """The files of the certificate that this end shows, after a look at what the other end would refuse. A certificate that
    may sign others can be one, since that is what a request without a key-usage makes."""
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    name, authority = row["certificate"], _authority(row["ca-certificate"])
    cert, key = _public(name), CERTS / (name + ".key")
    if not key.exists():
        raise ValueError(f"The private key of the certificate {name} is not on this router")
    if key.lstat().st_uid != 0 or key.lstat().st_mode & 0o077:
        raise ValueError("Private key must be root-only")
    _in_time(name, cert)
    purposes = crl._extension(cert, x509.ExtendedKeyUsage)
    role, word = ((ExtendedKeyUsageOID.CLIENT_AUTH, "tls-client") if path == CLIENT else
                  (ExtendedKeyUsageOID.SERVER_AUTH, "tls-server"))
    if purposes is None or role not in purposes:
        raise ValueError(f"The key-usage of the certificate {name} has no {word}")
    if not same_key(cert, load_pem_private_key(crl._read(key, 131072), password=None)):
        raise ValueError(f"The private key of the certificate {name} belongs to another one")
    try:
        cert.verify_directly_issued_by(authority)
    except Exception:
        raise ValueError(f"{row['ca-certificate']} did not sign the certificate {name}") from None
    return CERTS / (name + ".crt"), key


def _trusted(row, folder):
    """The file with the authorities whose servers a client accepts. None: it does not check its server."""
    if row.get("ca-certificate"):
        _authority(row["ca-certificate"])
        return CERTS / (row["ca-certificate"] + ".crt")
    if not row["verify-server-certificate"]:
        return None
    from cryptography.hazmat.primitives.serialization import Encoding
    found = []
    for path in sorted(CERTS.glob("*.crt")):
        with suppress(OSError, ValueError):
            if _signs(cert := _public(path.stem)):
                found.append(cert.public_bytes(Encoding.PEM))
    if not found:
        raise ValueError("There is no certificate authority on this router to check the server with. Import it, "
                         "or set verify-server-certificate=no")
    storage._write(folder / "ca.pem", b"".join(found))
    return folder / "ca.pem"


def _config(path, row, bindings, folder, dev):
    profile = _profile(path, row, access._load()["tables"][access.PROFILE])
    # Clients that were saved without a choice have always checked their server.
    checks = [f"verify-x509-name {row['connect-to']} name"] if path == CLIENT and row.get("verify-server-certificate") else []
    row = _settings(path, row)
    files = [f"{word} {file}" for word, file in zip(("cert", "key"), _identity(path, row))] if row["certificate"] != "none" else []
    if ca := _trusted(row, folder) if path == CLIENT else CERTS / (row["ca-certificate"] + ".crt"):
        files.append(f"ca {ca}")
    remote = _remote(row["connect-to"]) if path == CLIENT else _here(row)
    # A socket for IPv6 takes IPv4 clients too.
    proto = row["protocol"] + str(remote.version if remote else 6)
    if row["protocol"] == "tcp":
        proto += "-client" if path == CLIENT else "-server"
    cipher = ":".join(CIPHERS[name] for name in row["cipher"].split(","))
    delay = row["keepalive-timeout"]
    minimum = "1.3" if row["tls-version"] == "only-1.3" else "1.2"
    auth = row["auth" if path == CLIENT else "authentication"].upper()
    ethernet = row["mode"] == "ethernet"
    lines = [f"dev {dev}", "dev-type tap" if ethernet else "dev-type tun", "disable-dco", f"proto {proto}",
             *files, f"tls-version-min {minimum}", "allow-compression no",
             "script-security 1", f"data-ciphers {cipher}", f"auth {auth}", f"tun-mtu {row['max-mtu']}",
             f"reneg-sec {row['key-renegotiate-sec']}",
             f"keepalive {min(10, delay//4)} {delay}", "verb 1"]
    if not ethernet:
        lines.append("topology subnet")
    elif row.get("mac-address"):
        lines.append("lladdr " + row["mac-address"])
    if row["tls-version"] != "any":
        lines.append("tls-version-max " + minimum)
    revocations = crl.required_file(row["ca-certificate"]) if row.get("ca-certificate") else None
    if revocations:
        lines.append(f"crl-verify {revocations}")
    if path == CLIENT:
        lines += ["client", "nobind", "remote-cert-tls server",
                  *([f"verify-x509-name {row['server-name']} name"] if row.get("server-name") else checks),
                  f"management {folder}/control unix", "management-client-user root",
                  f"remote {remote} {row['port']}", "auth-nocache",
                  'pull-filter ignore "redirect-gateway"', 'pull-filter ignore "redirect-private"']
        if row["use-peer-dns"]:
            hook = f"/usr/bin/python3 -I -B /usr/local/bin/openros_ovpn_dns.py {dev}"
            lines.remove("script-security 1")
            lines += ["script-security 2", f'up "{hook}"', f'down "{hook}"', "up-restart", "down-pre",
                      'pull-filter accept "dhcp-option DNS "', 'pull-filter accept "dhcp-option DNS6 "']
        lines += ['pull-filter ignore "dhcp-option"', 'pull-filter ignore "dns "']
        if row[NO_PULL]:
            lines.append("route-nopull")
        if profile.get("idle-timeout"):
            lines.append("inactive " + str(access._duration(profile["idle-timeout"])))
        if row["add-default-route"]:
            lines.append("redirect-gateway def1")
        if row["disconnect-notify"]:
            lines.append("explicit-exit-notify 1")
        if row.get("user"):
            storage._write(folder / "auth", _login(row))
            # A server may refuse a user for a while, such as until it lets go of his former session. Without this the program ends.
            lines += [f"auth-user-pass {folder}/auth", "auth-retry nointeract"]
    else:
        network, own = _network(row), _own(row, profile)
        if taken := next((b["user"] for b in bindings if b["address"] == str(own)), None):
            raise ValueError(f"The address {own} of the server is also the one of the user {taken}")
        _listener(row, network)
        _route_guard(bindings)
        if row["vrf"] != "main":
            lines.append("bind-dev " + row["vrf"])
        for address in profile.get("dns-server", "").split(","):
            if address:
                lines.append(f'push "dhcp-option DNS {access._ip(address)}"')
        for address in filter(None, profile.get("wins-server", "").split(",")):
            lines.append(f'push "dhcp-option WINS {access._ip(address)}"')
        if row["user-authentication-method"] in PASSWORD:
            (folder / "prompt").mkdir(mode=0o700)
            lines.remove("script-security 1")
            lines += ["script-security 2", f"tmp-dir {folder}/prompt",
                      f'auth-user-pass-verify "/usr/bin/python3 -I -B /usr/local/bin/openros_ovpn_auth.py {folder.name}" via-file']
        (folder / "clients").mkdir(mode=0o700)
        _publish(row, bindings, folder)
        if row["enable-tun-ipv6"]:
            server = _v6(row["tun-server-ipv6"])
            bits = row["server-ipv6-prefix-length"]
            block = ipaddress.IPv6Network((server, bits), strict=False)
            for link in json.loads(net.command("ip", "-j", "-6", "addr", "show")):
                for a in link.get("addr_info", []):
                    if a.get("local") and block.overlaps(ipaddress.IPv6Network((a["local"], a["prefixlen"]), strict=False)):
                        raise ValueError("The IPv6 VPN prefix overlaps a connected network")
            peer = block[1] if server != block[1] else block[2]
            lines += [f"ifconfig-ipv6 {server}/{bits} {peer}", 'push "tun-ipv6"']
        pool4, pool6 = _pool(row)
        if pool4:
            lines.append(f"ifconfig-pool {pool4[0]} {pool4[-1]} {network.netmask}")
            if pool6:
                lines.append(f"ifconfig-ipv6-pool {pool6[0]}/{bits}")
        for prefix in _prefixes(row, 4):
            lines.append(f'push "route {prefix.network_address} {prefix.netmask}"')
        for prefix in _prefixes(row, 6):
            lines.append(f'push "route-ipv6 {prefix}"')
        flags = {"def1": "def1", "ipv6": "ipv6 !ipv4", "both": "def1 ipv6"}.get(row["redirect-gateway"])
        if flags:
            lines.append(f'push "redirect-gateway {flags}"')
        lines += [_route(prefix) for b in bindings for prefix in _delegated(b)]
        # With certificates alone, only the listed clients can connect. Accounts can come and go while the server runs.
        most = max(len(bindings), MOST) if row["user-authentication-method"] in PASSWORD else len(bindings)
        lines += [*(["remote-cert-tls client", "verify-client-cert require"] if row["require-client-certificate"] else
                    ["verify-client-cert none", "username-as-common-name"]),
                  *([f"local {remote}"] if remote else ["multihome"] if row["protocol"] == "udp" else []), f"port {row['port']}", "dh none",
                  "mode server", "tls-server", f"ifconfig {own} {network.netmask}", f'push "route-gateway {own}"',
                  *([] if ethernet else ['push "topology subnet"']),
                  f"client-config-dir {folder}/clients", "ccd-exclusive", f"max-clients {most}",
                  f"management {folder}/control unix", "management-client-user root",
                  "status-version 3", f"status {folder}/status 5"]
    storage._write(folder / "instance.conf", ("\n".join(lines) + "\n").encode())


def _route(prefix):
    return f"route {prefix.network_address} {prefix.netmask}" if prefix.version == 4 else f"route-ipv6 {prefix}"


def _publish(row, bindings, folder):
    """Write who may connect, with which password and address. OpenVPN reads these files at every login."""
    wanted = {}
    for b in bindings:
        # A dynamic lease still requires an exact CCD file. There is no
        # DEFAULT file and a trusted but unlisted certificate is rejected.
        directives = ["# Authorized OpenROS client"]
        if b["address"] != "dynamic":
            directives.append(f"ifconfig-push {b['address']} {_network(row).netmask}")
            if row["enable-tun-ipv6"] and b.get("ipv6-address"):
                directives.append(f"ifconfig-ipv6-push {b['ipv6-address']}/{row['server-ipv6-prefix-length']} {_v6(row['tun-server-ipv6'])}")
        directives += ["i" + _route(prefix) for prefix in _delegated(b)]
        wanted[b["user"]] = ("\n".join(directives) + "\n").encode()
    if row["user-authentication-method"] in PASSWORD:
        users = {b["user"]: b["password"] if ".id" in b else auth_callback.verifier(b["password"].encode("ascii")) for b in bindings}
        storage._write(folder / "users.json", json.dumps(
            {"certificates": row["require-client-certificate"], "users": users}).encode())
    for path in (folder / "clients").iterdir():
        if path.name not in wanted:
            path.unlink()
    for user, text in wanted.items():
        storage._write(folder / "clients" / user, text)


def _accounts(row, bindings, tables, leases):
    """The PPP secrets that can log in to a server that asks for a name and a password, as bindings."""
    if _settings(SERVER, row)["user-authentication-method"] not in PASSWORD:
        return []
    network, taken = _network(row), {b["user"] for b in bindings}
    used = {b["address"] for b in bindings} | {str(address) for address in _pool(row)[0]}
    found = []
    for secret in tables[access.SECRET]:
        if secret["disabled"] or access.told(secret) not in ("any", "ovpn") or secret["name"] in taken:
            continue
        address = access._effective(secret, tables, leases).get("remote-address")
        if (not address or address in used or not re.fullmatch(r"[!-~]{12,120}", secret["password"])
                or not provider.LABEL.fullmatch(secret["name"])):
            continue
        host = ipaddress.IPv4Address(address)
        if host in network and host not in (network[0], network[1], network[-1]):
            used.add(address)
            found.append({"user": secret["name"], "password": secret["password"], "address": address})
    return found[:MOST]


def refresh(accounts):
    """Give running servers the PPP accounts as they are now, and end the sessions of users who lost theirs.
    Called with access._locked."""
    if not DB.path.exists():
        return
    for path, row, bindings in dict(_active(DB.load(), accounts)).values():
        if path == SERVER and _settings(path, row)["user-authentication-method"] in PASSWORD:
            _renew(row, bindings)


def _renew(row, bindings):
    """Users come, change and go while their server runs, since OpenVPN reads its files for them at every login."""
    folder = RUN / _id(SERVER, row)
    fd = _owner(folder)
    if fd is None:
        return
    os.close(fd)

    def same(binding, verifier):
        if ".id" in binding:
            return binding["password"] == verifier
        return auth_callback.verifier(binding["password"].encode("ascii"), bytes.fromhex(verifier.split("$")[0])) == verifier
    files = {b["user"]: folder / "clients" / b["user"] for b in bindings}
    known = {path.name: path.read_bytes() for path in (folder / "clients").iterdir()}
    secrets = json.loads(storage._read(folder / "users.json", 131072))["users"]
    kept = {b["user"] for b in bindings if b["user"] in secrets and same(b, secrets[b["user"]])}
    _publish(_settings(SERVER, row), bindings, folder)
    for user, session in _sessions(folder).items():
        if user not in kept or known.get(user) != files[user].read_bytes():
            with suppress(OSError, ValueError):
                _kill(folder, session.get("client-id"))


def _owner(folder):
    try:
        marker = json.loads(storage._read(folder / "owner", 1024))
        pid = marker["pid"]
        fd = os.pidfd_open(pid)
    except (FileNotFoundError, ProcessLookupError):
        return None
    proc = Path("/proc") / str(pid)
    try:
        words = (proc / "cmdline").read_bytes().split(b"\0")
        # The script turns into OpenVPN as soon as the server has answered.
        if (((proc / "exe").resolve().name == "openvpn" or os.fsencode(DIAL) in words) and proc.stat().st_uid == 0
                and (proc / "stat").read_text().rsplit(")", 1)[1].split()[19] == marker["birth"]
                and os.fsencode(folder / "instance.conf") in words):
            return fd
    except (FileNotFoundError, ProcessLookupError):
        pass
    except Exception:
        os.close(fd)
        raise
    os.close(fd)
    return None


def _stop(dev):
    folder = RUN / dev
    if not folder.exists():
        return
    device = dev
    if folder.is_symlink() or folder.stat().st_uid or not (folder / "owner").is_file():
        raise ValueError("Unrecognized OpenVPN instance directory")
    fd = _owner(folder)
    if fd is not None:
        try:
            marker = json.loads(storage._read(folder / "owner", 1024))
            device = marker.get("device", dev)
            with suppress(ProcessLookupError):
                # What the script has started ends with it.
                os.killpg(marker["pid"], signal.SIGTERM)
            if not select.select([fd], [], [], 8)[0]:
                raise ValueError("OpenVPN is still stopping")
        finally:
            os.close(fd)
    if dev.startswith("ovc"):
        peer_dns.retire(device)
    shutil.rmtree(folder)


def _start(path, row, bindings):
    remote = _remote(row["connect-to"]) if path == CLIENT else ""
    if remote is None:
        return  # follow() starts it when the name has an address.
    dev = _id(path, row)
    RUN.mkdir(mode=0o700, exist_ok=True)
    info = RUN.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o077:
        raise ValueError("OpenVPN needs private runtime storage")
    folder = RUN / dev
    _stop(dev)
    device = _device(path, row)
    if path == SERVER and (Path("/sys/class/net") / device).exists():
        device = dev
    if (Path("/sys/class/net") / device).exists():
        raise ValueError(f"There is another interface with the name {device}")
    folder.mkdir(mode=0o700)
    child = None
    try:
        _config(path, row, bindings, folder, device)
        known = any(line.startswith("ca ") for line in (folder / "instance.conf").read_text().splitlines())
        command = ["openvpn", "--config", str(folder / "instance.conf")]
        child = subprocess.Popen(command if known else ["/bin/sh", str(DIAL), command[-1]], cwd=folder,
                                 start_new_session=True, umask=0o077, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        birth = Path(f"/proc/{child.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        storage._write(folder / "owner", json.dumps({"pid": child.pid, "birth": birth, "remote": str(remote), "device": device}).encode())
        try:
            child.wait(timeout=.7)
        except subprocess.TimeoutExpired:
            return
        raise ValueError(_failure(command, folder))
    except Exception:
        if child and child.poll() is None:
            child.terminate()
            child.wait(timeout=8)
        shutil.rmtree(folder)
        raise


def _failure(command, folder):
    """What OpenVPN says when it ends at once. It keeps no log, so this is a second try."""
    try:
        said = subprocess.run([*command, "--suppress-timestamps"], cwd=folder, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=2, errors="replace", text=True).stdout.splitlines()
    except (OSError, subprocess.TimeoutExpired):
        said = []
    found = [line for line in said if re.search(r"error|fail|cannot|can't|invalid", line, re.I) and "Exiting due to" not in line]
    reason = "".join(c for c in (found[-1] if found else "") if c.isprintable()).replace(str(folder) + "/", "")[:200]
    return f"OpenVPN did not start: {reason}" if reason else "OpenVPN ended at once, and did not say why"


def _active(tables, accounts=None):
    accounts = accounts or access._load()["tables"]
    leases = access._leases(accounts)
    for path in (CLIENT, SERVER):
        for r in tables[path]:
            if r["disabled"]:
                continue
            bindings = [b for b in tables[BIND] if not b["disabled"] and b["server"] == r["name"] and b.get("address")] if path == SERVER else []
            if path == SERVER:
                bindings += _accounts(r, bindings, accounts, leases)
            yield _id(path, r), (path, r, bindings)


def called():
    """The names of the servers of the clients that are on, for openros_names."""
    return [(row["connect-to"], 0) for row in DB.load()[CLIENT] if not row["disabled"] and names.is_name(row["connect-to"])]


def follow():
    """Start the programs that ended, and the clients whose server has an address now or another one."""
    if not any(not row["disabled"] for path in (CLIENT, SERVER) for row in DB.load()[path]):
        return
    from openros_safemode import consistent
    failed = None
    with consistent(), provider.locked("network"), provider.locked("certs"), access._locked(), provider.locked(DB.name):
        for dev, (path, row, bindings) in _active(DB.load()):
            remote, item = _remote(row["connect-to"]) if path == CLIENT else "", "ovpn " + row["name"]
            fd, there = _owner(RUN / dev), str(remote)
            if fd is not None:
                os.close(fd)
                there = json.loads(storage._read(RUN / dev / "owner", 1024)).get("remote")
            if remote is None or fd is not None and there == str(remote):
                names.tell(item)
                continue
            try:
                _start(path, row, bindings)
                names.tell(item)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                names.failed(item, exc)
                failed = exc
    if failed:
        raise failed


def _apply(tables, old):
    profiles = access._load()["tables"][access.PROFILE]
    for path in (CLIENT, SERVER):
        for row in tables[path]:
            _profile(path, row, profiles)
    previous, current = dict(_active(old)), dict(_active(tables))
    renewed = []
    for dev in previous.keys() & current.keys():
        (path, row, before), (_, now, after) = previous[dev], current[dev]
        if (row, before) == (now, after):
            continue
        if (path == CLIENT or row != now or _settings(path, row)["user-authentication-method"] not in PASSWORD
                or [*map(str, _routes(before))] != [*map(str, _routes(after))]):
            raise ValueError("Disable the tunnel before editing active settings or client bindings")
        renewed.append((now, after))
    for item in renewed:
        _renew(*item)
    for dev in previous.keys() - current.keys():
        _stop(dev)
    for dev in current.keys() - previous.keys():
        _start(*current[dev])


def _routes(bindings):
    """The networks behind the users of a server, which it knows from its start on."""
    return [prefix for binding in bindings for prefix in _delegated(binding)]


def _guests(tables, server, live):
    """The sessions of users with a PPP secret only. Nothing is stored about them here."""
    bound = {row["user"] for row in tables[BIND] if row["server"] == server["name"] and not row["disabled"]}
    return [(user, {**session, ".id": "*" + hashlib.sha256(f"{server['name']}/{user}".encode()).hexdigest()[:12].upper()})
            for user, session in live.items() if user not in bound]


def _disconnect(attrs):
    if attrs.keys() != {".id"}:
        raise ValueError("Select one connected OpenVPN binding")
    tables = DB.load()
    for server in tables[SERVER]:
        for user, session in _guests(tables, server, _sessions(RUN / _id(SERVER, server))):
            if session[".id"] == attrs[".id"]:
                _kill(RUN / _id(SERVER, server), session.get("client-id"))
                return {".id": attrs[".id"], "client-id": session.get("client-id"), "disconnected": True}
    binding = next((b for b in tables[BIND] if b[".id"] == attrs[".id"] and not b["disabled"]), None)
    server = next((s for s in tables[SERVER] if binding and s["name"] == binding["server"] and not s["disabled"]), None)
    if not server:
        raise ValueError("OpenVPN binding is inactive")
    folder = RUN / _id(SERVER, server)
    cid = _sessions(folder).get(binding["user"], {}).get("client-id")
    _kill(folder, cid)
    return {".id": binding[".id"], "client-id": cid, "disconnected": True}


def _kill(folder, cid):
    """End one session."""
    if cid is None:
        raise ValueError("No current client ID for this binding")
    _asked(folder, f"client-kill {cid}", "SUCCESS: client-kill")


def _since(folder):
    """The time a client is connected since, in the form the status of a server has. None while it is not."""
    try:
        for line in _asked(folder, "state", "END"):
            words = line.split(",")
            if len(words) > 1 and words[0].isdecimal() and words[1] == "CONNECTED":
                return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(words[0])))
    except (OSError, ValueError):
        pass
    return None


def _asked(folder, command, last):
    """The answer to a command that goes through the control socket of OpenVPN's own process, up to the line that starts with last."""
    fd = _owner(folder)
    if fd is None:
        raise ValueError("OpenVPN is stopped")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control:
            control.settimeout(2)
            control.connect(str(folder / "control"))
            peer, uid, _ = struct.unpack("3i", control.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            marker = json.loads(storage._read(folder / "owner", 1024))
            if uid or peer != marker["pid"] or select.select([fd], [], [], 0)[0]:
                raise ValueError("OpenVPN process changed")
            control.sendall(f"{command}\n".encode("ascii"))
            said = []
            with control.makefile("rb") as reader:
                for _ in range(16):
                    line = reader.readline(1024).decode("utf-8", "replace")
                    if not line or line.startswith("ERROR"):
                        break
                    if not line.startswith(">"):  # News that nobody asked for.
                        said.append(line.rstrip())
                    if line.startswith(last):
                        return said
        raise ValueError("Client disconnected or the server refused the request")
    finally:
        os.close(fd)


def _export(attrs):
    """Create a public client profile, leaving the client's key under its owner's control."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    import openros_files
    if attrs.keys() != {".id"}:
        raise ValueError("Select one OpenVPN server")
    item = next((s for s in DB.load()[SERVER] if s[".id"] == attrs[".id"]), None)
    if not item:
        raise ValueError("No such OpenVPN server")
    row = _settings(SERVER, item)

    def certificate(key):
        source = crl._read(CERTS / (row[key] + ".crt"), 131072)
        return crl._single_pem(source, "CERTIFICATE", 131072, x509.load_der_x509_certificate)

    ca, server = certificate("ca-certificate"), certificate("certificate")
    server.verify_directly_issued_by(ca)
    names = server.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    if len(names) != 1:
        raise ValueError("Use one server certificate Common Name")
    name = provider.label(names[0].value)
    # A server on all addresses is called at the name in its certificate. An export can name another one.
    peer = _here(row)
    version, peer = str(peer.version) if peer else "", peer or name
    proto = row["protocol"] + version + ("-client" if row["protocol"] == "tcp" else "")
    lines = ["client", "nobind", "dev tap" if row["mode"] == "ethernet" else "dev tun",
             f"proto {proto}", f"remote {peer} {row['port']}", "remote-cert-tls server",
             f"verify-x509-name {name} name", "auth-nocache",
             *(["cert client.crt", "key client.key"] if row["require-client-certificate"] else []),
             "allow-compression no", "data-ciphers " + ":".join(CIPHERS[name] for name in row["cipher"].split(",")),
             "auth " + row["authentication"].upper(), f"tun-mtu {row['max-mtu']}",
             f"reneg-sec {row['key-renegotiate-sec']}", "route-nopull",
             'pull-filter ignore "redirect-gateway"', 'pull-filter ignore "redirect-private"',
             'pull-filter ignore "dhcp-option"', 'pull-filter ignore "dns "']
    version = "1.3" if row["tls-version"] == "only-1.3" else "1.2"
    lines.append("tls-version-min " + version)
    if row["tls-version"] != "any":
        lines.append("tls-version-max " + version)
    if row["user-authentication-method"] in PASSWORD:
        lines.append("auth-user-pass")
    lines += ["<ca>", ca.public_bytes(Encoding.PEM).decode("ascii").strip(), "</ca>"]
    filename = _id(SERVER, row) + "-" + os.urandom(4).hex() + ".ovpn"
    saved = openros_files.change("file", "add", {"name": filename, "contents": "\n".join(lines) + "\n"})
    return {".id": row[".id"], "file": saved["name"], "size": saved["size"]}


def _login(row):
    """The file with the login of a client. OpenVPN takes each line as it is."""
    return f"{row['user']}\n{row['password']}\n".encode()


def _prepare(path, attrs):
    if path == BIND and attrs.get("password"):
        password = attrs["password"]
        if not re.fullmatch(r"[!-~]{12,120}", password):
            raise ValueError("Use 12 to 120 printable ASCII characters without spaces")
        attrs["password"] = auth_callback.verifier(password.encode("ascii"))


def change(path, verb, attrs):
    with provider.locked("network"), provider.locked("certs"), access._locked():
        if path == BIND and verb == "disconnect":
            with provider.locked(DB.name):
                return _disconnect(attrs)
        if path == SERVER and verb == "generate":
            with provider.locked(DB.name):
                return _export(attrs)
        return DB.change(path, verb, attrs, apply=_apply, prepare=_prepare)


def boot():
    failed = False
    with provider.locked("network"), provider.locked("certs"), access._locked(), provider.locked(DB.name):
        for _, args in _active(DB.load()):
            try:
                _start(*args)
            except (OSError, ValueError, subprocess.SubprocessError):
                failed = True
    if failed:
        raise ValueError("An OpenVPN tunnel failed to start")


def _sessions(folder):
    sessions = {}
    try:
        lines = storage._read(folder / "status", 512 * 1024).decode(errors="replace").splitlines()
    except (OSError, ValueError):
        return sessions
    for line in lines:
        fields = line.split("\t")
        if (len(fields) >= 9 and fields[0] == "CLIENT_LIST" and fields[5].isdigit() and fields[6].isdigit()):
            session = {"rx-bytes": int(fields[5]), "tx-bytes": int(fields[6]),
                       "connected-since": fields[7], "real-address": fields[2],
                       "virtual-address": fields[3], "virtual-ipv6": fields[4],
                       "data-channel-cipher": fields[12] if len(fields) > 12 else ""}
            for index, key in ((10, "client-id"), (11, "peer-id")):
                if len(fields) > index and re.fullmatch(r"[0-9]{1,20}", fields[index]):
                    session[key] = int(fields[index])
            sessions[fields[1]] = session
    return sessions


def _addresses(name):
    """The IPv4 address of an interface of this module, or ""."""
    try:
        return next((addr["local"] for link in json.loads(net.command("ip", "-j", "-4", "addr", "show", "dev", name))
                     for addr in link.get("addr_info", ()) if addr.get("local")), "")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return ""


def read(path):
    with provider.locked(DB.name):
        tables = DB.load()
        sessions, rows = {}, []
        source = SERVER if path == BIND else path
        for row in tables[source]:
            dev = _id(source, row)
            fd = None if row["disabled"] else _owner(RUN / dev)
            running = fd is not None
            if running:
                os.close(fd)
            device = _device(source, row)
            up = running and (Path("/sys/class/net") / device).exists()
            waits = names.why(row.get("connect-to"), 0, "ovpn " + row["name"])
            state = "disabled" if row["disabled"] else ("tunnel present" if up else "starting" if running else waits or "stopped")
            result = {**_settings(source, DB.public(source, row)), "running": running,
                      "actual-interface": device if up else "", "status": state}
            if up:
                interface = Path("/sys/class/net") / device
                try:
                    if result["mode"] == "ethernet":
                        result["actual-mac-address"] = (interface / "address").read_text().strip()
                    for direction in ("rx", "tx"):
                        result[direction + "-bytes"] = int((interface / "statistics" / (direction + "_bytes")).read_text())
                except (OSError, ValueError):
                    pass
            if source == CLIENT:
                result.update({"password-set": bool(row.get("password")),
                               "verify-server-certificate": row.get("verify-server-certificate", True)})
                if up:
                    if began := _since(RUN / dev):
                        result["connected-since"] = began
                    try:
                        for link in json.loads(net.command("ip", "-j", "addr", "show", "dev", device)):
                            for addr in link.get("addr_info", []):
                                if (addr.get("scope") == "global" and addr.get("local")
                                        and not addr.get("tentative") and not addr.get("dadfailed")):
                                    key = "assigned-address" if addr["family"] == "inet" else "assigned-ipv6-address"
                                    result.setdefault(key, f"{addr['local']}/{addr['prefixlen']}")
                    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                        pass
                if up and row.get("use-peer-dns"):
                    try:
                        values = peer_dns.PUBLICATION.read_text(encoding="ascii").split()
                        if values[:2] == [device, str(socket.if_nametoindex(device))]:
                            result["dns-servers"] = ",".join(values[2:])
                    except (OSError, ValueError):
                        pass
            else:
                clients = _sessions(RUN / dev) if up else {}
                if clients and path == BIND:
                    own = _addresses(device)
                    clients = {user: {**item, "tunnel-mtu": row["max-mtu"], "server-address": own} for user, item in clients.items()}
                sessions[row["name"]] = clients
                pool = {str(a) for a in _pool(row)[0]}
                leased = {s.get("virtual-address") for s in clients.values()} & pool
                result.update({"pool-size": len(pool), "pool-used": len(leased), "pool-free": len(pool - leased)})
                result.update({"clients": len(clients),
                               "netmask": str(_network(row).netmask)})
            rows.append(result)
        if path == BIND:
            rows = []
            for row in tables[BIND]:
                stats = {} if row["disabled"] else sessions.get(row["server"], {}).get(row["user"], {})
                rows.append({**DB.public(BIND, row), **stats, "connected": bool(stats),
                             "password-set": bool(row.get("password"))})
            for row in tables[SERVER]:
                rows += [{**stats, "name": f"<ovpn-{user}>", "user": user, "server": row["name"], "address": stats["virtual-address"],
                          "disabled": False, "dynamic": True, "connected": True, "password-set": True}
                         for user, stats in _guests(tables, row, sessions.get(row["name"], {}))]
        return rows
