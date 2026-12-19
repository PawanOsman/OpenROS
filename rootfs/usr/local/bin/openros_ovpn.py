# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Dedicated OpenVPN TUN/TAP instances with certificate-bound clients and optional pools."""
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

import openros_access as access
import openros_crl as crl
import openros_network as net
import openros_ovpn_auth as auth_callback
import openros_ovpn_dns as peer_dns
import openros_provider as provider
import openros_storage as storage
from openros_x509 import valid_at, same_key

CLIENT = "interface/ovpn-client"
BIND = "interface/ovpn-server"
SERVER = BIND + "/server"
CERTS = Path("/etc/openros/certs")
RUN = Path("/run/openros-ovpn")
COMMON = ("*name *ca-certificate *certificate #max-mtu #port protocol cipher #keepalive-timeout "
          "?disabled comment mode mac-address !actual-mac-address tls-version #key-renegotiate-sec "
          "!running !status !actual-interface !rx-bytes !tx-bytes")
SCHEMAS = {
    CLIENT: (provider.EDIT, COMMON + " *connect-to *server-name user password !password-set "
             "!verify-server-certificate ?don-t-add-pushed-routes-route-nopull ?add-default-route ?disconnect-notify auth "
             "?use-peer-dns !dns-servers profile !assigned-address !assigned-ipv6-address"),
    SERVER: (provider.EDIT + " generate", COMMON + " *local-address *network !require-client-certificate !clients netmask "
             "?enable-tun-ipv6 tun-server-ipv6 #server-ipv6-prefix-length push-routes push-routes-ipv6 "
             "authentication redirect-gateway vrf user-authentication-method default-profile "
             "address-pool ipv6-pool-start !pool-size !pool-used !pool-free"),
    BIND: (provider.EDIT + " disconnect", "*server *user *address ipv6-address password !password-set "
           "?disabled comment !connected !rx-bytes !tx-bytes !client-id !peer-id "
           "routes ipv6-routes !connected-since !real-address !virtual-address !virtual-ipv6 !data-channel-cipher"),
}
SECRET_FIELDS = {CLIENT: {"password"}, BIND: {"password"}}
HINTS = {
    CLIENT: "Use ip (TUN) or ethernet (TAP) with a numeric IPv4 or IPv6 peer and exact server Common Name. "
            "Mutual TLS is mandatory. Optional username and password. Pushed routes are ignored by default. "
            "Accept them only from a trusted server. Peer DNS overrides default resolvers while connected. "
            "The IPv4 default route is an independent local choice.",
    SERVER: "Bind to an IPv4 or IPv6 address on main or a named VRF. Use a dedicated private /16 to /29 network. "
            "The first IPv4 host is the server. Use Address Pool first-last for dynamic bindings and IPv6 Pool Start "
            "for matching dual-stack leases. Choose certificate or pap (password plus certificate). Generate creates an .ovpn "
            "profile in Files. Supply client.crt and client.key separately. No bridge or firewall changes.",
    BIND: "One certificate Common Name per client. Use fixed addresses or address=dynamic for a server pool. "
          "Routes and IPv6 Routes delegate private prefixes behind this client on a routed tunnel. "
          "Set a binding password for PAP. Stop the server before editing enabled bindings.",
}
COMMON_DEFAULT = {"max-mtu": 1400, "disabled": True, "protocol": "udp", "cipher": "aes256-gcm",
                  "port": 1194, "keepalive-timeout": 60}
DEFAULTS = {SERVER: COMMON_DEFAULT, CLIENT: COMMON_DEFAULT, BIND: {"disabled": True}}
PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
NO_PULL = "don-t-add-pushed-routes-route-nopull"
EXTRA = {CLIENT: {NO_PULL: True, "add-default-route": False, "disconnect-notify": False, "auth": "sha256",
                  "use-peer-dns": False},
         SERVER: {"enable-tun-ipv6": False, "server-ipv6-prefix-length": 64, "authentication": "sha256",
                  "redirect-gateway": "disabled", "vrf": "main", "user-authentication-method": "certificate"}}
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


def _transport(value):
    return _v6(value) if ":" in value else _address(value)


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
    if any(profile.get(k) for k in ("session-timeout", "on-up", "on-down", "remote-address")):
        raise ValueError("OpenVPN profiles cannot enforce PPP hooks, session limits or remote addresses")
    if path == CLIENT:
        if profile.get("dns-server") or profile.get("local-address"):
            raise ValueError("An OpenVPN client profile can set the idle timeout only")
    elif (profile.get("idle-timeout") or
          profile.get("local-address") and profile["local-address"] != str(_network(row)[1])):
        raise ValueError("An OpenVPN server profile can set DNS and the first tunnel address only")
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
            if new != prev and not row["disabled"]:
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
    tunnels, macs, pap_servers, pools = {}, set(), set(), {}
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
                provider.label(row[key])
            if row["certificate"] == row["ca-certificate"]:
                raise ValueError("Choose distinct identity and CA certificates")
            if row["protocol"] not in ("udp", "tcp") or row["cipher"] not in CIPHERS:
                raise ValueError("Choose UDP or TCP with AES-GCM or ChaCha20-Poly1305")
            if row["mode"] not in ("ip", "ethernet"):
                raise ValueError("Choose ip or ethernet mode")
            if row.get("mac-address"):
                mac = row["mac-address"].lower()
                if (row["mode"] != "ethernet" or not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac)
                        or int(mac[:2], 16) & 3 != 2 or mac in macs):
                    raise ValueError("Use a unique locally administered unicast MAC in ethernet mode")
                macs.add(mac)
            net.number(row["port"], 1, 65535)
            net.number(row["max-mtu"], 1280, 1500)
            net.number(row["keepalive-timeout"], 20, 3600)
            if path == CLIENT:
                if row["disconnect-notify"] and row["protocol"] != "udp":
                    raise ValueError("Explicit disconnect notification needs UDP")
                if row["use-peer-dns"] and row[NO_PULL]:
                    raise ValueError("OpenVPN route-nopull blocks peer DNS options")
                _transport(row["connect-to"])
                provider.label(row["server-name"])
                if bool(row.get("user")) != bool(row.get("password")):
                    raise ValueError("Specify both username and password or neither")
                if row.get("user"):
                    provider.label(row["user"])
                    if len(row["password"].encode()) > 120:
                        raise ValueError("OpenVPN password exceeds 120 bytes")
                continue
            network = _network(row)
            net.name(row["vrf"])
            if row["user-authentication-method"] not in ("certificate", "pap"):
                raise ValueError("Choose certificate or pap with client certificates")
            if row["user-authentication-method"] == "pap" and not row["disabled"]:
                pap_servers.add(row["name"])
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
            endpoint = (_transport(row["local-address"]), row["port"], row["protocol"], row["vrf"])
            if (not 16 <= network.prefixlen <= 29 or not any(network.subnet_of(n) for n in PRIVATE)
                    or any(network.overlaps(n) for n in networks.values()) or endpoint[0] in network or endpoint in endpoints):
                raise ValueError("Use distinct private tunnel networks and listener addresses")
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
        if name in pap_servers and not row["disabled"] and not row.get("password"):
            raise ValueError("Set a password on each enabled PAP binding")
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
        if not row["disabled"] and not any(b["server"] == row["name"] and not b["disabled"] for b in tables[BIND]):
            raise ValueError("Enable at least one binding before starting this server")


DB = provider.Database("ovpn", SCHEMAS, DEFAULTS, set(), _validate, secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def in_use():
    return any(not r["disabled"] for p, rows in DB.load().items() if p != BIND for r in rows)


def check_certificate(name):
    if name in crl._names(crl.DB.load()):
        raise ValueError("A signed revocation list still refers to this certificate")
    tables = DB.load()
    if any(name in (r["certificate"], r["ca-certificate"]) for p in (CLIENT, SERVER) for r in tables[p]):
        raise ValueError("The selected certificate is referenced by OpenVPN")


def validate_archive(files):
    # Only active profiles are replayed at startup. Disabled profiles may
    # legitimately be saved while waiting for the operator to install a key.
    tables = json.loads(files["openros/ovpn.json"])["tables"]
    for path in (SERVER, CLIENT):
        for row in tables[path]:
            if row["disabled"]:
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


def _listener(row, network):
    endpoint = _transport(row["local-address"])
    vrf = row["vrf"]
    active_vrfs = {entry["ifname"] for entry in json.loads(net.command("ip", "-j", "link", "show", "type", "vrf"))}
    if vrf != "main" and vrf not in active_vrfs:
        raise ValueError("OpenVPN listener VRF is unavailable")
    ready = False
    for link in json.loads(net.command("ip", "-j", "addr", "show")):
        scope = link["ifname"] if link["ifname"] in active_vrfs else link.get("master")
        scope = scope if scope in active_vrfs else "main"
        for addr in link.get("addr_info", []):
            if not addr.get("local"):
                continue
            address = ipaddress.ip_address(addr["local"])
            if address.version == 4 and network.overlaps(ipaddress.IPv4Network((address, addr["prefixlen"]), strict=False)):
                raise ValueError("The VPN subnet overlaps a connected network")
            if address == endpoint and scope == vrf and not addr.get("tentative") and not addr.get("dadfailed"):
                ready = True
    if not ready:
        raise ValueError("Local OpenVPN address is unavailable in this VRF")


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


def _config(path, row, bindings, folder):
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    dev = _id(path, row)
    profile = _profile(path, row, access._load()["tables"][access.PROFILE])
    ca = CERTS / (row["ca-certificate"] + ".crt")
    crt = CERTS / (row["certificate"] + ".crt")
    key = CERTS / (row["certificate"] + ".key")
    if key.lstat().st_uid != 0 or key.lstat().st_mode & 0o077:
        raise ValueError("Private key must be root-only")
    # Do not let the daemon pick up a second trust anchor beyond the one
    # whose role, dates and revocation status we inspect.
    authority = crl._single_pem(crl._read(ca, 131072), "CERTIFICATE", 131072, x509.load_der_x509_certificate)
    cert = crl._single_pem(crl._read(crt, 131072), "CERTIFICATE", 131072, x509.load_der_x509_certificate)
    private = load_pem_private_key(crl._read(key, 131072), password=None)
    role = ExtendedKeyUsageOID.CLIENT_AUTH if path == CLIENT else ExtendedKeyUsageOID.SERVER_AUTH
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc)
    usage = crl._extension(authority, x509.KeyUsage)
    if (not authority.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or usage is not None and not usage.key_cert_sign
            or cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
            or role not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            or any(not valid_at(c, now) for c in (authority, cert))
            or not same_key(cert, private)):
        raise ValueError("Invalid VPN identity, role, validity period or issuer")
    cert.verify_directly_issued_by(authority)
    row = _settings(path, row)
    remote = _transport(row["connect-to" if path == CLIENT else "local-address"])
    proto = row["protocol"] + str(remote.version)
    if row["protocol"] == "tcp":
        proto += "-client" if path == CLIENT else "-server"
    cipher = CIPHERS[row["cipher"]]
    delay = row["keepalive-timeout"]
    minimum = "1.3" if row["tls-version"] == "only-1.3" else "1.2"
    auth = row["auth" if path == CLIENT else "authentication"].upper()
    ethernet = row["mode"] == "ethernet"
    lines = [f"dev {dev}", "dev-type tap" if ethernet else "dev-type tun", "disable-dco", f"proto {proto}",
             f"ca {ca}", f"cert {crt}", f"key {key}", f"tls-version-min {minimum}", "allow-compression no",
             "script-security 1", f"data-ciphers {cipher}", f"auth {auth}", f"tun-mtu {row['max-mtu']}",
             f"reneg-sec {row['key-renegotiate-sec']}",
             f"keepalive {min(10, delay//4)} {delay}", "verb 1"]
    if not ethernet:
        lines.append("topology subnet")
    elif row.get("mac-address"):
        lines.append("lladdr " + row["mac-address"])
    if row["tls-version"] != "any":
        lines.append("tls-version-max " + minimum)
    revocations = crl.required_file(row["ca-certificate"])
    if revocations:
        lines.append(f"crl-verify {revocations}")
    if path == CLIENT:
        lines += ["client", "nobind", "remote-cert-tls server", f"verify-x509-name {row['server-name']} name",
                  f"remote {row['connect-to']} {row['port']}", "auth-nocache",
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
            storage._write(folder / "auth", (row["user"] + "\n" + row["password"] + "\n").encode())
            lines.append(f"auth-user-pass {folder}/auth")
    else:
        network = _network(row)
        _listener(row, network)
        _route_guard(bindings)
        if row["vrf"] != "main":
            lines.append("bind-dev " + row["vrf"])
        for address in profile.get("dns-server", "").split(","):
            if address:
                lines.append(f'push "dhcp-option DNS {access._ip(address)}"')
        if row["user-authentication-method"] == "pap":
            (folder / "prompt").mkdir(mode=0o700)
            users = {b["user"]: b["password"] for b in bindings}
            storage._write(folder / "users.json", json.dumps(users).encode())
            lines.remove("script-security 1")
            lines += ["script-security 2", f"tmp-dir {folder}/prompt",
                      f'auth-user-pass-verify "/usr/bin/python3 -I -B /usr/local/bin/openros_ovpn_auth.py {dev}" via-file']
        (folder / "clients").mkdir(mode=0o700)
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
        for b in bindings:
            # A dynamic lease still requires an exact CCD file. There is no
            # DEFAULT file and a trusted but unlisted certificate is rejected.
            directives = ["# Authorized OpenROS client"]
            if b["address"] != "dynamic":
                directives.append(f"ifconfig-push {b['address']} {network.netmask}")
                if row["enable-tun-ipv6"]:
                    directives.append(f"ifconfig-ipv6-push {b['ipv6-address']}/{bits} {server}")
            for prefix in _delegated(b):
                route = (f"route {prefix.network_address} {prefix.netmask}" if prefix.version == 4
                         else f"route-ipv6 {prefix}")
                lines.append(route)
                directives.append("i" + route)
            storage._write(folder / "clients" / b["user"], ("\n".join(directives) + "\n").encode())
        lines += [f"local {row['local-address']}", f"port {row['port']}", "dh none", "remote-cert-tls client",
                  "verify-client-cert require", f"server {network.network_address} {network.netmask} nopool",
                  f"client-config-dir {folder}/clients", "ccd-exclusive", f"max-clients {len(bindings)}",
                  f"management {folder}/control unix", "management-client-user root",
                  "status-version 3", f"status {folder}/status 5"]
    storage._write(folder / "instance.conf", ("\n".join(lines) + "\n").encode())


def _owner(folder):
    try:
        marker = json.loads(storage._read(folder / "owner", 1024))
        pid = marker["pid"]
        fd = os.pidfd_open(pid)
    except (FileNotFoundError, ProcessLookupError):
        return None
    proc = Path("/proc") / str(pid)
    try:
        if ((proc / "exe").resolve().name == "openvpn" and proc.stat().st_uid == 0
                and (proc / "stat").read_text().rsplit(")", 1)[1].split()[19] == marker["birth"]
                and os.fsencode(folder / "instance.conf") in (proc / "cmdline").read_bytes().split(b"\0")):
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
    if folder.is_symlink() or folder.stat().st_uid or not (folder / "owner").is_file():
        raise ValueError("Unrecognized OpenVPN instance directory")
    fd = _owner(folder)
    if fd is not None:
        try:
            try:
                signal.pidfd_send_signal(fd, signal.SIGTERM)
            except ProcessLookupError:
                pass
            if not select.select([fd], [], [], 8)[0]:
                raise ValueError("OpenVPN is still stopping")
        finally:
            os.close(fd)
    if dev.startswith("ovc"):
        peer_dns.retire(dev)
    shutil.rmtree(folder)


def _start(path, row, bindings):
    dev = _id(path, row)
    RUN.mkdir(mode=0o700, exist_ok=True)
    info = RUN.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o077:
        raise ValueError("OpenVPN needs private runtime storage")
    folder = RUN / dev
    _stop(dev)
    if (Path("/sys/class/net") / dev).exists():
        raise ValueError("The tunnel name is already in use")
    folder.mkdir(mode=0o700)
    child = None
    try:
        _config(path, row, bindings, folder)
        child = subprocess.Popen(["openvpn", "--config", str(folder / "instance.conf")], cwd=folder,
                                 start_new_session=True, umask=0o077, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        birth = Path(f"/proc/{child.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        storage._write(folder / "owner", json.dumps({"pid": child.pid, "birth": birth}).encode())
        try:
            child.wait(timeout=.7)
        except subprocess.TimeoutExpired:
            return
    except Exception:
        if child and child.poll() is None:
            child.terminate()
            child.wait(timeout=8)
    shutil.rmtree(folder)
    raise ValueError("OpenVPN startup failed. Check certificates, clock, address and listener availability.")


def _active(tables):
    for path in (CLIENT, SERVER):
        for r in tables[path]:
            if r["disabled"]:
                continue
            bindings = [b for b in tables[BIND] if not b["disabled"] and b["server"] == r["name"]] if path == SERVER else []
            yield _id(path, r), (path, r, bindings)


def _apply(tables, old):
    profiles = access._load()["tables"][access.PROFILE]
    for path in (CLIENT, SERVER):
        for row in tables[path]:
            _profile(path, row, profiles)
    previous, current = dict(_active(old)), dict(_active(tables))
    if any(previous[d] != current[d] for d in previous.keys() & current.keys()):
        raise ValueError("Disable the tunnel before editing active settings or client bindings")
    for dev in previous.keys() - current.keys():
        _stop(dev)
    for dev in current.keys() - previous.keys():
        _start(*current[dev])


def _disconnect(attrs):
    if attrs.keys() != {".id"}:
        raise ValueError("Select one connected OpenVPN binding")
    tables = DB.load()
    binding = next((b for b in tables[BIND] if b[".id"] == attrs[".id"] and not b["disabled"]), None)
    server = next((s for s in tables[SERVER] if binding and s["name"] == binding["server"] and not s["disabled"]), None)
    if not server:
        raise ValueError("OpenVPN binding is inactive")
    folder = RUN / _id(SERVER, server)
    fd = _owner(folder)
    if fd is None:
        raise ValueError("OpenVPN server is stopped")
    try:
        cid = _sessions(folder).get(binding["user"], {}).get("client-id")
        if cid is None:
            raise ValueError("No current client ID for this binding")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as control:
            control.settimeout(2)
            control.connect(str(folder / "control"))
            peer, uid, _ = struct.unpack("3i", control.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            marker = json.loads(storage._read(folder / "owner", 1024))
            if uid or peer != marker["pid"] or select.select([fd], [], [], 0)[0]:
                raise ValueError("OpenVPN process changed")
            control.sendall(f"client-kill {cid}\n".encode("ascii"))
            with control.makefile("rb") as reader:
                for _ in range(8):
                    line = reader.readline(1024)
                    if line.startswith(b"SUCCESS: client-kill"):
                        return {".id": binding[".id"], "client-id": cid, "disconnected": True}
                    if not line.startswith(b">"):
                        break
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
    peer = _transport(row["local-address"])
    proto = row["protocol"] + str(peer.version) + ("-client" if row["protocol"] == "tcp" else "")
    lines = ["client", "nobind", "dev tap" if row["mode"] == "ethernet" else "dev tun",
             f"proto {proto}", f"remote {peer} {row['port']}", "remote-cert-tls server",
             f"verify-x509-name {name} name", "cert client.crt", "key client.key", "auth-nocache",
             "allow-compression no", "data-ciphers " + CIPHERS[row["cipher"]],
             "auth " + row["authentication"].upper(), f"tun-mtu {row['max-mtu']}",
             f"reneg-sec {row['key-renegotiate-sec']}", "route-nopull",
             'pull-filter ignore "redirect-gateway"', 'pull-filter ignore "redirect-private"',
             'pull-filter ignore "dhcp-option"', 'pull-filter ignore "dns "']
    version = "1.3" if row["tls-version"] == "only-1.3" else "1.2"
    lines.append("tls-version-min " + version)
    if row["tls-version"] != "any":
        lines.append("tls-version-max " + version)
    if row["user-authentication-method"] == "pap":
        lines.append("auth-user-pass")
    lines += ["<ca>", ca.public_bytes(Encoding.PEM).decode("ascii").strip(), "</ca>"]
    filename = _id(SERVER, row) + "-" + os.urandom(4).hex() + ".ovpn"
    saved = openros_files.change("file", "add", {"name": filename, "contents": "\n".join(lines) + "\n"})
    return {".id": row[".id"], "file": saved["name"], "size": saved["size"]}


def _prepare(path, attrs):
    if path == BIND and attrs.get("password"):
        password = attrs["password"]
        if not re.fullmatch(r"[!-~]{12,120}", password):
            raise ValueError("Use 12 to 120 printable ASCII characters without spaces")
        attrs["password"] = auth_callback.verifier(password.encode("ascii"))


def change(path, verb, attrs):
    if verb == "add" and attrs.get("disabled", True) is not True:
        raise ValueError("Create disabled, then enable explicitly")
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
            up = running and (Path("/sys/class/net") / dev).exists()
            state = "disabled" if row["disabled"] else ("tunnel present" if up else "starting" if running else "stopped")
            result = {**_settings(source, DB.public(source, row)), "running": running,
                      "actual-interface": dev if up else "", "status": state}
            if up:
                interface = Path("/sys/class/net") / dev
                try:
                    if result["mode"] == "ethernet":
                        result["actual-mac-address"] = (interface / "address").read_text().strip()
                    for direction in ("rx", "tx"):
                        result[direction + "-bytes"] = int((interface / "statistics" / (direction + "_bytes")).read_text())
                except (OSError, ValueError):
                    pass
            if source == CLIENT:
                result.update({"password-set": bool(row.get("password")), "verify-server-certificate": True})
                if up:
                    try:
                        for link in json.loads(net.command("ip", "-j", "addr", "show", "dev", dev)):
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
                        if values[:2] == [dev, str(socket.if_nametoindex(dev))]:
                            result["dns-servers"] = ",".join(values[2:])
                    except (OSError, ValueError):
                        pass
            else:
                clients = _sessions(RUN / dev) if up else {}
                sessions[row["name"]] = clients
                pool = {str(a) for a in _pool(row)[0]}
                leased = {s.get("virtual-address") for s in clients.values()} & pool
                result.update({"pool-size": len(pool), "pool-used": len(leased), "pool-free": len(pool - leased)})
                result.update({"require-client-certificate": True, "clients": len(clients),
                               "netmask": str(_network(row).netmask)})
            rows.append(result)
        if path == BIND:
            rows = []
            for row in tables[BIND]:
                stats = sessions.get(row["server"], {}).get(row["user"], {})
                rows.append({**DB.public(BIND, row), **stats, "connected": bool(stats),
                             "password-set": bool(row.get("password"))})
        return rows
