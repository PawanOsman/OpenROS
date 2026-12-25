# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""SSTP clients managed as dedicated pppd processes. One that checks its server knows the certificate of it."""
from contextlib import suppress
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import select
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
from openros_ppp_options import credential, helper, keepalive, options as ppp_options, quoted
from openros_x509 import valid_at

CLIENT = "interface/sstp-client"
SCHEMAS = {
    CLIENT: (provider.EDIT, "*name *connect-to #port *user *password ~certificate #max-mtu #max-mru "
             "#keepalive-timeout #mrru ?add-default-route #default-route-distance ?use-peer-dns ?disabled comment ?verify-server-certificate "
             "!verify-server-address-from-certificate ?add-sni !allow !fingerprint !password-set "
             "profile tls-version pfs ciphers proxy #proxy-port ?dial-on-demand "
             "!actual-interface !local-address !running !status"),
}
HINTS = {
    CLIENT: "To check the server, supply an exact DNS name and the public PEM of the peer's self-signed, non-CA TLS server "
            "certificate with that DNS SAN. Obtain it over an independent trusted channel. Verify the SHA-256 "
            "fingerprint before enabling. With verify-server-certificate=no the client takes any certificate, so whoever is "
            "on the way can read along. MS-CHAPv2 only. Use a private network HTTP proxy if required. "
            "Disable before editing. Peer DNS is passed to pppd only.",
}
SINGLE = set()
SECRET_FIELDS = {CLIENT: {"password"}}
DEFAULTS = {CLIENT: {"disabled": True, "port": 443, "max-mtu": 1500, "max-mru": 1500,
                     "keepalive-timeout": 60, "add-default-route": False, "use-peer-dns": False}}
RUN = Path("/run/openros-sstp")
SYS = Path("/sys/class/net")
PPPD = Path("/usr/sbin/pppd")
SSTPC = Path("/usr/sbin/sstpc")
TLS = {"any": ("1.2", "1.3"), "only-1.2": ("1.2", "1.2"), "only-1.3": ("1.3", "1.3")}
# What the clients of earlier versions do, which were saved without these settings.
EXTRA = {"profile": "default", "tls-version": "any", "pfs": "required", "add-sni": True, "verify-server-certificate": True,
         "dial-on-demand": False, "proxy-port": 8080, "ciphers": "aes256-gcm,aes128-gcm"}
SUITES = {"aes256-gcm": ("AES256-GCM-SHA384", "TLS_AES_256_GCM_SHA384"),
          "aes128-gcm": ("AES128-GCM-SHA256", "TLS_AES_128_GCM_SHA256"),
          # TLS 1.3 has no such cipher.
          "aes256-sha": ("AES256-SHA", None)}
PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def cipher_lists(row):
    """What pfs, ciphers and tls-version stand for: (ciphers up to TLS 1.2, those of TLS 1.3, first and last version).
    Ciphers with forward secrecy always come first. Only pfs=required leaves the others out."""
    allowed = [name for name in SUITES if name in row["ciphers"].split(",")]
    first, last = TLS[row["tls-version"]]
    old = [f"ECDHE-{kind}-{SUITES[name][0]}" for name in allowed for kind in ("RSA", "ECDSA")]
    if row["pfs"] != "required":
        old += [SUITES[name][0] for name in allowed]
    modern = [SUITES[name][1] for name in allowed if SUITES[name][1]]
    return ":".join(old), ":".join(modern), first, last if modern else "1.2"


def check_tls(row):
    allowed = row["ciphers"].split(",")
    if row["tls-version"] not in TLS:
        raise ValueError("Select any (TLS 1.2 or newer), only-1.2 or only-1.3")
    if row["pfs"] not in ("no", "yes", "required"):
        raise ValueError("Select no, yes or required for pfs")
    if set(allowed) - SUITES.keys() or len(allowed) != len(set(allowed)):
        raise ValueError("Select aes256-sha, aes256-gcm or aes128-gcm")
    if row["tls-version"] == "only-1.3" and allowed == ["aes256-sha"]:
        raise ValueError("TLS 1.3 has no aes256-sha")


def _leaf(row, *, activating=False):
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa, padding
    from cryptography.x509.oid import ExtendedKeyUsageOID
    pem = row.get("certificate", "").strip()
    if (len(pem) > 16384 or not re.fullmatch(
            r"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+\r?\n-----END CERTIFICATE-----", pem)):
        raise ValueError("Supply exactly one public PEM server certificate")
    try:
        cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
        if cert.subject != cert.issuer or cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if (ExtendedKeyUsageOID.SERVER_AUTH not in eku or
                row["connect-to"] not in {n.lower() for n in san.get_values_for_type(x509.DNSName)}):
            raise ValueError
        digest, key = cert.signature_hash_algorithm, cert.public_key()
        if not isinstance(digest, (hashes.SHA256, hashes.SHA384, hashes.SHA512)):
            raise ValueError
        if isinstance(key, rsa.RSAPublicKey) and 2048 <= key.key_size <= 8192:
            key.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), digest)
        elif isinstance(key, ec.EllipticCurvePublicKey) and key.curve.name in ("secp256r1", "secp384r1", "secp521r1"):
            key.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(digest))
        else:
            raise ValueError
    except (ValueError, InvalidSignature, UnsupportedAlgorithm, x509.DuplicateExtension, x509.ExtensionNotFound):
        raise ValueError("Expected a matching self-signed RSA or ECDSA server leaf with DNS SAN and serverAuth") from None
    # Expiration must never prevent viewing, replacing or disabling a peer.
    if activating and not valid_at(cert, datetime.now(timezone.utc)):
        raise ValueError("Server certificate is outside its validity period")
    return cert.public_bytes(serialization.Encoding.PEM), cert.fingerprint(hashes.SHA256()).hex()


def _validate(tables):
    if len(tables[CLIENT]) > 16:
        raise ValueError("Limit SSTP to 16 clients")
    for row in tables[CLIENT]:
        row = {**EXTRA, **row}
        host, named = row["connect-to"], names.is_name(row["connect-to"])
        if named and (len(host) > 160 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split("."))):
            raise ValueError("Choose an exact lower-case DNS name without port or wildcard")
        if not named:
            address = ipaddress.ip_address(host)
            if "%" in host or address.is_multicast or address.is_unspecified or address.is_loopback or str(address) != host:
                raise ValueError("Choose the unicast address or the DNS name of the server")
        if row["verify-server-certificate"] and not (named and "." in host):
            raise ValueError("To check the server, connect to the full DNS name in its certificate")
        if net.name(row["name"]) in ("lo", "all", "default"):
            raise ValueError("Choose a dedicated PPP interface name")
        credential(row["user"], "user name")
        credential(row["password"], "password")
        net.number(row["port"], 1, 65535)
        net.number(row["max-mtu"], 576, 1500)
        net.number(row["max-mru"], 576, 1500)
        keepalive(row)
        access._label(row["profile"], profile=True)
        net.number(row["proxy-port"], 1, 65535)
        if row.get("proxy") and not any(ipaddress.IPv4Address(row["proxy"]) in p for p in PRIVATE):
            raise ValueError("Use an explicit private IPv4 HTTP proxy without credentials")
        check_tls(row)
        ppp_options(row)
        if row["verify-server-certificate"]:
            _leaf(row)


DB = provider.Database("routing-sstp", SCHEMAS, DEFAULTS, SINGLE, _validate, secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def _token(row):
    return "orsstp" + row[".id"][1:]


def _file(row, suffix):
    return RUN / (_token(row) + "." + suffix)


def _owned(row):
    try:
        owner = json.loads(storage._read(_file(row, "owner"), 512))
        pid = net.number(owner["pid"], 2, 2**31-1)
        proc = Path("/proc") / str(pid)
        if (proc.stat().st_uid == 0 and (proc/"exe").samefile(PPPD)
                and (proc/"stat").read_text().rsplit(")", 1)[1].split()[19] == owner["birth"]
                and os.fsencode(_file(row, "options")) in (proc/"cmdline").read_bytes().split(b"\0")):
            return owner
    except (ProcessLookupError, FileNotFoundError):
        pass
    return None


def _stop(row):
    owner = _owned(row)
    if owner:
        with suppress(ProcessLookupError):
            fd = os.pidfd_open(owner["pid"])
            try:
                if owner != _owned(row):
                    raise ValueError("SSTP process ownership changed")
                signal.pidfd_send_signal(fd, signal.SIGTERM)
                if not select.select([fd], [], [], 8)[0]:
                    raise ValueError("Waiting for the selected SSTP client to stop")
            finally:
                os.close(fd)
    for suffix in ("options", "owner", "pem", "tls", "called"):
        _file(row, suffix).unlink(missing_ok=True)


def _directory(path):
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o077:
        raise ValueError("SSTP requires a private root-owned runtime directory")


def _tls_policy(row):
    pre, modern, lo, hi = cipher_lists(row)
    return ("openssl_conf = init\n[init]\nssl_conf = client\n[client]\nsystem_default = policy\n[policy]\n"
            f"MinProtocol = TLSv{lo}\nMaxProtocol = TLSv{hi}\nCipherString = {pre}:@SECLEVEL=2\n"
            + (f"Ciphersuites = {modern}\n" if modern else "")).encode()


def _server(row):
    """The address to connect to, or the name when a proxy looks it up. None while the name has no address."""
    if row.get("proxy"):
        return row["connect-to"]
    address = names.current(row["connect-to"], 0)
    return f"[{address}]" if address and ":" in address else address


def _options(row):
    # pppd interprets pty with a shell. Only canonical DNS labels, addresses, integers
    # and provider-generated paths enter this command, never credentials.
    token, host = _token(row), row["connect-to"]
    pem, empty = _file(row, "pem"), RUN/"empty"
    # sstpc 1.0.19 falls back to the system CA directory even with --ca-cert
    # and its CA mode does not also match a DNS SAN. The exact pre-checked
    # self-signed end entity is the sole anchor on the actual connection.
    proxy = f"--proxy http://{ipaddress.IPv4Address(row['proxy'])}:{row['proxy-port']} " if row.get("proxy") else ""
    sni = "--tls-ext " if row["add-sni"] and names.is_name(host) else ""
    # Without a certificate to compare with, sstpc is told to go on after its check has failed.
    trust = f"--ca-cert {pem} --ca-path {empty}" if row["verify-server-certificate"] else f"--cert-warn --ca-path {empty}"
    command = (f"/usr/bin/env OPENSSL_CONF={_file(row, 'tls')} SSL_CERT_FILE={pem} SSL_CERT_DIR={empty} "
               f"{SSTPC} --ipparam {token} --nolaunchpppd {sni}{proxy}{trust} "
               f"--host {host} {_server(row)}:{row['port']}")
    opts = ["nodetach", "noauth", "noipdefault", "hide-password",
            "refuse-eap", "refuse-pap", "refuse-chap", "refuse-mschap",
            "lcp-echo-failure 3", f"lcp-echo-interval {row['keepalive-timeout']}",
            f"mtu {row['max-mtu']}", f"mru {row['max-mru']}", f"ifname {row['name']}",
            f'ipparam {token}', *helper("sstpc", command, _file(row, "called")), "plugin sstp-pppd-plugin.so",
            f"sstp-sock /var/run/sstpc/sstpc-{token}", "user " + quoted(row["user"]), "password " + quoted(row["password"]),
            "defaultroute" if row["add-default-route"] else "nodefaultroute"]
    if row["use-peer-dns"]:
        opts.extend(peer_dns.options())
    with access._locked():
        profiles = access._load()["tables"][access.PROFILE]
    profile = next((p for p in profiles if p["name"] == row["profile"]), None)
    if not profile:
        raise ValueError("Select an existing PPP profile")
    if not access.ipv6(profile, profiles):
        opts.append("noipv6")
    if row["dial-on-demand"]:
        if not profile.get("local-address") or not profile.get("remote-address"):
            raise ValueError("Dial on demand requires profile local and remote addresses")
        opts += ["demand", "holdoff 30", "maxfail 0"]
    else:
        # A server that does not answer now may do so later.
        opts += ["persist", "holdoff 10", "maxfail 0"]
    if profile.get("local-address") or profile.get("remote-address"):
        opts.append(profile.get("local-address", "") + ":" + profile.get("remote-address", ""))
    for key, name in (("session-timeout", "maxconnect"), ("idle-timeout", "idle")):
        if profile.get(key):
            opts.append(f"{name} {profile[key]}")
    return ("\n".join(opts + ppp_options(row)) + "\n").encode()


def _start(row):
    if _server(row) is None:
        return  # follow() starts it when the name has an address.
    if _owned(row) or (SYS/row["name"]).exists() or row["name"] in net.load()["links"]:
        raise ValueError("Select an unused SSTP interface")
    if not PPPD.is_file() or not SSTPC.is_file() or not any(Path("/usr/lib/pppd").glob("*/sstp-pppd-plugin.so")):
        raise ValueError("Install the matching Ubuntu sstp-client and PPP packages")
    row = {**EXTRA, **row}
    pem = _leaf(row, activating=True)[0] if row["verify-server-certificate"] else b""
    _directory(RUN)
    _directory(RUN/"empty")
    if any((RUN/"empty").iterdir()):
        raise ValueError("Unexpected files in the isolated SSTP trust directory")
    proc = None
    try:
        storage._write(_file(row, "tls"), _tls_policy(row))
        storage._write(_file(row, "pem"), pem)
        storage._write(_file(row, "options"), _options(row))
        proc = subprocess.Popen([str(PPPD), "file", str(_file(row, "options"))],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
                                start_new_session=True, umask=0o077)
        birth = Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        net.atomic(_file(row, "owner"), json.dumps({"pid": proc.pid, "birth": birth, "remote": _server(row)}))
        time.sleep(.25)
        if proc.poll() is not None or not _owned(row):
            raise ValueError("SSTP startup failed. Check the PPP plugin, certificate and server settings")
    except Exception:
        if proc and proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=8)
        _stop(row)
        raise


# Seconds after which a client whose program ended is started again.
REDIAL = 10


def called():
    """The names of the servers of the clients that are on, for openros_names."""
    return [(row["connect-to"], 0) for row in DB.load()[CLIENT] if not row["disabled"] and not row.get("proxy")]


def follow():
    """Start the clients that ended, and those whose server has an address now or another one."""
    if not any(not row["disabled"] for row in DB.load()[CLIENT]):
        return
    from openros_safemode import consistent
    failed = None
    with consistent(), provider.locked("network"), provider.locked(DB.name):
        for row in DB.load()[CLIENT]:
            address, item = _server(row), "sstp " + row["name"]
            if row["disabled"] or address is None:
                continue
            owner = _owned(row)
            if owner and owner.get("remote", address) == address:
                names.tell(item)
                continue
            try:
                _stop(row)
                _start(row)
                names.tell(item)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                names.failed(item, exc)
                failed = exc
    if failed:
        raise failed


def _apply(tables, previous):
    old, new = ({r[".id"]: r for r in data[CLIENT] if not r["disabled"]} for data in (previous, tables))
    if any(old[k] != new[k] for k in old.keys() & new.keys()):
        raise ValueError("Disable this client before changing its settings")
    for key in old.keys() - new.keys():
        _stop(old[key])
    for key in new.keys() - old.keys():
        _start(new[key])


def read(path):
    if path != CLIENT:
        raise ValueError("Unknown SSTP menu")
    with provider.locked(DB.name):
        rows = []
        for row in DB.load()[CLIENT]:
            owner = _owned(row) if not row["disabled"] else None
            out = {**EXTRA, **DB.public(CLIENT, row), "verify-server-address-from-certificate": True, "allow": "mschap2",
                   "password-set": True, "running": False,
                   "status": "disabled" if row["disabled"] else _server(row) is None and names.why(row["connect-to"], 0) or
                   names.why(row["connect-to"], 0, "sstp " + row["name"]) or "stopped"}
            if out["verify-server-certificate"]:
                out["fingerprint"] = _leaf(row)[1]
            if owner:
                out["status"] = "waiting for traffic" if out["dial-on-demand"] else "connecting"
                dev = row["name"]
                # A link that is coming up has no address for a moment, and then the list is empty.
                with suppress(OSError, ValueError, subprocess.SubprocessError, IndexError):
                    if (SYS/dev/"type").read_text().strip() == "512":
                        info = json.loads(net.command("ip", "-j", "-4", "addr", "show", "dev", dev))[0]
                        address = next((a["local"] for a in info.get("addr_info", []) if a.get("local")), None)
                        if address and "UP" in info["flags"] and (not out["dial-on-demand"] or "LOWER_UP" in info["flags"]) and _owned(row) == owner:
                            out.update({"status": "connected", "running": True, "actual-interface": dev,
                                        "local-address": address})
            rows.append(out)
        return rows


def change(path, verb, attrs):
    if verb == "add":
        # Saved clients without these settings have the ones of EXTRA.
        attrs = {"profile": "default", "proxy-port": 443, **attrs}
    with provider.locked("network"):
        return DB.change(path, verb, attrs, apply=_apply)


def check_detach(devices, *, port_only=False):
    if DB.path.exists() and not port_only:
        if any(not row["disabled"] and row["name"] in devices for row in DB.load()[CLIENT]):
            raise ValueError("Disable the SSTP client before removing this link")


def boot():
    if DB.path.is_file():
        with provider.locked("network"), provider.locked(DB.name):
            failed = False
            for row in DB.load()[CLIENT]:
                if not row["disabled"] and not _owned(row):
                    try:
                        _start(row)
                    except (ValueError, OSError, subprocess.SubprocessError):
                        failed = True
            if failed:
                raise ValueError("One or more SSTP clients could not start")
