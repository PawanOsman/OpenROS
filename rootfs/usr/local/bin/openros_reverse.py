# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Dedicated HTTPS reverse proxy for private, read-only LAN applications."""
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

import openros_network as net
import openros_provider as provider
import openros_storage as storage
from openros_x509 import valid_at, utc

RULE = "ip/reverse-proxy"
SCHEMAS = {
    RULE: (provider.EDIT, "*sni *ip-address #port *certificate *upstream-name upstream-ca *interface *listen-address "
           "#listen-port *allowed-address vrf ?disabled comment !running !status !listener !certificate-status !certificate-expires"),
}
SINGLE = set()
HINTS = {
    RULE: "Private HTTPS GET/HEAD only. Use an exact frontend SNI with a matching local certificate, "
          "a connected private client prefix, a fixed backend IP and its verified DNS name. Optional upstream CA "
          "replaces the system bundle. Use system to reset. No query strings, "
          "credentials, cookies or request bodies. Listeners in different VRFs have independent processes. "
          "Rules start disabled. Active changes restart this proxy.",
}
DEFAULTS = {RULE: {"disabled": True, "port": 443, "listen-port": 8443}}
PRIVATE = tuple(ipaddress.IPv4Network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
PROGRAM = Path("/usr/sbin/nginx")
RUN = Path("/run/openros-reverse")
CERTS = Path("/etc/openros/certs")
BUNDLE = Path("/etc/ssl/certs/ca-certificates.crt")


def _dns(name):
    if (len(name) > 253 or "." not in name or name.rsplit(".", 1)[1].isdigit()
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in name.split("."))):
        raise ValueError("Use a full lowercase DNS name without wildcards")


def _validate(tables):
    if len(tables[RULE]) > 32:
        raise ValueError("Use up to 32 reverse proxy rules")
    names = set()
    for row in tables[RULE]:
        if row.get("vrf") and (not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", row["vrf"])
                              or row["vrf"] in ("all", "default", "local", "lo")):
            raise ValueError("Use main or an existing OpenROS VRF")
        for key in ("sni", "upstream-name"):
            _dns(row[key])
        for key in ("certificate", "upstream-ca"):
            if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}", row.get(key, "system")):
                raise ValueError("Choose a local certificate name")
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", row["interface"]) or row["interface"] == "lo":
            raise ValueError("Choose a LAN interface")
        prefix = ipaddress.IPv4Network(row["allowed-address"])
        bind = ipaddress.IPv4Address(row["listen-address"])
        if (str(prefix) != row["allowed-address"] or prefix.prefixlen < 16
                or not any(prefix.subnet_of(lan) and bind in lan for lan in PRIVATE)):
            raise ValueError("Choose a private IPv4 address and private client prefix /16 or narrower")
        dest = ipaddress.IPv4Address(row["ip-address"])
        if (str(dest) != row["ip-address"] or str(bind) != row["listen-address"] or dest == bind
                or dest.is_multicast or dest.is_reserved or not (dest.is_global or any(dest in n for n in PRIVATE))):
            raise ValueError("Choose a distinct unicast backend address")
        if not 1 <= row["port"] <= 65535 or not (row["listen-port"] == 443 or 1024 <= row["listen-port"] <= 65535):
            raise ValueError("Choose listener port 443 or 1024-65535 and backend port 1-65535")
        name = (row.get("vrf") or "main",str(bind), row["listen-port"], row["sni"])
        if name in names:
            raise ValueError("Duplicate listener and SNI")
        names.add(name)


DB = provider.Database("reverse", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _active(tables):
    return [row for row in tables[RULE] if not row["disabled"]]


def check_detach(devices):
    if DB.path.exists() and any(r["interface"] in devices or r.get("vrf") in devices for r in _active(DB.load())):
        raise ValueError("Disable the reverse proxy before detaching its LAN interface")


def check_certificate(name):
    if DB.path.exists() and any(name in (r["certificate"], r.get("upstream-ca")) for r in _active(DB.load())):
        raise ValueError("Disable the reverse proxy before removing its certificate")


def _certificate(row):
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    cert = CERTS / (row["certificate"] + ".crt")
    key = CERTS / (row["certificate"] + ".key")
    info = key.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o077:
        raise ValueError("Select an owner-only server key")
    try:
        leaf = x509.load_pem_x509_certificate(storage._read(cert, 131072))
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        now = datetime.now(timezone.utc)
        if (row["sni"] not in {x.lower() for x in san.get_values_for_type(x509.DNSName)}
                or not valid_at(leaf, now)):
            raise ValueError
        with suppress(x509.ExtensionNotFound):
            if ExtendedKeyUsageOID.SERVER_AUTH not in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
                raise ValueError
    except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension):
        raise ValueError("Choose a currently valid TLS server certificate explicitly covering the SNI") from None
    trust = BUNDLE
    if row.get("upstream-ca", "system") != "system":
        trust = CERTS / (row["upstream-ca"] + ".crt")
        try:
            authority = x509.load_pem_x509_certificate(storage._read(trust, 131072))
            if not authority.extensions.get_extension_for_class(x509.BasicConstraints).value.ca or not valid_at(authority, now):
                raise ValueError
        except (ValueError, x509.ExtensionNotFound, x509.DuplicateExtension):
            raise ValueError("Select a trusted CA certificate for the backend") from None
    return cert, key, trust


def _domain(rules):
    return (rules[0].get("vrf") or "main") if rules else "main"


def _routing(rules):
    vrf = _domain(rules)
    interfaces = {r["interface"] for r in rules}
    config = net.load()
    number = net._table_id(config, vrf)
    devices = {e["ifname"]:e for e in json.loads(net.command("ip", "-d", "-j", "link", "show"))}
    if vrf != "main":
        target = devices.get(vrf, {}).get("linkinfo", {})
        if (target.get("info_kind") != "vrf" or str(target.get("info_data", {}).get("table")) != str(number)
                or not Path("/sys/fs/cgroup/cgroup.controllers").exists()):
            raise ValueError("Proxy requires the configured Linux VRF table and cgroup v2")
    for name in interfaces:
        master = devices.get(name, {}).get("master")
        on_vrf = devices.get(master, {}).get("linkinfo", {}).get("info_kind") == "vrf"
        if vrf != "main" and master != vrf or vrf == "main" and on_vrf:
            raise ValueError("Listener interfaces must belong to the selected routing domain")


def _config(rules):
    _routing(rules)
    if not BUNDLE.is_file():
        raise ValueError("Install the system trust bundle first")
    links = json.loads(net.command("ip", "-j", "-4", "address", "show"))
    addresses = [(link["ifname"], addr) for link in links for addr in link.get("addr_info", [])]
    listeners = set()
    blocks = [r"""daemon off;
master_process on;
user www-data;
worker_processes 1;
pid nginx.pid;
error_log /dev/null emerg;
events { worker_connections 128; }
http {
  access_log off;
  server_tokens off;
  server_names_hash_bucket_size 512;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_session_tickets off;
  keepalive_timeout 0;
  client_header_timeout 5s;
  client_body_timeout 5s;
  client_max_body_size 1k;
  send_timeout 10s;
  large_client_header_buffers 2 4k;
  proxy_connect_timeout 4s;
  proxy_send_timeout 5s;
  proxy_read_timeout 15s;
  proxy_buffering off;
  proxy_max_temp_file_size 0;
  proxy_cache off;
  proxy_pass_request_body off;
  proxy_pass_request_headers off;
  proxy_http_version 1.1;
  proxy_ssl_protocols TLSv1.2 TLSv1.3;
  proxy_ssl_verify on;
  proxy_ssl_verify_depth 5;
  proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
  proxy_ssl_server_name on;
  proxy_redirect off;
  proxy_hide_header Set-Cookie;
  proxy_hide_header WWW-Authenticate;
  proxy_hide_header Proxy-Authenticate;
  proxy_hide_header Location;
  proxy_hide_header Refresh;
  proxy_hide_header Upgrade;
  proxy_hide_header Proxy-Authorization;
  proxy_hide_header Trailer;
  proxy_hide_header Keep-Alive;
  proxy_hide_header TE;
  proxy_ignore_headers X-Accel-Redirect X-Accel-Limit-Rate X-Accel-Buffering;
"""]
    for row in rules:
        lan = ipaddress.IPv4Network(row["allowed-address"])
        endpoint = row["listen-address"]
        if not any(dev == row["interface"] and a["local"] == endpoint and
                   lan.subnet_of(ipaddress.IPv4Network((endpoint, a["prefixlen"]), strict=False))
                   for dev, a in addresses):
            raise ValueError("Use the selected interface's current private address and a directly connected client prefix")
        if any(a["local"] == row["ip-address"] for _, a in addresses):
            raise ValueError("The HTTPS backend must be a separate host")
        cert, key, trust = _certificate(row)
        listen = f"{endpoint}:{row['listen-port']}"
        if listen not in listeners:
            blocks.append(f"  server {{ listen {listen} ssl default_server; ssl_reject_handshake on; return 421; }}")
            listeners.add(listen)
        # All interpolations below are strictly typed addresses, ports, DNS
        # labels or locally selected filenames. No text copied from comments.
        host = row["sni"]
        upstream = row["upstream-name"]
        authority = upstream if row["port"] == 443 else f"{upstream}:{row['port']}"
        blocks.append(f"""  server {{
    listen {listen} ssl;
    server_name {host};
    ssl_certificate {cert};
    ssl_certificate_key {key};
    allow {lan};
    deny all;
    if ($ssl_server_name != {host}) {{ return 421; }}
    if ($host != {host}) {{ return 421; }}
    if ($http_host = "") {{ return 400; }}
    if ($request_method !~ ^(GET|HEAD)$) {{ return 405; }}
    if ($request !~ "^(GET|HEAD) /") {{ return 400; }}
    if ($request_uri !~ "^/[a-zA-Z0-9._~/-]*$") {{ return 400; }}
    if ($request_uri ~ "(//|/[.][.]?(/|$))") {{ return 400; }}
    if ($http_transfer_encoding != "") {{ return 400; }}
    if ($http_upgrade != "") {{ return 400; }}
    if ($content_length !~ "^(0)?$") {{ return 400; }}
    location / {{
      proxy_set_header Host {authority};
      proxy_set_header Connection close;
      proxy_set_header Content-Length "";
      proxy_set_header Transfer-Encoding "";
      proxy_ssl_name {upstream};
      proxy_ssl_trusted_certificate {trust};
      proxy_pass https://{row['ip-address']}:{row['port']}/;
    }}
  }}""")
    return "\n".join([*blocks, "}", ""])


def _directory(vrf):
    return RUN if vrf=="main" else RUN/("vrf-"+net.name(vrf))


def _owner(vrf):
    folder = _directory(vrf)
    marker_path, config_path = folder/"owner", folder/"nginx.conf"
    try:
        marker = json.loads(storage._read(marker_path, 1024))
        pid = marker["pid"]
        fd = os.pidfd_open(pid)
    except (FileNotFoundError, ProcessLookupError):
        return None
    proc = Path("/proc") / str(pid)
    try:
        if ((proc / "exe").samefile(PROGRAM) and proc.stat().st_uid == 0 and os.getpgid(pid) == pid
                and (proc / "stat").read_text().rsplit(")", 1)[1].split()[19] == marker["birth"]
                and os.fsencode(config_path) in (proc / "cmdline").read_bytes()):
            return fd
    except (FileNotFoundError, ProcessLookupError):
        pass
    except Exception:
        os.close(fd)
        raise
    os.close(fd)
    return None


def _running(vrf):
    fd = _owner(vrf)
    if fd is None:
        return False
    os.close(fd)
    return True


def _stop(vrf):
    folder = _directory(vrf)
    fd = _owner(vrf)
    if fd is not None:
        try:
            with suppress(ProcessLookupError):
                signal.pidfd_send_signal(fd, signal.SIGTERM)
            if not select.select([fd], [], [], 6)[0]:
                raise ValueError("The reverse proxy is still stopping")
        finally:
            os.close(fd)
    for name in (folder/"owner", folder/"nginx.conf", folder/"nginx.pid"):
        name.unlink(missing_ok=True)


def _start(config, vrf="main"):
    RUN.mkdir(mode=0o700, exist_ok=True)
    info = RUN.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("Reverse proxy runtime directory must be private")
    folder = _directory(vrf)
    marker_path, config_path = folder/"owner", folder/"nginx.conf"
    folder.mkdir(mode=0o700, exist_ok=True)
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("Use a private root-owned proxy runtime directory")
    storage._write(config_path, config.encode())
    prefix = ["ip", "vrf", "exec", vrf] if vrf != "main" else []
    process = subprocess.Popen([*prefix, str(PROGRAM), "-p", str(folder) + "/", "-c", str(config_path), "-e", "/dev/null"],
                               cwd=folder, start_new_session=True, umask=0o077, stdin=subprocess.DEVNULL,
                               env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        proc = Path("/proc") / str(process.pid)
        birth = (proc / "stat").read_text().rsplit(")", 1)[1].split()[19]
        storage._write(marker_path, json.dumps({"pid": process.pid, "birth": birth, "vrf": vrf}).encode())
        for _ in range(40):
            if process.poll() is not None:
                break
            with suppress(FileNotFoundError):
                if storage._read(folder / "nginx.pid", 64).strip() == str(process.pid).encode() and _running(vrf):
                    time.sleep(0.1)
                    if process.poll() is None:
                        if vrf != "main" and net.command("ip", "vrf", "identify", process.pid) != vrf:
                            raise ValueError("Proxy VRF assignment could not be confirmed")
                        return
            time.sleep(0.05)
        raise ValueError("Unable to start the HTTPS listener. Check addresses, ports, certificates and keys")
    except Exception:
        if process.poll() is None:
            with suppress(ProcessLookupError):
                process.terminate()
            try:
                process.wait(timeout=6)
            except subprocess.TimeoutExpired:
                # Retain the marker so an operator can still stop this
                # specific process without touching any other web service.
                raise ValueError("Reverse proxy cleanup pending. Disable the rule before retrying") from None
        marker_path.unlink(missing_ok=True)
        raise


def _domains(tables):
    groups = {}
    for row in _active(tables):
        groups.setdefault(row.get("vrf") or "main",[]).append(row)
    return groups


def _apply(tables, previous):
    new, old = _domains(tables), _domains(previous)
    changed = sorted(v for v in new.keys()|old.keys() if new.get(v)!=old.get(v) or not _running(v))
    configs, saved = {}, {}
    for vrf in changed:
        if _running(vrf):
            saved[vrf] = storage._read(_directory(vrf)/"nginx.conf").decode()
        if vrf in new:
            try:
                configs[vrf] = _config(new[vrf])
            except (ValueError,OSError):
                if not all(row in old.get(vrf,[]) for row in new[vrf]):
                    raise
                # Closing an invalid listener must remain possible.
    stopped = []
    try:
        for vrf in changed:
            _stop(vrf)
            stopped.append(vrf)
        for vrf,config in configs.items():
            _start(config,vrf)
    except Exception:
        for vrf in stopped:
            _stop(vrf)
        for vrf in stopped:
            if vrf in saved and not (len(new.get(vrf,[]))<len(old.get(vrf,[])) and
                                     all(r in old[vrf] for r in new.get(vrf,[]))):
                _start(saved[vrf],vrf)
        raise


def boot():
    with provider.locked("network"), provider.locked("certs"), provider.locked(DB.name):
        _apply(DB.load(), {RULE: []})


def read(path):
    from cryptography import x509
    with provider.locked(DB.name):
        tables = DB.load()
        running = {vrf:_running(vrf) for vrf in _domains(tables)}
        rows = []
        for row in tables[RULE]:
            active = running.get(row.get("vrf") or "main",False)
            port = "" if row["listen-port"] == 443 else ":" + str(row["listen-port"])
            try:
                cert, _, _ = _certificate(row)
                leaf = x509.load_pem_x509_certificate(storage._read(cert, 131072))
                expires = utc(leaf, "not_valid_after").isoformat(timespec="seconds")
                status = "valid"
            except (ValueError, OSError):
                status, expires = "unavailable or invalid", ""
            rows.append({**row, "vrf": row.get("vrf") or "main", "running": active and not row["disabled"],
                         "status": "disabled" if row["disabled"] else "proxy running" if active else "stopped",
                         "listener": "https://" + row["sni"] + port + "/",
                         "certificate-status": status, "certificate-expires": expires})
        return rows


def change(path, verb, attrs):
    if verb == "add" and attrs.get("disabled", True) is not True:
        raise ValueError("Create a disabled rule and enable it separately")
    with provider.locked("network"), provider.locked("certs"):
        return DB.change(path, verb, attrs, apply=_apply)
