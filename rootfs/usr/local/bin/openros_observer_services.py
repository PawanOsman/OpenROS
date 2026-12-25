# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Direct checks of individually configured service endpoints. No discovery."""
import hashlib
import hmac
import ipaddress as ip
from pathlib import Path
import re
import socket
import ssl
import time

import openros_provider as provider
import openros_storage as storage
import openros_tools_live as live

SERVICES = {"tcp-conn": None, "http-get": 80, "https-get": 443, "dns": 53}
HTTP = {"http-get", "https-get"}
RECORDS = {"A": "ip-address", "AAAA": "ipv6-address", "NS": "name-servers", "MX": "mail-servers"}
CERTS = Path("/etc/openros/certs")
# How long a test waits for its answer, in seconds.
WAIT = (0.01, 60)
FIELDS = ("dns-server record-type #port thr-tcp-connection-time thr-http-time http-codes certificate "
          "?check-certificate tls-name !name-servers !mail-servers !tcp-connect-time !http-status "
          "!http-response-time !dns-response-time !dns-status")


def _hostname(value):
    name = value.removesuffix(".")
    if not name or len(name) > 253 or any(not re.fullmatch(
            r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part) for part in name.split(".")):
        raise ValueError("Choose one explicit DNS hostname")
    return name


def _codes(text):
    if not text:
        return [(200, 299)]
    groups = []
    for item in text.split(","):
        match = re.fullmatch(r"([1-5][0-9]{2})(?:-([1-5][0-9]{2}))?", item.strip())
        if not match or len(groups) >= 16:
            raise ValueError("Use HTTP status codes or ranges, for example 200-299,304")
        minimum, maximum = int(match[1]), int(match[2] or match[1])
        if minimum > maximum:
            raise ValueError("HTTP status ranges must be ascending")
        groups.append((minimum, maximum))
    return groups


def port(row):
    return row.get("port") or SERVICES[row["type"]]


def _record(row):
    return (row.get("record-type") or "A").upper()


def validate(row, endpoint, target, duration):
    kind = row["type"]
    if kind not in SERVICES:
        raise ValueError("Unsupported Netwatch type")
    selected = port(row)
    if not selected or not 1 <= selected <= 65535:
        raise ValueError("Choose one TCP service port between 1 and 65535")
    if kind == "dns":
        _hostname(row["host"])
        if _record(row) not in RECORDS or not row.get("dns-server"):
            raise ValueError("Select an explicit DNS server and A, AAAA, NS or MX")
        address = endpoint(row["dns-server"])
    else:
        address = target(row["host"])
    if address and address.is_reserved and not address.is_loopback:
        raise ValueError("Choose a reachable unicast service IP address")
    if row.get("src-address") and address and endpoint(row["src-address"]).version != address.version:
        raise ValueError("Source and service address families differ")
    if kind in HTTP:
        _codes(row.get("http-codes"))
        if row.get("tls-name"):
            _hostname(row["tls-name"])
        if row.get("certificate"):
            provider.label(row["certificate"])
        if kind == "https-get" and not row.get("check-certificate", True) and not row.get("certificate"):
            raise ValueError("Without name verification, pin the exact HTTPS server certificate")
    for threshold in ("thr-tcp-connection-time", "thr-http-time"):
        if row.get(threshold):
            duration(row[threshold], 0.001, 60)


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


def _ms(start):
    return (time.monotonic()-start)*1000


def _tls(row):
    certificate = row.get("certificate")
    if certificate:
        ca = CERTS / (provider.label(certificate) + ".crt")
        data = storage._read(ca, 131072).decode("ascii")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cadata=data)
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    else:
        context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.hostname_checks_common_name = False
    fingerprint = None
    if not row.get("check-certificate", True):
        if not certificate or data.count("-----BEGIN CERTIFICATE-----") != 1:
            raise ValueError("Select one pinned certificate")
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(data)).digest()
        context.check_hostname = False
    return context, fingerprint


def _http(sock, row, deadline, addr):
    # Fixed GET and authority, no credentials, custom headers, redirects or body storage.
    authority = row.get("tls-name") or ("[" + str(addr) + "]" if addr.version == 6 else str(addr))
    if port(row) != SERVICES[row["type"]]:
        authority += ":" + str(port(row))
    sock.settimeout(_remaining(deadline))
    sock.sendall(("GET / HTTP/1.1\r\nHost: " + authority +
                  "\r\nUser-Agent: OpenROS-Netwatch\r\nConnection: close\r\n\r\n").encode("ascii"))
    line = b""
    while b"\n" not in line and len(line) < 1024:
        sock.settimeout(_remaining(deadline))
        chunk = sock.recv(128)
        if not chunk:
            break
        line += chunk
    status = re.match(rb"^HTTP/1\.[01] ([1-5][0-9]{2})(?:[ \r\n])", line)
    if not status or b"\n" not in line:
        raise ValueError("Invalid HTTP status")
    return int(status[1])


def _connection(row, duration):
    addr, link = live.target(row["host"], names=True)
    name = re.split("[%@]", row["host"])[0]
    if name != str(addr) and ":" not in name and not name.rpartition(".")[2].isdigit():
        row = {**row, "tls-name": row.get("tls-name") or name}
    output = {"ip-address" if addr.version == 4 else "ipv6-address": str(addr)}
    reasons = []
    try:
        if row["type"] == "https-get":
            context, fingerprint = _tls(row)
        start = time.monotonic()
        deadline = start+duration(row["timeout"], *WAIT)
        family = socket.AF_INET if addr.version == 4 else socket.AF_INET6
        with socket.socket(family, socket.SOCK_STREAM) as raw:
            raw.settimeout(_remaining(deadline))
            if link:
                raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, link.encode() + b"\0")
            if row.get("src-address"):
                raw.bind((row["src-address"], 0))
            raw.connect((str(addr), port(row), 0, live.device(link)[1]) if link and addr.version == 6 else (str(addr), port(row)))
            elapsed = _ms(start)
            output["tcp-connect-time"] = f"{elapsed:.3f}ms"
            limit = row.get("thr-tcp-connection-time")
            if limit and elapsed > 1000*duration(limit, 0.001, 60):
                reasons.append("TCP time")
            if row["type"] in HTTP:
                if row["type"] == "https-get":
                    raw.settimeout(_remaining(deadline))
                    with context.wrap_socket(raw, server_hostname=row.get("tls-name") or str(addr)) as sock:
                        if fingerprint and not hmac.compare_digest(fingerprint, hashlib.sha256(sock.getpeercert(True)).digest()):
                            raise ssl.SSLError("Certificate mismatch")
                        status = _http(sock, row, deadline, addr)
                else:
                    status = _http(raw, row, deadline, addr)
                elapsed = _ms(start)
                output.update({"http-status": status, "http-response-time": f"{elapsed:.3f}ms"})
                if not any(a <= status <= b for a, b in _codes(row.get("http-codes"))):
                    reasons.append("HTTP status")
                if row.get("thr-http-time") and elapsed > 1000*duration(row["thr-http-time"], 0.001, 60):
                    reasons.append("HTTP time")
        return {**output, "status": "down" if reasons else "up", "reason": ", ".join(reasons)}
    except TimeoutError:
        return {**output, "status": "down", "reason": "Service timeout"}
    except ssl.SSLError:
        return {**output, "status": "down", "reason": "TLS handshake or certificate verification failed"}
    except FileNotFoundError:
        return {"status": "error", "reason": "Configured trust certificate unavailable"}
    except (OSError, ValueError):
        return {**output, "status": "down", "reason": "Connection or response failed"}


def _dns(row, duration):
    import dns.exception
    import dns.flags
    import dns.message
    import dns.query
    import dns.rcode
    kind = _record(row)
    query = dns.message.make_query(_hostname(row["host"]) + ".", kind)
    start = time.monotonic()
    deadline = start + duration(row["timeout"], *WAIT)
    args = {"where": row["dns-server"], "port": port(row), "source": row.get("src-address") or None}
    try:
        response = dns.query.udp(query, timeout=_remaining(deadline), **args)
        if response.flags & dns.flags.TC:
            response = dns.query.tcp(query, timeout=_remaining(deadline), **args)
        result = {"dns-response-time": f"{_ms(start):.3f}ms", "dns-status": dns.rcode.to_text(response.rcode())}
        if response.rcode() != dns.rcode.NOERROR:
            return {**result, "status": "down", "reason": "DNS response code"}
        rrset = response.resolve_chaining().answer
        if not rrset or rrset.rdtype != query.question[0].rdtype:
            return {**result, "status": "down", "reason": "No matching record"}
        records = []
        for record in rrset:
            if kind in ("A", "AAAA"):
                records.append(str(ip.ip_address(record.address)))
            else:
                name = record.target if kind == "NS" else record.exchange
                if name.to_text() != ".":
                    records.append(_hostname(name.to_text()))
            if len(records) >= 16:
                break
        if not records:
            return {**result, "status": "down", "reason": "No usable record"}
        return {**result, "status": "up", "reason": "", RECORDS[kind]: ",".join(sorted(set(records)))[:1024]}
    except (OSError, ValueError, dns.exception.DNSException):
        return {"status": "down", "reason": "DNS request failed or timed out"}


def probe(row, duration):
    if row["type"] == "dns":
        try:
            return _dns(row, duration)
        except ImportError:
            return {"status": "error", "reason": "DNS provider unavailable"}
    return _connection(row, duration)
