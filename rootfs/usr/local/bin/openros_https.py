# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bounded, hostname-verified HTTPS for administrator-supplied public data sources."""
import http.client
import ipaddress
import re
import socket
import ssl
import time
from urllib.parse import urlsplit


def endpoint(url):
    if not isinstance(url, str) or not url.isascii() or len(url) > 1024 or any(ord(c) <= 32 or ord(c) > 126 for c in url):
        raise ValueError("Expected an ASCII HTTPS URL")
    parts = urlsplit(url)
    name = parts.hostname or ""
    if (parts.scheme != "https" or parts.port not in (443, None) or parts.username is not None
            or parts.fragment or parts.query or "\\" in url or len(name) > 253 or "." not in name
            or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in name.split("."))):
        raise ValueError("Use an HTTPS hostname on port 443 with no credentials, query or fragment")
    return name, parts.path or "/"


def public_address(value):
    addr = ipaddress.ip_address(value)
    if (not addr.is_global or addr.is_multicast or addr.is_reserved or "%" in value
            or getattr(addr, "ipv4_mapped", None) or getattr(addr, "sixtofour", None)
            or getattr(addr, "teredo", None)):
        raise ValueError(f"{value} is not a public address")
    return str(addr)


def fetch(url, *, limit, address=None, message=None, timeout=8, total=None, context=None):
    """total is the time for all of it, timeout the time for each step."""
    name, path = endpoint(url)
    if address is None:
        try:
            records = socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)
        except OSError:
            raise ValueError(f"The address of {name} cannot be found now") from None
        addresses = [public_address(r[4][0]) for r in records]
        if not addresses:
            raise ValueError("Cannot resolve the download host")
        address = next((a for a in addresses if ":" not in a), addresses[0])
    target = public_address(address)
    deadline = time.monotonic() + (total or timeout)
    context = context or ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = http.client.HTTPSConnection(name, context=context, timeout=timeout)
    try:
        # Resolve once, apply the address policy, then retain the original
        # hostname for SNI, the Host header and certificate verification.
        with socket.create_connection((target, 443), timeout=timeout) as tcp:
            conn.sock = context.wrap_socket(tcp, server_hostname=name)
            conn.auto_open = False
            headers = {"Accept-Encoding": "identity", "Connection": "close"}
            if message is not None:
                headers.update({"Accept": "application/dns-message", "Content-Type": "application/dns-message"})
            conn.request("POST" if message is not None else "GET", path, message, headers)
            with conn.getresponse() as response:
                if response.status != 200:
                    raise ValueError(f"The server {name} answers with status {response.status}")
                if response.length is not None and response.length > limit:
                    raise ValueError(f"The answer of {name} is larger than {limit} bytes")
                if (response.getheader("Content-Encoding", "identity") != "identity"
                        or message is not None and response.headers.get_content_type() != "application/dns-message"):
                    raise ValueError("Unexpected HTTPS response")
                data = bytearray()
                while len(data) <= limit:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise ValueError("Download deadline reached")
                    chunk = response.read1(min(65536, limit + 1 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
                if not data or len(data) > limit or response.length not in (0, None):
                    raise ValueError("Empty, oversized or incomplete HTTPS response")
                return bytes(data)
    except ssl.SSLCertVerificationError as exc:
        raise ValueError(f"The certificate of {name} is not trusted: {exc.verify_message}") from exc
    except (OSError, http.client.HTTPException) as exc:
        why = ("does not answer" if isinstance(exc, TimeoutError) else "refuses the connection" if isinstance(exc, ConnectionRefusedError)
               else f"cannot be read, {getattr(exc, 'reason', None) or getattr(exc, 'strerror', None) or type(exc).__name__}")
        raise ValueError(f"The server {name} {why}") from exc
    finally:
        conn.close()
