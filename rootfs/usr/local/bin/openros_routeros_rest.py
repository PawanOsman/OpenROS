# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Small HTTPS client for explicit management of a configured RouterOS v7 peer.

Providers supply the fixed REST paths and their own allowlists of properties.
There is no discovery, proxy, redirection, connection pool or automatic retry.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import threading
import time

import openros_provider as provider
import openros_storage as storage
from openros_network import number

FIELDS = "*address #port tls-name ca-certificate certificate-fingerprint *username *password"
DEFAULTS = {"port": 443, "tls-name": "", "ca-certificate": "", "certificate-fingerprint": ""}
CERTS = Path("/etc/openros/certs")
MAX_BYTES = 1024 * 1024


def validate(row):
    """No DNS, certificate reads or connections during backup validation."""
    host = row.get("address")
    if not isinstance(host, str) or "%" in host:
        raise ValueError("Use one unscoped RouterOS management IP address")
    ip = ipaddress.ip_address(host)
    if (ip.is_loopback or ip.is_unspecified or ip.is_link_local or ip.is_multicast
            or ip.is_reserved or getattr(ip, "ipv4_mapped", None)
            or ip.version == 4 and int(ip) >> 24 == 0):
        raise ValueError("Expected a unicast RouterOS management IP address")
    number(row.get("port", 443), 1, 65535)
    dns = row.get("tls-name", "")
    if dns and (not isinstance(dns, str) or len(dns) > 253 or
                any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
                    for part in dns.split("."))):
        raise ValueError("Use the DNS name in the RouterOS server certificate")
    if row.get("ca-certificate"):
        provider.label(row["ca-certificate"])
    pin = row.get("certificate-fingerprint", "")
    if pin and not re.fullmatch(r"(?:[0-9a-fA-F]{64}|(?:[0-9a-fA-F]{2}:){31}[0-9a-fA-F]{2})", pin):
        raise ValueError("Expected a SHA-256 certificate fingerprint")
    for key, maximum in (("username", 128), ("password", 512)):
        value = row.get(key)
        if not isinstance(value, str) or not value or not value.isprintable() or len(value.encode()) > maximum:
            raise ValueError("Expected a dedicated RouterOS REST account and password")
    if ":" in row["username"]:
        raise ValueError("Invalid RouterOS REST account name")


def protect(before, after, attrs):
    fields = ("address", "username", *DEFAULTS)
    if ("password" not in attrs and any(before.get(k) != after.get(k) for k in fields)):
        raise ValueError("Re-enter the password when changing destination, TLS settings or account")


def _context(row):
    if row["ca-certificate"]:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        data = storage._read(CERTS / (row["ca-certificate"] + ".crt"), 131072)
        ctx.load_verify_locations(cadata=data.decode("ascii"))
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    else:
        from openros_crl import context
        ctx = context("api")
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


class _HTTPS(http.client.HTTPSConnection):
    def __init__(self, row, context, timeout):
        self.ip = row["address"]
        super().__init__(row["tls-name"] or self.ip, port=row["port"], timeout=timeout, context=context)

    def connect(self):
        # SNI / certificate verification can use a DNS name, but it is never
        # resolved. Traffic is restricted to the operator's literal IP.
        raw = socket.create_connection((self.ip, self.port), timeout=self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            raw.close()
            raise


def _interrupt(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


class Client:
    def __init__(self, row, *, bind_leaf=False):
        self.row = {**DEFAULTS, **row}
        self.bind_leaf = bind_leaf
        self.peer_fingerprint = ""
        validate(self.row)
        try:
            self.context = _context(self.row)
        except (OSError, ValueError):
            raise ValueError("Cannot load the configured RouterOS TLS trust certificate") from None
        self.deadline = time.monotonic() + 20
        self.left = 12

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.row = {}
        self.left = 0

    def request(self, method, path, body=None):
        if (method not in ("GET", "POST", "PUT", "PATCH", "DELETE")
                or not re.fullmatch(r"[a-z0-9-]+(?:/[a-z0-9-]+)*(?:/\*[0-9a-fA-F]{1,16})?", path)
                or len(path) > 200 or body is not None and not isinstance(body, dict)):
            raise ValueError("Invalid RouterOS REST operation")
        payload = json.dumps(body, allow_nan=False, separators=(",", ":")).encode() if body is not None else None
        if payload and len(payload) > 65536:
            raise ValueError("RouterOS request too large")
        remaining = self.deadline - time.monotonic()
        if self.left < 1 or remaining <= 0:
            raise ValueError("RouterOS management request budget exhausted")
        self.left -= 1
        conn = _HTTPS(self.row, self.context, min(remaining, 4))
        timer = None
        try:
            conn.connect()
            conn.auto_open = False
            fingerprint = self.row["certificate-fingerprint"].replace(":", "").lower()
            observed = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
            if fingerprint and not hmac.compare_digest(observed, fingerprint):
                raise ValueError("RouterOS certificate fingerprint mismatch")
            if self.bind_leaf and self.peer_fingerprint and not hmac.compare_digest(self.peer_fingerprint, observed):
                raise ValueError("RouterOS HTTPS identity changed during the operation")
            self.peer_fingerprint = observed
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise ValueError("RouterOS management request timed out")
            timer = threading.Timer(min(remaining, 6), _interrupt, args=(conn.sock,))
            timer.daemon = True
            timer.start()
            account = (self.row["username"] + ":" + self.row["password"]).encode()
            headers = {"Authorization": "Basic " + base64.b64encode(account).decode("ascii"),
                       "Content-Type": "application/json", "Accept": "application/json", "Connection": "close"}
            conn.request(method, "/rest/" + path, body=payload, headers=headers)
            with conn.getresponse() as response:
                if not 200 <= response.status < 300:
                    raise ValueError(f"RouterOS REST returned HTTP {response.status}")
                raw = response.read(MAX_BYTES + 1)
                if len(raw) > MAX_BYTES or response.length not in (0, None):
                    raise ValueError("Invalid RouterOS response length")
                if not raw and response.status == 204:
                    return None
                data = json.loads(raw.decode("utf-8"))
                if isinstance(data, dict) and "error" in data:
                    raise ValueError("RouterOS rejected the requested operation")
                return data
        except ssl.SSLError:
            raise ValueError("RouterOS TLS verification or handshake failed") from None
        except (OSError, http.client.HTTPException, UnicodeError, json.JSONDecodeError, RecursionError):
            raise ValueError("RouterOS REST reply missing or invalid. Verify any change before retrying") from None
        finally:
            if timer:
                timer.cancel()
            conn.close()

    def print(self, path, fields, query=()):
        fields = fields.split(",") if isinstance(fields, str) else list(fields)
        if not fields or any(not re.fullmatch(r"[a-z0-9.-]{1,80}", k) for k in fields):
            raise ValueError("Invalid RouterOS property list")
        args = {".proplist": fields}
        if query:
            args[".query"] = list(query)
        data = self.request("POST", path + "/print", args)
        if isinstance(data, dict) and data and data.keys() <= set(fields):
            data = [data]
        if not isinstance(data, list) or len(data) > 2048 or any(not isinstance(row, dict) for row in data):
            raise ValueError("Unexpected RouterOS record list")
        return [{key: item[key] for key in fields if key in item} for item in data]
