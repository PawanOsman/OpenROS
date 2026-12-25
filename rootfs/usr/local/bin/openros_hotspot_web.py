# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The walled garden entries that look into a web request: its method, its path, or a pattern of host names.

The kernel sees none of this. The portal reads the http request of a guest that has not signed in, finds the first entry
that matches it, and passes the request on where the entry allows that.
"""
from fnmatch import translate
import ipaddress as ip
import re
import socket

LONGEST = 16 << 20
# These belong to one connection and are not passed on.
OWN = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer",
       "transfer-encoding", "upgrade", "host", "content-length"}


def pattern(value):
    """Whether a value stands for more than one name: with * and ?, or an expression after a colon."""
    return value.startswith(":") or bool(set("*?") & set(value))


def matches(rule, text):
    if rule.startswith(":"):
        return re.search(rule[1:], text) is not None
    return re.fullmatch(translate(rule), text) is not None if pattern(rule) else rule == text


def connects(row):
    """An entry for encrypted connections, which show no more than their address."""
    return row["method"].upper() == "CONNECT"


def inside(row):
    """True for an entry that needs the request itself."""
    return bool(row["method"]) and not connects(row) or bool(row["path"]) or pattern(row["dst-host"])


def ports(row):
    """The ports of an entry about http, from and to. A port for encrypted connections is not among them."""
    spans = [tuple(int(end) for end in (part.split("-")[0], part.split("-")[-1])) for part in row["dst-port"].split(",") if part]
    return [span for span in spans if span != (443, 443)] or ([] if spans else [(80, 80)])


def watched(entries):
    """The ports whose requests the portal has to read."""
    return sorted({(80, 80)} | {span for row in entries if inside(row) for span in ports(row)})


def _expression(value, what):
    if len(value) > 256 or not value.isprintable():
        raise ValueError("Invalid " + what)
    if value.startswith(":"):
        # Nested repeats can keep the portal busy with a single request.
        if re.search(r"[*+}?]\)*[*+{]|\([^()]*[*+}][^()]*\)[*+{]|\\\d", value):
            raise ValueError(f"The expression for {what} repeats a part that repeats itself")
        try:
            re.compile(value[1:])
        except (re.error, OverflowError):
            raise ValueError(f"The expression for {what} is not valid") from None


def validate(row):
    if row["method"] and not re.fullmatch("[A-Za-z]{1,16}", row["method"]):
        raise ValueError("The method is one word such as GET or POST")
    _expression(row["dst-host"], "dst-host")
    _expression(row["path"], "path")
    if row["path"] and row["path"][0] not in "/*:":
        raise ValueError("path will never match - it should start with '/'")
    if connects(row) and (row["path"] or pattern(row["dst-host"])):
        raise ValueError("An encrypted connection shows no path, and only its address. Enter one full host name")


def covers(row, port=80):
    """Whether an entry is about http at this port. Without a port it is about the usual ones."""
    return not connects(row) and any(first <= port <= last for first, last in ports(row))


def _within(value, address):
    """A network or a range, with ! in front for everything else."""
    if not value:
        return True
    span = value.removeprefix("!")
    if "-" in span:
        first, last = (ip.IPv4Address(end) for end in span.split("-"))
        found = first <= ip.IPv4Address(address) <= last
    else:
        found = ip.IPv4Address(address) in ip.IPv4Network(span, strict=False)
    return found != value.startswith("!")


def resolve(host):
    """The addresses of a host that a guest may be led to. Those of the router itself are not among them."""
    from openros_hotspot_hosts import here
    own = {item.ip for item in here()}
    found = [ip.IPv4Address(address) for address in sorted({item[4][0] for item in socket.getaddrinfo(host, 80, socket.AF_INET, socket.SOCK_STREAM)})]
    return [str(item) for item in found if item not in own and not (
        item.is_loopback or item.is_link_local or item.is_multicast or item.is_unspecified or item.is_reserved)]


def find(entries, peer, method, host, path, port=80):
    """The first entry for a request, and where the request goes."""
    addresses = None
    for row in entries:
        if (not covers(row, port) or row["method"].upper() not in ("", method) or row["dst-host"] and not matches(row["dst-host"], host)
                or row["path"] and not matches(row["path"], path) or not _within(row["src-address"], peer)):
            continue
        if row["dst-address"] or row["action"] == "allow":
            try:
                addresses = resolve(host) if addresses is None else addresses
            except OSError:
                return None, None
            chosen = next((item for item in addresses if _within(row["dst-address"], item)), None)
            if chosen is None:
                continue
            return row, chosen
        return row, None
    return None, None


def pass_on(handler, address, host, port=80):
    """Send the request of a guest to the server it names, and the answer back."""
    length = handler.headers.get("Content-Length", "0")
    if "Transfer-Encoding" in handler.headers or not length.isdecimal() or int(length) > LONGEST:
        handler.send_error(413)
        return
    with socket.create_connection((address, port), timeout=10) as server:
        server.settimeout(20)
        lines = [f"{handler.command} {handler.path} HTTP/1.1", f"Host: {host}" + (f":{port}" if port != 80 else ""), "Connection: close"]
        named = {part.strip().lower() for part in handler.headers.get("Connection", "").split(",")}
        lines += [f"{key}: {value}" for key, value in handler.headers.items() if key.lower() not in OWN | named]
        if int(length) or handler.command in ("POST", "PUT"):
            lines.append("Content-Length: " + length)
        server.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
        left = int(length)
        while left:
            data = handler.rfile.read(min(left, 65536))
            if not data:
                return
            server.sendall(data)
            left -= len(data)
        handler.close_connection = True
        handler.connection.settimeout(20)
        while data := server.recv(65536):
            handler.wfile.write(data)
