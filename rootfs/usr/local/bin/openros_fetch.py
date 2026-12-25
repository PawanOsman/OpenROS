# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The transfer behind /tool fetch. curl moves the data. It gets its options on standard input, so that no password
is seen among the running programs, and it may use the protocols of the command only."""
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import subprocess
from tempfile import TemporaryDirectory
import time
from urllib.parse import quote, urlsplit
import zlib

MODES = {"http": 80, "https": 443, "ftp": 21, "sftp": 22, "tftp": 69}
UPLOADS = ("ftp", "sftp")
# What a script or a console can get in one value.
VALUE = 64 * 1024
ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}
# How the system names the ways a connection does not come about, and what the reference says.
REACHED = {"Network is unreachable": "Network unreachable", "No route to host": "Host is unreachable", "Connection refused": "Connection refused"}
TEXT = {6: "resolving error", 7: "Connection refused", 28: "connection timeout", 47: "too many redirects",
        51: "the name in the certificate is another one", 60: "the certificate could not be verified",
        63: "the file is too large", 68: "file not found", 78: "file not found", 79: "SSH connection failed"}


class Failure(ValueError):
    """The transfer ended without the data. row: what is known of it."""

    def __init__(self, text, row):
        super().__init__(text)
        self.row = row


def option(name, value=None):
    if value is None:
        return name
    if any(ord(char) < 32 and char not in "\n\r\t" or ord(char) == 127 for char in value):
        raise ValueError(f"control characters are not allowed in {name}")
    for char, code in (("\\", "\\\\"), ('"', '\\"'), ("\n", "\\n"), ("\r", "\\r"), ("\t", "\\t")):
        value = value.replace(char, code)
    return f'{name} = "{value}"'


def place(attrs):
    """(mode, address the connection goes to or "", URL, name of the file) of what was asked for."""
    url, mode, address, host = (attrs.get(key, "") for key in ("url", "mode", "address", "host"))
    if url:
        found = re.match(r"([a-z0-9+.-]+)://", url, re.I)
        if not found and not mode:
            raise ValueError("Mode not specified")
        if not found:
            url = f"{mode}://{url}"
        parts = urlsplit(url)
        try:
            port, name = parts.port, parts.hostname
        except ValueError:
            raise ValueError("invalid URL") from None
        if parts.scheme.lower() not in MODES or not name:
            raise ValueError("Please provide IP address or host")
        if parts.username or parts.password:
            raise ValueError("Use user= and password= in place of a password in the URL")
        mode, path = parts.scheme.lower(), url.partition("://")[2]
        path = path[len(parts.netloc):] or "/"
        shown = name
    else:
        if not mode:
            raise ValueError("Mode not specified")
        if not address and not host:
            raise ValueError("Please provide IP address or host")
        path, port, shown = "/" + attrs.get("src-path", "").lstrip("/"), None, host or address
        if attrs.get("upload") == "true":
            path = "/" + attrs.get("dst-path", "").lstrip("/")
    port = attrs.get("port") or port or MODES[mode]
    shown = shown.strip("[]")
    if ":" in shown:
        try:
            shown = f"[{ipaddress.IPv6Address(shown)}]"
        except ValueError:
            raise ValueError("invalid address") from None
    elif not re.fullmatch(r"[A-Za-z0-9_](?:[\w.-]{0,253})", shown):
        raise ValueError("invalid address")
    if attrs.get("http-percent-encoding") == "true":
        path = quote(path, safe="/?#[]@!$&'()*+,;=:%~-._")
    elif re.search(r"[\0- \x7f]", path):
        raise ValueError("invalid URL")
    return mode, address, f"{mode}://{shown}:{port}{path}", path.partition("?")[0].partition("#")[0].rpartition("/")[2]


def trust(folder, check):
    """The options that say whose certificates count."""
    if check == "no":
        return [option("insecure")]
    import openros_crl as crl
    from openros_certificates import anchors
    tables = crl.DB.load()
    pems = "".join(anchors("fetch", tables))
    if crl.builtin("fetch", tables):
        pems += Path("/etc/ssl/certs/ca-certificates.crt").read_text()
    if not pems:
        raise ValueError("no certificate authority is trusted for fetch")
    file = Path(folder, "trust.pem")
    file.write_text(pems)
    lines = [option("cacert", str(file))]
    if check == "yes":
        lists = b"".join(path.read_bytes() for path in sorted(crl.CERTS.glob("*" + crl.SUFFIX)))
        if not lists:
            raise ValueError("no certificate revocation list is on this router")
        Path(folder, "revoked.pem").write_bytes(lists)
        lines.append(option("crlfile", str(Path(folder, "revoked.pem"))))
    return lines


def options(attrs, folder, limit):
    """The lines of a curl configuration."""
    mode, address, url, _ = place(attrs)
    lines = ["globoff", "silent", "no-buffer", "path-as-is", option("noproxy", "*"), option("proto", "=" + mode), option("url", url),
             option("output", "-"), option("dump-header", str(Path(folder, "headers"))),
             # The report is the last line. What curl tells before it has the reason a connection failed.
             "verbose", option("write-out", "%{stderr}\n%{json}")]
    parts = urlsplit(url)
    if address and address.strip("[]") != parts.hostname:
        try:
            literal = ipaddress.ip_address(address)
            address = f"[{literal}]" if literal.version == 6 else address
        except ValueError:
            if not re.fullmatch(r"[A-Za-z0-9_](?:[\w.-]{0,253})", address):
                raise ValueError("invalid address") from None
        lines.append(option("connect-to", f"::{address}:"))
    link, source = attrs.get("interface", ""), attrs.get("src-address", "")
    if link or source:
        lines.append(option("interface", f"ifhost!{link}!{source}" if link and source else f"if!{link}" if link else f"host!{source}"))
    kind = attrs.get("ip-type", "any")
    if kind != "any":
        lines.append(kind)
    if attrs.get("idle"):
        lines += [option("speed-limit", "1"), option("speed-time", attrs["idle"]), option("connect-timeout", attrs["idle"])]
    if limit:
        lines.append(option("max-filesize", str(limit)))
    if attrs.get("user") or attrs.get("password"):
        if ":" in attrs.get("user", ""):
            raise ValueError("a user name has no colon")
        lines.append(option("user", f"{attrs.get('user', '')}:{attrs.get('password', '')}"))
    if mode in ("https", "sftp"):
        lines += trust(folder, attrs.get("check-certificate", "yes-without-crl")) if mode == "https" else (
            ["insecure"] if attrs.get("check-certificate") == "no" else [])
    if attrs.get("certificate"):
        lines += identity(attrs["certificate"])
    if attrs.get("ascii") == "true":
        lines.append("use-ascii")
    if mode in ("http", "https"):
        lines += web(attrs, folder)
    if attrs.get("upload") == "true":
        if mode not in UPLOADS:
            raise ValueError("only [s]ftp modes support upload")
        from openros_files import load
        try:
            data = load(attrs.get("src-path", ""))
        except FileNotFoundError:
            raise ValueError("file not found") from None
        Path(folder, "upload").write_bytes(data)
        lines.append(option("upload-file", str(Path(folder, "upload"))))
    return lines


def identity(name):
    """The certificate the router shows to the server."""
    from openros_crl import CERTS
    if not re.fullmatch(r"[\w.-]+", name) or not all((CERTS / f"{name}{end}").is_file() for end in (".crt", ".key")):
        raise ValueError("input does not match any value of certificate")
    return [option("cert", str(CERTS / f"{name}.crt")), option("key", str(CERTS / f"{name}.key"))]


def web(attrs, folder):
    """The options HTTP has alone."""
    lines = [{"http1_1": "http1.1", "http2": "http2", "http2-forced": "http2-prior-knowledge"}[attrs.get("http-version", "http1_1")],
             option("user-agent", "OpenROS"), attrs.get("http-auth-scheme", "basic")]
    hops = int(attrs.get("http-max-redirect-count", 0))
    if hops:
        lines += ["location", option("max-redirs", str(hops)), option("proto-redir", "=http,https")]
    fields = [part.strip() for part in re.split(r",(?=\s*[\w-]+\s*:)", attrs.get("http-header-field", "")) if part.strip()]
    data, method = attrs.get("http-data"), attrs.get("http-method", "get").upper()
    if data is not None:
        data, packed = data.encode(), attrs.get("http-content-encoding")
        if packed:
            packer = zlib.compressobj(wbits=31 if packed == "gzip" else 15)
            data = packer.compress(data) + packer.flush()
            fields.append("Content-Encoding: " + packed)
        Path(folder, "data").write_bytes(data)
        lines.append(option("data-binary", "@" + str(Path(folder, "data"))))
        if attrs.get("http-method") is None:
            method = "POST"
    for field in fields:
        if not re.fullmatch(r"[!#$%&'*+.^_`|~\w-]+\s*:[^\r\n]*", field):
            raise ValueError("invalid http-header-field")
        lines.append(option("header", field))
    if method == "HEAD":
        lines.append("head")
    elif method != ("GET" if data is None else "POST"):
        lines.append(option("request", method))
    return lines


def heads(folder):
    """(status line, fields) of the last answer of a web server."""
    try:
        text = Path(folder, "headers").read_bytes().decode("latin-1")
    except FileNotFoundError:
        return "", []
    last = [part for part in re.split(r"\r?\n\r?\n", text) if part.strip()][-1:]
    lines = last[0].splitlines() if last else [""]
    return lines[0], sorted(line.strip() for line in lines[1:] if ":" in line)


def run(attrs, stopped, keep, limit):
    """Move the data. Yields what is known so far, about ten times a second, and in the end {"status": "finished"} with
    the data under "raw" when keep is set. Raises Failure when it does not work out."""
    began = time.monotonic()
    with TemporaryDirectory(prefix="openros-fetch-", dir="/run" if os.access("/run", os.W_OK) else None) as folder:
        mode = place(attrs)[0]
        script = "\n".join(options(attrs, folder, limit)) + "\n"
        with (open(Path(folder, "told"), "w+b") as told,
              subprocess.Popen(["curl", "-q", "-K", "-"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=told, env=ENV) as proc):
            try:
                with proc.stdin:
                    proc.stdin.write(script.encode())
                data, count, open_ = [], 0, True
                while open_:
                    if stopped.is_set():
                        return
                    if select.select([proc.stdout], [], [], .1)[0]:
                        part = proc.stdout.read1(65536)
                        open_, count = bool(part), count + len(part)
                        if keep:
                            data.append(part)
                        if limit and count > limit:
                            raise Failure(TEXT[63], {"downloaded": count})
                    first, fields = heads(folder)
                    size = next((int(field.partition(":")[2]) for field in fields if re.match(r"content-length:\s*\d+$", field, re.I)), None)
                    yield {"status": "downloading" if count or mode == "tftp" else "requesting" if mode in ("ftp", "sftp") else "connecting",
                           **({"downloaded": count, "duration": time.monotonic() - began} if count or mode == "tftp" else {}),
                           **({"total": size} if size is not None and count else {})}
                code = proc.wait(5)
            finally:
                if proc.poll() is None:
                    proc.kill()
            told.seek(max(0, told.seek(0, os.SEEK_END) - 65536))
            before, _, report = told.read().decode(errors="replace").rpartition("\n")
        try:
            found = json.loads(report)
        except ValueError:
            found = {}
        first, fields = heads(folder)
        row = {"downloaded": count}
        if mode in ("http", "https") and found.get("http_code"):
            row["code"] = found["http_code"]
        if attrs.get("upload") == "true":
            row = {"uploaded": found.get("size_upload", 0)}
        if code:
            raise Failure(reason(code, mode, found, before), row)
        if row.get("code", 200) >= 300:
            text = first.split(" ", 2)[2].strip() if first.count(" ") > 1 else ""
            row["downloaded"] = 0
            raise Failure(f"Status {row['code']}, {text or http.client.responses.get(row['code'], 'unknown')}", {**row, "raw": b""} if keep else row)
        yield {"status": "finished", **row, "total": row.get("downloaded", row.get("uploaded")), "duration": time.monotonic() - began,
               "headers": fields, "raw": b"".join(data)}


def reason(code, mode, found, told=""):
    text = str(found.get("errormsg") or "")
    if code == 67:
        return "authentication failure" if mode == "sftp" else "FTP server said: 530 Login incorrect"
    if code == 28 and not found.get("time_connect"):
        if not found.get("time_namelookup"):
            return TEXT[6]
        return "timeout connecting" if mode != "tftp" else TEXT[28]
    if code == 7:
        # The last address it tried counts.
        last = max(((told.rfind(": " + word), shown) for word, shown in REACHED.items()), default=(-1, ""))
        if last[0] >= 0:
            return last[1]
        return text if text and "Could not connect" not in text else TEXT[7]
    if code in (2, 60) and mode == "sftp":
        return "the key of the SSH server is not known, check-certificate=no accepts it"
    return TEXT.get(code) or text or f"the transfer failed ({code})"
