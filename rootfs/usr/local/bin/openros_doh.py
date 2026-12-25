# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Questions to one DNS over HTTPS server (RFC 8484), over HTTP/2 or HTTP/1.1.

Connections stay open between questions. An event loop in a thread of its own holds them, so that any thread can ask.
"""
import asyncio
import concurrent.futures
import ipaddress
import re
import socket
import ssl
import struct
import threading
import time
from urllib.parse import urlsplit

TYPE = "application/dns-message"
LIMIT = 65535
# How long a connection is used. A new one has its certificate checked against the trust of that time.
AGE = 600
HOST = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")


class Failure(ValueError):
    pass


class _Stale(Exception):
    """The connection ended before the server took the question. Another one can carry it."""


def endpoint(url):
    """Host, port and path of a server."""
    if (not isinstance(url, str) or not 1 <= len(url) <= 1024 or not url.isascii()
            or any(not 33 <= ord(char) <= 126 or char in '\\"<>`{}' for char in url)):
        raise ValueError("A DNS over HTTPS server is an address of up to 1024 characters without spaces")
    if not url.lower().startswith("https://"):
        raise ValueError("The address of a DNS over HTTPS server begins with https://")
    try:
        parts = urlsplit(url)
        port, name = parts.port or 443, (parts.hostname or "").removesuffix(".")
    except ValueError:
        raise ValueError("The address of the DNS over HTTPS server has a wrong host or port") from None
    if "://" in parts.path:
        raise ValueError("Name one DNS over HTTPS server")
    if parts.username is not None or parts.fragment or parts.netloc.endswith(":"):
        raise ValueError("The address of a DNS over HTTPS server has no user, password or fragment")
    try:
        ipaddress.ip_address(name)
        good = "%" not in name
    except ValueError:
        # Nothing but digits and dots is a mistyped address.
        good = len(name) <= 253 and all(HOST.fullmatch(part) for part in name.split(".")) and not re.fullmatch(r"[\d.]+", name)
    if not good or "," in parts.netloc:
        raise ValueError("The address of the DNS over HTTPS server names no valid host")
    return name, port, (parts.path or "/") + ("?" + parts.query if parts.query else "")


# ---- header blocks of HTTP/2 (RFC 7541) ----
# Only what an answer needs. The dynamic table is switched off with the first settings, so no state is kept.
STATIC = [":authority", ":method", ":method", ":path", ":path", ":scheme", ":scheme", *[":status"] * 7, "accept-charset",
          "accept-encoding", "accept-language", "accept-ranges", "accept", "access-control-allow-origin", "age", "allow",
          "authorization", "cache-control", "content-disposition", "content-encoding", "content-language", "content-length",
          "content-location", "content-range", "content-type", "cookie", "date", "etag", "expect", "expires", "from", "host",
          "if-match", "if-modified-since", "if-none-match", "if-range", "if-unmodified-since", "last-modified", "link",
          "location", "max-forwards", "proxy-authenticate", "proxy-authorization", "range", "referer", "refresh",
          "retry-after", "server", "set-cookie", "strict-transport-security", "transfer-encoding", "user-agent", "vary",
          "via", "www-authenticate"]
VALUES = {2: "GET", 3: "POST", 4: "/", 5: "/index.html", 6: "http", 7: "https", 8: "200", 9: "204", 10: "206", 11: "304",
          12: "400", 13: "404", 14: "500", 16: "gzip, deflate"}


def _codes():
    """The Huffman codes of up to 15 bits. They follow from their lengths, in the order of the characters."""
    lengths = {5: "012aceiost", 6: " %-./3456789=A_bdfghlmnpru", 7: ":BCDEFGHIJKLMNOPQRSTUVWYjkqvwxyz", 8: "&*,;XZ",
               10: "!\"()?", 11: "'+|", 12: "#>", 13: "\0$@[]~", 14: "^}", 15: "<`{"}
    found, code, before = {}, 0, 5
    for length, chars in lengths.items():
        code <<= length - before
        before = length
        for char in sorted(chars):
            found[length, code] = char
            code += 1
    return found


CODES = _codes()


def _unpacked(data):
    """A text in the Huffman code, or None when it has a rare character. None of the headers read here has one."""
    text, code, length = [], 0, 0
    for byte in data:
        for bit in range(7, -1, -1):
            code, length = code << 1 | byte >> bit & 1, length + 1
            char = CODES.get((length, code))
            if char is not None:
                text.append(char)
                code = length = 0
            elif length > 15:
                return None
    return "".join(text) if length < 8 and code == (1 << length) - 1 else None


class _Block:
    def __init__(self, data):
        self.data, self.at = data, 0

    def number(self, bits):
        full = (1 << bits) - 1
        value = self.byte() & full
        if value < full:
            return value
        shift = 0
        while True:
            byte = self.byte()
            value += (byte & 127) << shift
            shift += 7
            if not byte & 128:
                return value
            if shift > 28:
                raise Failure("the server sent a header that cannot be read")

    def byte(self):
        if self.at >= len(self.data):
            raise Failure("the server sent a header that cannot be read")
        self.at += 1
        return self.data[self.at - 1]

    def text(self):
        packed = self.data[self.at] & 128 if self.at < len(self.data) else 0
        size = self.number(7)
        part = self.data[self.at:self.at + size]
        if len(part) != size:
            raise Failure("the server sent a header that cannot be read")
        self.at += size
        return _unpacked(part) if packed else part.decode("latin-1")


def headers(data):
    """The headers of a block. One whose value cannot be told has the value None."""
    block, found = _Block(data), {}

    def name(index):
        if not 1 <= index <= len(STATIC):
            raise Failure("the server sent a header that cannot be read")
        return STATIC[index - 1]
    while block.at < len(data):
        first = data[block.at]
        if first & 128:
            index = block.number(7)
            key, value = name(index), VALUES.get(index, "")
        elif first & 224 == 32:
            if block.number(5):
                raise Failure("the server sent a header that cannot be read")
            continue
        else:
            index = block.number(6 if first & 64 else 4)
            key = name(index) if index else block.text()
            value = block.text()
        found.setdefault(key, value)
    return found


def _size(value, bits, flags):
    full = (1 << bits) - 1
    if value < full:
        return bytes([flags | value])
    out, value = [flags | full], value - full
    while value >= 128:
        out.append(value & 127 | 128)
        value >>= 7
    return bytes([*out, value])


def _literal(index, value):
    return _size(index, 4, 0) + _size(len(value), 7, 0) + value.encode("ascii")


# ---- connections ----
class _Http2:
    """One connection that carries many questions at once (RFC 9113)."""
    PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

    def __init__(self, client, reader, writer):
        self.client, self.reader, self.writer = client, reader, writer
        self.streams, self.next, self.closing, self.closed = {}, 1, False, False
        # Few questions at once until the server has told how many it takes.
        self.most, self.window, self.each, self.frame, self.told = 10, 65535, 65535, 16384, False
        self.born = self.heard = time.monotonic()
        # No dynamic header table, nothing pushed, and room for the longest answer.
        writer.write(self.PREFACE + self._frame(4, 0, 0, struct.pack("!HIHIHI", 1, 0, 2, 0, 4, 1 << 17))
                     + self._frame(8, 0, 0, struct.pack("!I", 1 << 20)))
        self.task = asyncio.get_running_loop().create_task(self._read())

    @staticmethod
    def _frame(kind, flags, stream, body=b""):
        return struct.pack("!I", len(body))[1:] + bytes([kind, flags]) + struct.pack("!I", stream) + body

    def room(self):
        return not self.closing and len(self.streams) < min(self.most, 100) and self.next < 1 << 30

    async def ask(self, wire):
        if len(wire) > min(self.window, self.each):
            raise _Stale
        number, self.next = self.next, self.next + 2
        answer = asyncio.get_running_loop().create_future()
        stream = self.streams[number] = {"answer": answer, "status": None, "type": None, "body": bytearray()}
        client = self.client
        head = (b"\x83\x87" + _literal(4, client.path) + _literal(1, client.authority) + _literal(19, TYPE)
                + _literal(31, TYPE) + _literal(28, str(len(wire))))
        parts = [self._frame(1, 4, number, head)]
        for at in range(0, len(wire), self.frame):
            parts.append(self._frame(0, at + self.frame >= len(wire), number, wire[at:at + self.frame]))
        self.window -= len(wire)
        self.writer.write(b"".join(parts))
        try:
            return await answer
        finally:
            if self.streams.pop(number, None) and not stream.get("done") and not self.closed:
                # Nobody waits for it any more.
                self.writer.write(self._frame(3, 0, number, struct.pack("!I", 8)))
            if self.closing:
                self.retire()
            self.client.wake()

    def _end(self, number, problem=None):
        stream = self.streams.get(number)
        if not stream or stream["answer"].done():
            return
        stream["done"] = True
        if problem is None:
            problem = _problem(stream["status"], stream["type"], stream["body"])
        if problem:
            stream["answer"].set_exception(problem)
        else:
            stream["answer"].set_result(bytes(stream["body"]))

    async def _read(self):
        problem = _Stale()
        try:
            await self._frames()
        except (OSError, EOFError):
            pass
        except (Failure, struct.error, IndexError) as exc:
            problem = exc if isinstance(exc, Failure) else Failure("the server broke the rules of HTTP/2")
        except asyncio.CancelledError:
            problem = Failure("the connection was closed")
        self.close(problem)

    async def _frames(self):
        pending = None
        while True:
            head = await self.reader.readexactly(9)
            size, kind, flags = int.from_bytes(head[:3], "big"), head[3], head[4]
            number = int.from_bytes(head[5:], "big") & 0x7FFFFFFF
            if size > 16384:
                raise Failure("the server broke the rules of HTTP/2")
            body = await self.reader.readexactly(size)
            if kind < 2:
                self.heard = time.monotonic()
            if pending and (kind != 9 or number != pending[0]):
                raise Failure("the server broke the rules of HTTP/2")
            if kind in (0, 1) and flags & 8:
                if body[0] >= size:
                    raise Failure("the server broke the rules of HTTP/2")
                body = body[1:size - body[0]]
            stream = self.streams.get(number)
            if kind == 0:
                if size:
                    self.writer.write(self._frame(8, 0, 0, struct.pack("!I", size)))
                if stream:
                    stream["body"] += body
                    if len(stream["body"]) > LIMIT:
                        self._end(number, Failure("the server sent an answer that is too long"))
                    elif flags & 1:
                        self._end(number)
            elif kind in (1, 9):
                if kind == 1:
                    pending = [number, flags & 1, body[5:] if flags & 32 else body]
                elif pending:
                    pending[2] += body
                else:
                    raise Failure("the server broke the rules of HTTP/2")
                if len(pending[2]) > LIMIT:
                    raise Failure("the server sent headers that are too long")
                if flags & 4:
                    self._headers(*pending)
                    pending = None
            elif kind == 3:
                # A refused question was not looked at and can be asked again.
                refused = struct.unpack("!I", body)[0] == 7
                self._end(number, _Stale() if refused else Failure("the server gave up the question"))
            elif kind == 4:
                if not flags & 1:
                    self._settings(body)
            elif kind == 5:
                raise Failure("the server broke the rules of HTTP/2")
            elif kind == 6:
                if not flags & 1:
                    self.writer.write(self._frame(6, 1, 0, body))
            elif kind == 7:
                last = struct.unpack("!I", body[:4])[0] & 0x7FFFFFFF
                self.closing = True
                for other in [n for n in self.streams if n > last]:
                    self._end(other, _Stale())
                self.client.wake()
            elif kind == 8:
                step = struct.unpack("!I", body)[0] & 0x7FFFFFFF
                if number == 0:
                    self.window += step
            if self.closing and not self.streams:
                return
            await self.writer.drain()

    def _headers(self, number, last, block):
        # Read in any case, so that a block that cannot be read ends the connection.
        found, stream = headers(bytes(block)), self.streams.get(number)
        if not stream:
            return
        status = found.get(":status")
        if status and not status.startswith("1") and stream["status"] is None:
            stream["status"], stream["type"] = status, found.get("content-type")
        if last:
            self._end(number)

    def _settings(self, body):
        if not self.told:
            self.most, self.told = 100, True
        for at in range(0, len(body) - len(body) % 6, 6):
            key, value = struct.unpack("!HI", body[at:at + 6])
            if key == 3:
                self.most = value
            elif key == 4:
                self.each = value
            elif key == 5:
                self.frame = min(max(value, 16384), LIMIT)
        self.writer.write(self._frame(4, 1, 0))
        self.client.wake()

    def retire(self):
        """Take no more questions, and close after the answers that are still to come."""
        self.closing = True
        if not self.streams:
            self.close()

    def close(self, problem=None):
        if self.closed:
            return
        self.closed = self.closing = True
        for number in list(self.streams):
            self._end(number, problem or Failure("the connection was closed"))
        self.task.cancel()
        self.writer.close()
        self.client.gone(self)


class _Http1:
    """One connection that carries one question after the other."""

    def __init__(self, client, reader, writer):
        self.client, self.reader, self.writer = client, reader, writer
        self.busy = self.closing = self.closed = False
        self.born = self.heard = time.monotonic()

    def room(self):
        if not self.busy and self.reader.at_eof():
            self.close()
        return not self.busy and not self.closing

    async def ask(self, wire):
        self.busy, client = True, self.client
        started = False
        try:
            self.writer.write((f"POST {client.path} HTTP/1.1\r\nHost: {client.authority}\r\nAccept: {TYPE}\r\nContent-Type: {TYPE}\r\n"
                               f"Content-Length: {len(wire)}\r\n\r\n").encode("ascii") + wire)
            await self.writer.drain()
            while True:
                line = await self.reader.readuntil(b"\r\n")
                started = True
                self.heard = time.monotonic()
                match = re.fullmatch(rb"HTTP/1\.([01]) (\d{3})(?: .*)?\r\n", line)
                if not match:
                    raise Failure("the server does not speak HTTP")
                fields = await self._fields()
                if not match[2].startswith(b"1"):
                    break
            keep = match[1] == b"1" and "close" not in fields.get("connection", "").lower()
            body, whole = await self._body(fields)
            problem = _problem(match[2].decode(), fields.get("content-type"), body)
            if keep and whole:
                self.busy = False
            if problem:
                raise problem
            return body
        except (OSError, EOFError) as exc:
            raise Failure("the server ended the connection") if started else _Stale() from exc
        except asyncio.LimitOverrunError:
            raise Failure("the server sent headers that are too long") from None
        finally:
            # An answer that was not read to its end would be taken for the next one.
            if self.busy or self.closing:
                self.close()
            self.client.wake()

    async def _fields(self):
        fields = {}
        for _ in range(100):
            line = await self.reader.readuntil(b"\r\n")
            if line == b"\r\n":
                return fields
            name, colon, value = line.decode("latin-1").partition(":")
            if not colon or name != name.strip():
                raise Failure("the server sent a header that cannot be read")
            fields.setdefault(name.lower(), value.strip())
        raise Failure("the server sent headers that are too long")

    async def _body(self, fields):
        """The body, and whether the connection can carry another question."""
        if "transfer-encoding" in fields:
            if fields["transfer-encoding"].lower() != "chunked" or "content-length" in fields:
                raise Failure("the server sent an answer that cannot be read")
            body = bytearray()
            while True:
                size = (await self.reader.readuntil(b"\r\n")).partition(b";")[0].strip()
                if not re.fullmatch(rb"[0-9a-fA-F]{1,6}", size):
                    raise Failure("the server sent an answer that cannot be read")
                size = int(size, 16)
                if len(body) + size > LIMIT:
                    raise Failure("the server sent an answer that is too long")
                if not size:
                    await self._fields()
                    return bytes(body), True
                body += await self.reader.readexactly(size)
                if await self.reader.readexactly(2) != b"\r\n":
                    raise Failure("the server sent an answer that cannot be read")
        if "content-length" in fields:
            if not re.fullmatch(r"\d{1,9}", fields["content-length"]):
                raise Failure("the server sent an answer that cannot be read")
            size = int(fields["content-length"])
            if size > LIMIT:
                raise Failure("the server sent an answer that is too long")
            return await self.reader.readexactly(size), True
        body = bytearray()
        while part := await self.reader.read(4096):
            body += part
            if len(body) > LIMIT:
                raise Failure("the server sent an answer that is too long")
        return bytes(body), False

    def retire(self):
        self.closing = True
        if not self.busy:
            self.close()

    def close(self, problem=None):
        if not self.closed:
            self.closed = self.closing = True
            self.writer.close()
            self.client.gone(self)


def _problem(status, kind, body):
    if status != "200":
        return Failure(f"the server answered with the HTTP status {status or 'unknown'}")
    if (kind or "").partition(";")[0].strip().lower() != TYPE:
        return Failure("the server sent something other than a DNS message")
    return None if body else Failure("the server sent an empty answer")


# ---- the client ----
class Client:
    """context() gives the TLS context for a new connection and addresses(host) the addresses of the server. Both may wait.
    A VRF is named by its device."""

    def __init__(self, url, *, context, addresses, connections=5, queries=50, timeout=5, device=None):
        self.host, self.port, self.path = endpoint(url)
        name = f"[{self.host}]" if ":" in self.host else self.host
        self.authority = name if self.port == 443 else f"{name}:{self.port}"
        self.context, self.addresses, self.device = context, addresses, device
        self.most, self.timeout = connections, timeout
        self.places = threading.BoundedSemaphore(queries)
        self.lock, self.loop, self.over = threading.Lock(), None, False
        self.open, self.opening, self.single, self.failed, self.changed = [], 0, False, None, None

    # -- called from any thread --
    def ask(self, wire):
        if not self.places.acquire(False):
            raise Failure("too many questions wait for the server")
        try:
            loop = self._started()
            waiting = asyncio.run_coroutine_threadsafe(self._ask(wire), loop)
            try:
                return waiting.result(self.timeout + 1)
            except (TimeoutError, concurrent.futures.CancelledError):
                waiting.cancel()
                raise Failure("the server did not answer in time") from None
        finally:
            self.places.release()

    def _started(self):
        with self.lock:
            if self.over:
                raise Failure("the connection was closed")
            if self.loop is None:
                loop, ready = asyncio.new_event_loop(), threading.Event()
                self.changed = asyncio.Event()

                def run():
                    asyncio.set_event_loop(loop)
                    loop.call_soon(ready.set)
                    try:
                        loop.run_forever()
                    finally:
                        loop.close()
                threading.Thread(target=run, daemon=True).start()
                ready.wait()
                self.loop = loop
            return self.loop

    def close(self):
        with self.lock:
            self.over, loop = True, self.loop
        if loop is not None:
            loop.call_soon_threadsafe(self._leave)

    # -- in the event loop --
    def _leave(self):
        for one in list(self.open):
            one.close()
        for task in asyncio.all_tasks(self.loop):
            task.cancel()
        # One more turn, so that the cancelled tasks end.
        self.loop.call_later(.1, self.loop.stop)

    def wake(self):
        self.changed.set()
        self.changed.clear()

    def gone(self, one):
        if one in self.open:
            self.open.remove(one)
        self.wake()

    async def _ask(self, wire):
        started = sent = time.monotonic()
        one = None
        try:
            async with asyncio.timeout(self.timeout):
                for _ in range(3):
                    one = await self._connection(started)
                    sent = time.monotonic()
                    try:
                        return await one.ask(wire)
                    except _Stale:
                        one.retire()
                raise Failure("the server ends each connection")
        except TimeoutError:
            if one and not one.closed and one.heard <= sent:
                # Silent since the question was sent: the way may be gone, so the next question takes a new one.
                one.close(_Stale())
            raise Failure("the server did not answer in time") from None

    async def _connection(self, started):
        while True:
            now = time.monotonic()
            for one in list(self.open):
                if now - one.born > AGE:
                    one.retire()
            ready = next((one for one in self.open if one.room()), None)
            if ready:
                return ready
            # A server that cannot be reached is not tried again for each question that comes in the same second.
            if self.failed and self.failed[0] >= min(started, now - 1):
                raise self.failed[1]
            # Until it is known that each connection carries one question only, one is enough.
            if len(self.open) + self.opening < self.most and (not self.opening or self.single):
                self.opening += 1
                self.loop.create_task(self._open())
            await self.changed.wait()

    async def _open(self):
        try:
            async with asyncio.timeout(self.timeout):
                self.open.append(await self._connect())
            self.failed = None
        except (OSError, ValueError, EOFError) as exc:
            self.failed = (time.monotonic(), _said(exc))
        finally:
            self.opening -= 1
            self.wake()

    async def _connect(self):
        context = await asyncio.to_thread(self.context)
        context.set_alpn_protocols(["h2", "http/1.1"])
        found = (await asyncio.to_thread(self.addresses, self.host))[:4]
        if not found:
            raise Failure(f"no address is known for {self.host}")
        for left, address in zip(range(len(found), 0, -1), found):
            try:
                async with asyncio.timeout(self.timeout / left if left > 1 else None):
                    return await self._reach(address, context)
            except OSError:
                if left == 1:
                    raise

    async def _reach(self, address, context):
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.setblocking(False)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            for option, value in (("TCP_KEEPIDLE", 15), ("TCP_KEEPINTVL", 5), ("TCP_KEEPCNT", 3)):
                if hasattr(socket, option):
                    sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, option), value)
            if self.device:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.device.encode() + b"\0")
            await self.loop.sock_connect(sock, (address, self.port))
            reader, writer = await asyncio.open_connection(sock=sock, ssl=context, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise
        chosen = writer.get_extra_info("ssl_object").selected_alpn_protocol()
        self.single = chosen != "h2"
        return (_Http1 if self.single else _Http2)(self, reader, writer)


def _said(exc):
    """Why the server cannot be reached, for the log."""
    if isinstance(exc, Failure):
        return exc
    if isinstance(exc, ssl.SSLCertVerificationError):
        return Failure("the certificate of the server is not accepted: " + str(exc.verify_message)[:150])
    if isinstance(exc, ssl.SSLError):
        return Failure("the server and the router found no common way to encrypt")
    if isinstance(exc, TimeoutError):
        return Failure("the server cannot be reached in time")
    if isinstance(exc, OSError):
        return Failure("the server cannot be reached: " + str(exc.strerror or "no connection")[:100])
    return Failure(str(exc)[:200] or "the server cannot be reached")
