# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Dedicated IPv4 VPLS sessions. No access to the global BGP table."""
import asyncio
import socket
import time

import openros_mpls_vpls_wire as wire


class Session:
    def __init__(self, peer, changed):
        self.peer, self.changed = peer, changed
        self.received, self.sent = {}, {}
        self.state, self.remote_id, self.established = "Idle", "", 0
        self.hold = 0
        self.four_octet = False
        self.negotiated = set()
        self.refused = set()
        self.rib_complete = self.sent_end = self.replay = False
        self.refreshes = 0
        self.epoch = 0
        self.writer = None
        self.task = asyncio.create_task(self._run())

    def snapshot(self):
        detail = {"state": self.state, "remote-id": self.remote_id,
                  "prefix-count": len(self.received), "advertised": len(self.sent),
                  "rib-complete": self.rib_complete, "end-sent": self.sent_end, "session-generation": self.epoch,
                  "route-refresh": wire.REFRESH in self.negotiated, "refresh-requests": self.refreshes,
                  "refused-routes": len(self.refused), "_refused-sites": sorted({site for _, site, _ in self.refused}),
                  "negotiated-hold": self.hold, "uptime": int(time.monotonic() - self.established)
                  if self.established else 0}
        return self.received.copy(), set(self.sent), detail

    def publish(self, services):
        if not self.established:
            return
        # Only local service rows ever reach this export path. A remote
        # announcement is never used to construct or propagate a route.
        desired = {wire.nlri(s, ce): wire.advertise(s, self.peer, self.four_octet, ce)
                   for s in services if wire.permitted(self.peer, s)
                   for ce in ((True, False) if s.get("ce-id") else (False,))}
        if self.sent == desired and self.sent_end and not self.replay:
            return
        if self.writer.is_closing() or self.writer.transport.get_write_buffer_size() > 32768:
            self.writer.close()
            return
        for prefix in self.sent.keys() - desired.keys():
            self.writer.write(wire.withdraw(prefix))
        for prefix, payload in desired.items():
            if self.replay or self.sent.get(prefix) != payload:
                self.writer.write(payload)
        if not self.sent_end:
            # Empty MP_UNREACH_NLRI for our one AFI/SAFI. A partner can now
            # distinguish an empty initial export from a partially received one.
            self.writer.write(wire.withdraw(b""))
            self.sent_end = True
        self.replay = False
        self.sent = desired
        self.changed.set()

    async def stop(self):
        if self.writer and self.established:
            try:
                self.publish([])
                self.writer.write(wire.message(wire.NOTIFICATION, b"\x06\x02"))
                await asyncio.wait_for(self.writer.drain(), 1)
            except (OSError, asyncio.TimeoutError):
                pass
        self.task.cancel()
        await asyncio.gather(self.task, return_exceptions=True)

    async def _connect(self):
        cfg = self.peer
        source, remote = cfg["local-address"], cfg["remote-address"]
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setblocking(False)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, cfg["interface"].encode() + b"\0")
            if wire.external(cfg):
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
            if cfg["passive"]:
                self.state = "Listen"
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((source, 179))
                sock.listen(4)
                while True:
                    accepted, addr = await loop.sock_accept(sock)
                    if addr[0] == remote:
                        sock.close()
                        sock = accepted
                        if wire.external(cfg):
                            sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
                        break
                    accepted.close()
                    await asyncio.sleep(0.05)
            else:
                self.state = "Connect"
                sock.bind((source, 0))
                await asyncio.wait_for(loop.sock_connect(sock, (remote, 179)), 8)
            reader, self.writer = await asyncio.open_connection(sock=sock, limit=16384)
            sock = None  # Owned by StreamWriter.
            return reader
        finally:
            if sock:
                sock.close()

    async def _send(self, frame):
        self.writer.write(frame)
        await asyncio.wait_for(self.writer.drain(), 3)

    async def _message(self, reader):
        kind, size = wire.header(await reader.readexactly(19))
        body = await reader.readexactly(size)
        if kind == wire.NOTIFICATION:
            raise ConnectionError
        return kind, body

    async def _speak(self, reader):
        self.state = "OpenSent"
        await self._send(wire.hello(self.peer))
        kind, body = await asyncio.wait_for(self._message(reader), 15)
        if kind != wire.OPEN:
            raise wire.ProtocolError(5)
        self.hold, self.remote_id, self.four_octet = wire.accept(self.peer, body, self.negotiated)
        self.state = "OpenConfirm"
        keepalive = wire.message(wire.KEEPALIVE)
        await self._send(keepalive)
        kind, _ = await asyncio.wait_for(self._message(reader), self.hold)
        if kind != wire.KEEPALIVE:
            raise wire.ProtocolError(5)
        self.state = "Established"
        self.epoch += 1
        self.established = received = sent = time.monotonic()
        self.changed.set()
        pending = asyncio.create_task(self._message(reader))
        burst = 0
        since = received
        try:
            while True:
                now = time.monotonic()
                if now - received >= self.hold:
                    raise wire.ProtocolError(4)
                if now - sent >= self.hold / 3:
                    await self._send(keepalive)
                    sent = time.monotonic()
                wait = min(received + self.hold, sent + self.hold / 3) - now
                ready, _ = await asyncio.wait([pending], timeout=max(0, wait))
                if not ready:
                    continue
                kind, payload = pending.result()
                now = time.monotonic()
                if kind in (wire.UPDATE, wire.KEEPALIVE):
                    received = now
                if now - since >= 1:
                    since, burst = now, 0
                burst += 1
                if burst > 256:
                    raise wire.ProtocolError(6, 8)
                if kind == wire.UPDATE:
                    removed, added = wire.update(payload, self.peer, self.four_octet, refused=self.refused)
                    if wire.end_of_rib(payload):
                        self.rib_complete = True
                    for key in removed:
                        self.received.pop(key, None)
                    self.received.update(added)
                    if len(self.received) + len(self.refused) > 128:
                        raise wire.ProtocolError(6, 1)
                    self.changed.set()
                elif kind == wire.REFRESH:
                    # RFC 2918 ignores the reserved byte and unadvertised
                    # families. Recompute export policy before replaying it.
                    if payload[:2] + payload[3:] == wire.FAMILY:
                        self.refreshes += 1
                        self.replay = True
                        self.changed.set()
                elif kind != wire.KEEPALIVE:
                    raise wire.ProtocolError(5)
                pending = asyncio.create_task(self._message(reader))
        finally:
            pending.cancel()
            await asyncio.gather(pending, return_exceptions=True)

    async def _run(self):
        while True:
            try:
                await self._speak(await self._connect())
            except wire.ProtocolError as error:
                self.state = str(error)
                if self.writer:
                    payload = bytes((error.code, error.subcode))
                    if error.code == 2 and error.subcode == 1:
                        payload += b"\x00\x04"
                    if error.code == 2 and error.subcode == 7:
                        payload += b"\x01\x04" + wire.CAPABILITY
                    self.writer.write(wire.message(wire.NOTIFICATION, payload))
            except (OSError, EOFError, asyncio.TimeoutError):
                self.state = "Transport unavailable or session closed"
            finally:
                self.received, self.sent = {}, {}
                self.remote_id, self.hold, self.established = "", 0, 0
                self.negotiated.clear()
                self.refused.clear()
                self.rib_complete = self.sent_end = self.replay = False
                self.refreshes = 0
                if self.writer:
                    self.writer.close()
                    self.writer = None
                self.changed.set()
            await asyncio.sleep(5)
