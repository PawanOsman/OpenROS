# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Unprivileged TFTP child. Only the bounded upload buffer permits writes."""
import hashlib
import ipaddress as ip
import json
import os
import socket
import struct
import sys
import time


def _request(packet, max_block, payload, netascii, limit=None):
    if not 6 <= len(packet) <= 512 or packet[:2] != (b"\0\1" if limit is None else b"\0\2") or packet[-1]:
        raise ValueError("Expected a transfer request")
    parts = packet[2:-1].split(b"\0")
    if len(parts) < 2 or len(parts) % 2:
        raise ValueError("Invalid mode or option pairs")
    if netascii and parts[1].lower() == b"netascii":
        payload = payload.replace(b"\r", b"\r\0").replace(b"\n", b"\r\n")
    elif parts[1].lower() != b"octet":
        raise ValueError("Unsupported transfer mode")
    size = len(payload)
    options = {}
    block = 512
    timeout = 1
    for name, value in zip(parts[2::2], parts[3::2]):
        name = name.lower()
        if name in options or not name or not value:
            raise ValueError("Invalid option")
        if name == b"blksize":
            if not value.isdigit() or not 8 <= int(value) <= 65464:
                raise ValueError("Invalid block size")
            block = min(int(value), max_block)
            options[name] = str(block).encode()
        elif name == b"tsize":
            if limit is not None:
                if not value.isdigit() or not 0<int(value)<=limit:
                    raise ValueError("Invalid upload size")
                size = int(value)
                options[name] = value
            else:
                if value != b"0":
                    raise ValueError("Invalid transfer size")
                options[name] = str(size).encode()
        elif name == b"timeout":
            if not value.isdigit() or not 1 <= int(value) <= 255:
                raise ValueError("Invalid timeout")
            if int(value) <= 5:
                timeout = int(value)
                options[name] = value
    if size // block >= 65535:
        raise ValueError("Too many blocks")
    ack = b"".join(k + b"\0" + v + b"\0" for k, v in options.items())
    return block, ack, timeout, payload


def _send(peer, packet, number, end, parent, timeout):
    ack = struct.pack("!HH", 4, number)
    for _ in range(3):
        if time.monotonic() >= end or os.getppid() != parent:
            return False
        peer.send(packet)
        until = min(end, time.monotonic() + timeout)
        while time.monotonic() < until:
            peer.settimeout(max(0.001, until - time.monotonic()))
            try:
                answer = peer.recv(516)
            except socket.timeout:
                break
            if answer == ack:
                return True
            if answer.startswith(b"\x00\x05"):
                return False
    return False


def _serve(cfg, client, packet, rule):
    fd = rule["fd"]
    size = os.fstat(fd).st_size
    if not 0 <= size <= 1 << 20:
        return False
    payload = os.pread(fd, size + 1, 0)
    if len(payload) != size:
        return False
    block, ack, timeout, payload = _request(packet, cfg["max-block-size"], payload, cfg["netascii"])
    size = len(payload)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, cfg["interface"].encode())
        peer.bind((cfg["address"], 0))
        peer.connect(client)
        parent = cfg["parent"]
        end = time.monotonic() + 45
        if ack and not _send(peer, b"\0\6" + ack, 0, end, parent, timeout):
            return False
        for number in range(1, size // block + 2):
            offset = (number - 1) * block
            data = payload[offset:offset + block]
            if not _send(peer, struct.pack("!HH", 3, number) + data, number, end, parent, timeout):
                return False
    return True


def _upload(cfg,control,client,packet,index):
    block,options,timeout,_ = _request(packet,cfg["max-block-size"],b"",cfg["netascii"],cfg["limit"])
    params = packet[2:-1].split(b"\0")
    declared = next((int(v) for k,v in zip(params[2::2],params[3::2]) if k.lower()==b"tsize"),None)
    end = time.monotonic()+45
    reply = b"\0\6"+options if options else b"\0\4\0\0"
    data = bytearray()
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as peer:
        peer.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,cfg["interface"].encode())
        peer.bind((cfg["address"],0))
        peer.connect(client)
        for number in range(1,65536):
            expected = struct.pack("!HH",3,number)
            for attempt in range(4):
                if time.monotonic()>=end or os.getppid()!=cfg["parent"]:
                    return False
                peer.send(reply)
                peer.settimeout(timeout)
                try:
                    buf = peer.recv(block+5)
                except socket.timeout:
                    continue
                if buf.startswith(b"\0\5") or len(buf)>block+4:
                    return False
                if buf.startswith(expected):
                    break
            else:
                return False
            data.extend(buf[4:])
            if len(data)>cfg["limit"]:
                peer.send(b"\0\5\0\3Upload too large\0")
                return False
            reply = struct.pack("!HH",4,number)
            if len(buf)==block+4:
                if number==65535:
                    peer.send(b"\0\5\0\3Too many blocks\0")
                    return False
                continue
            if not data or declared is not None and len(data)!=declared:
                return False
            if params[1].lower()==b"netascii":
                data = data.replace(b"\r\n",b"\n").replace(b"\r\0",b"\r")
            if os.pwrite(cfg["stage"],data,0)!=len(data):
                return False
            nonce = os.urandom(8)
            control.settimeout(5)
            expires = time.monotonic()+4
            control.send(struct.pack("!BId8s32s",index,len(data),expires,nonce,hashlib.sha256(data).digest()))
            while time.monotonic()<expires+1:
                control.settimeout(max(0.01,expires+1-time.monotonic()))
                answer = control.recv(64)
                if answer[:8]==nonce:
                    break
            else:
                return False
            if answer!=nonce+b"\x01":
                peer.send(b"\0\5\0\3Upload rejected\0")
                return False
            peer.send(reply)
            # A lost final ACK must not cause a second inbox write.
            try:
                if peer.recv(block+5)==buf:
                    peer.send(reply)
            except socket.timeout:
                pass
            return True
    return False


def run(cfg):
    if not os.getuid() or not os.getgid() or os.getgroups():
        raise SystemExit("TFTP requires an unprivileged process")
    rules = [(r, [ip.IPv4Network(prefix) for prefix in r["sources"]]) for r in cfg["rules"]]
    last = 0
    with socket.socket(fileno=cfg["socket"]) as listener, socket.socket(fileno=cfg["control"]) as control:
        listener.settimeout(1)
        while os.getppid() == cfg["parent"]:
            try:
                packet, client = listener.recvfrom(513)
            except socket.timeout:
                continue
            if not client[1] or client[0] in cfg["reserved"] or packet[:2] not in (b"\0\1",b"\0\2"):
                continue
            host = ip.IPv4Address(client[0])
            filename = packet[2:].partition(b"\0")[0]
            for index, (rule, allowed) in enumerate(rules):
                if filename != rule["request"].encode() or not any(host in net for net in allowed):
                    continue
                # First match wins. Denied and unmapped requests get no reply.
                if time.monotonic() - last < 0.1:
                    break
                last = time.monotonic()
                event = 32
                writing = packet[:2]==b"\0\2"
                if (rule["write"] if writing else rule["fd"]>=0):
                    event = 64
                    try:
                        if (_upload(cfg,control,client,packet,index) if writing else _serve(cfg,client,packet,rule)):
                            event = 0
                    except (ValueError, OSError):
                        pass
                os.write(1, bytes([index | event]))
                break


if __name__ == "__main__":
    if sys.argv[1:] != ["--listener"]:
        raise SystemExit("Expected --listener")
    run(json.loads(sys.stdin.buffer.read(131073)))
