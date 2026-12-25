# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Probes behind the running commands of the Tools menu: echo, ARP, neighbor discovery, trace, scan and CPU use.

The probes use sockets and /proc directly. Only the routing table is read with another program."""
from concurrent.futures import ThreadPoolExecutor
import errno
import ipaddress
import itertools
import json
import os
from pathlib import Path
import re
import select
import socket
import statistics
import struct
import subprocess
import time

DEVICE = re.compile(r"[A-Za-z0-9_][\w.:@-]{0,14}")
UNREACHABLE = {0: "net unreachable", 1: "host unreachable", 2: "protocol unreachable", 3: "port unreachable",
               4: "fragmentation needed", 9: "net prohibited", 10: "host prohibited", 13: "packet rejected"}
UNREACHABLE6 = {0: "no route", 1: "packet rejected", 2: "beyond scope", 3: "address unreachable", 4: "port unreachable"}
REFUSED = {errno.EMSGSIZE: "packet too large and cannot be fragmented", errno.ENETUNREACH: "no route to host", errno.EHOSTUNREACH: "no route to host",
           errno.EPERM: "blocked by firewall", errno.EACCES: "packet rejected"}
IP_MTU_DISCOVER, IPV6_MTU_DISCOVER, DO_NOT_FRAGMENT = 10, 23, 2
BROADCAST = b"\xff" * 6


def device(name):
    """(name, number) of a network interface that exists. That of a PPP user may have the name that the listing shows."""
    from openros_ppp_names import device as behind
    name = behind(name) if isinstance(name, str) else name
    if not isinstance(name, str) or not DEVICE.fullmatch(name):
        raise ValueError("Choose an existing interface")
    try:
        return name, socket.if_nametoindex(name)
    except OSError:
        raise ValueError(f"There is no interface {name}") from None


def target(value, names=False):
    """(address, device or "") of what a client typed: 192.0.2.1, 2001:db8::1%ether1, 192.0.2.1@vrf or a host name."""
    host, _, table = value.strip().partition("@")
    host, _, link = host.partition("%")
    link = table if table not in ("", "main") else link
    if link:
        device(link)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        if address.is_unspecified:
            raise ValueError("Enter an address")
        return address, link
    if not names or len(host) > 253 or not re.fullmatch(r"(?:[A-Za-z0-9_][\w-]{0,62}\.)*[A-Za-z0-9_][\w-]{0,62}\.?", host):
        raise ValueError("Enter a valid address")
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        raise ValueError(f"The name {host} could not be resolved") from None
    return ipaddress.ip_address(found[0][4][0].partition("%")[0]), link


def _ip(*words):
    done = subprocess.run(["ip", "-j", *words], capture_output=True, text=True, timeout=5)
    try:
        return json.loads(done.stdout or "[]")
    except ValueError:
        return []


def route(address, link=""):
    """The interface the kernel uses towards an address."""
    found = _ip(f"-{address.version}", "route", "get", str(address), *(["oif", link] if link else []))
    if not found or "dev" not in found[0]:
        raise ValueError(f"There is no route to {address}")
    return found[0]["dev"]


def addresses(link=None):
    """The IPv4 addresses of an interface, or of all, with their networks."""
    return [ipaddress.IPv4Interface(f"{item['local']}/{item['prefixlen']}")
            for row in _ip("-4", "address", "show", *(("dev", link) if link else ())) for item in row.get("addr_info", ()) if "local" in item]


def hardware(link):
    """The MAC address of an Ethernet interface."""
    folder = Path("/sys/class/net", link)
    try:
        if (folder / "type").read_text().strip() == "1":
            return bytes.fromhex((folder / "address").read_text().strip().replace(":", ""))
    except (OSError, ValueError):
        pass
    raise ValueError(f"{link} is not an Ethernet interface")


def refusal(exc):
    return REFUSED.get(exc.errno) or os.strerror(exc.errno or errno.EIO).lower()


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    return ~(total + (total >> 16)) & 0xFFFF


# ---- echo requests ----
class Echo:
    """ICMP echo requests to one address, or UDP probes to one of its ports."""

    def __init__(self, address, link="", source="", *, ttl=0, dscp=0, whole=False, port=0):
        self.address, self.port, self.six = address, port, address.version == 6
        self.ident = int.from_bytes(os.urandom(2), "big") | 1
        self.scope = device(link)[1] if link else 0
        family = socket.AF_INET6 if self.six else socket.AF_INET
        self.listen = socket.socket(family, socket.SOCK_RAW, socket.IPPROTO_ICMPV6 if self.six else socket.IPPROTO_ICMP)
        self.sock = socket.socket(family, socket.SOCK_RAW, socket.IPPROTO_UDP) if port else self.listen
        try:
            self._prepare(link, source, ttl, dscp, whole)
        except OSError as exc:
            self.close()
            if exc.errno == errno.EADDRNOTAVAIL:
                raise ValueError(f"{source} is not an address of this router") from None
            raise ValueError("The probe could not be prepared: " + refusal(exc)) from None
        except ValueError:
            self.close()
            raise

    def _prepare(self, link, source, ttl, dscp, whole):
        self.listen.setblocking(False)
        for sock in {self.sock, self.listen}:
            if link:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, link.encode() + b"\0")
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        level = socket.IPPROTO_IPV6 if self.six else socket.IPPROTO_IP
        if self.six:
            self.listen.setsockopt(level, socket.IPV6_RECVHOPLIMIT, 1)
            if self.port:
                self.sock.setsockopt(level, socket.IPV6_CHECKSUM, 6)
        else:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self.sock.setsockopt(level, IPV6_MTU_DISCOVER if self.six else IP_MTU_DISCOVER, DO_NOT_FRAGMENT if whole else 0)
        if dscp:
            self.sock.setsockopt(level, socket.IPV6_TCLASS if self.six else socket.IP_TOS, dscp << 2)
        if ttl:
            self.hops(ttl)
        if source:
            if ipaddress.ip_address(source).version != self.address.version:
                raise ValueError("The source address belongs to the other address family")
            self.sock.bind((source, 0))

    def hops(self, ttl):
        level, options = ((socket.IPPROTO_IPV6, (socket.IPV6_UNICAST_HOPS, socket.IPV6_MULTICAST_HOPS)) if self.six
                          else (socket.IPPROTO_IP, (socket.IP_TTL, socket.IP_MULTICAST_TTL)))
        for option in options:
            self.sock.setsockopt(level, option, ttl)

    def close(self):
        self.listen.close()
        self.sock.close()

    def send(self, seq, size, address=None):
        """Send one probe of size bytes, IP header included. Returns "" or why it could not leave."""
        body = bytes(max(0, size - (48 if self.six else 28)))
        if self.port:
            # The number of the probe is its source port, which every error message quotes.
            packet = struct.pack("!HHHH", 0x8000 | seq & 0x7FFF, self.port, 8 + len(body), 0) + body
        else:
            head = struct.pack("!BBHHH", 128 if self.six else 8, 0, 0, self.ident, seq & 0xFFFF)
            # The kernel fills in the checksum of ICMPv6 only.
            packet = head + body if self.six else head[:2] + struct.pack("!H", checksum(head + body)) + head[4:] + body
        host = str(address or self.address)
        try:
            self.sock.sendto(packet, (host, 0, 0, self.scope) if self.six else (host, 0))
            return ""
        except OSError as exc:
            return refusal(exc)

    def receive(self, timeout):
        """Yield (number, sender, size, ttl, status) of the answers that arrive within timeout seconds.

        status is "" for an echo reply, or for a UDP probe that reached its target."""
        end = time.monotonic() + timeout
        while select.select([self.listen], [], [], max(0, end - time.monotonic()))[0]:
            try:
                data, extra, _, sender = self.listen.recvmsg(65535, 64)
                found = self._read(data, extra, ipaddress.ip_address(sender[0].partition("%")[0]))
            except (OSError, IndexError, struct.error):
                continue
            if found:
                yield found

    def _read(self, data, extra, host):
        if self.six:
            ttl = next((struct.unpack("i", value)[0] for level, kind, value in extra
                        if (level, kind) == (socket.IPPROTO_IPV6, socket.IPV6_HOPLIMIT)), 0)
            size, body, reply = len(data) + 40, data, 129
            status = {1: UNREACHABLE6.get(data[1], "unreachable"), 2: "packet too large", 3: "TTL exceeded"}.get(data[0])
        else:
            size, ttl, body, reply = len(data), data[8], data[(data[0] & 15) * 4:], 0
            status = {3: UNREACHABLE.get(body[1], "unreachable"), 11: "TTL exceeded"}.get(body[0])
        if body[0] == reply and not self.port:
            ident, seq = struct.unpack_from("!HH", body, 4)
            return (seq, host, size, ttl, "") if ident == self.ident else None
        if status is None:
            return None
        inner = body[8:]
        carried, quoted, at = (inner[6], inner[24:40], 40) if self.six else (inner[9], inner[16:20], (inner[0] & 15) * 4)
        if quoted != self.address.packed:
            return None
        if self.port:
            first, second = struct.unpack_from("!HH", inner, at)
            if carried != 17 or second != self.port or not first & 0x8000:
                return None
            return first & 0x7FFF, host, size, ttl, "" if host == self.address and status == "port unreachable" else status
        ident, seq = struct.unpack_from("!HH", inner, at + 4)
        return (seq, host, size, ttl, status) if carried in (1, 58) and ident == self.ident else None


# ---- requests on the local link ----
class Arp:
    """ARP requests on one Ethernet interface."""

    def __init__(self, link):
        self.link, self.mac, self.networks = device(link)[0], hardware(link), addresses(link)
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
        self.sock.bind((link, 0x0806))
        self.sock.setblocking(False)

    def close(self):
        self.sock.close()

    def near(self, address):
        return [item.ip for item in self.networks if address in item.network]

    def ask(self, address):
        own = (self.near(address) or [item.ip for item in self.networks] or [ipaddress.IPv4Address(0)])[0]
        packet = (BROADCAST + self.mac + struct.pack("!HHHBBH", 0x0806, 1, 0x0800, 6, 4, 1) + self.mac + own.packed
                  + bytes(6) + address.packed)
        try:
            self.sock.send(packet.ljust(60, b"\0"))
            return ""
        except OSError as exc:
            return refusal(exc)

    def receive(self, timeout):
        """Yield (address, MAC address) of the hosts that answer within timeout seconds."""
        end = time.monotonic() + timeout
        while select.select([self.sock], [], [], max(0, end - time.monotonic()))[0]:
            try:
                data = self.sock.recv(128)
            except OSError:
                continue
            if len(data) >= 42 and data[12:22] == b"\x08\x06\x00\x01\x08\x00\x06\x04\x00\x02":
                yield ipaddress.IPv4Address(data[28:32]), data[22:28].hex(":").upper()


class Neighbor:
    """IPv6 neighbor solicitations on one Ethernet interface."""

    def __init__(self, link):
        self.index, self.mac = device(link)[1], hardware(link)
        self.sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, link.encode() + b"\0")
        self.sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        self.sock.setblocking(False)

    def close(self):
        self.sock.close()

    def ask(self, address):
        # Hosts listen on a group made of the last three bytes of their address.
        group = ipaddress.IPv6Address(int(ipaddress.IPv6Address("ff02::1:ff00:0")) | int(address) & 0xFFFFFF)
        packet = struct.pack("!BBHI", 135, 0, 0, 0) + address.packed + b"\x01\x01" + self.mac
        try:
            self.sock.sendto(packet, (str(group), 0, 0, self.index))
            return ""
        except OSError as exc:
            return refusal(exc)

    def receive(self, timeout):
        end = time.monotonic() + timeout
        while select.select([self.sock], [], [], max(0, end - time.monotonic()))[0]:
            try:
                data = self.sock.recv(2048)
            except OSError:
                continue
            if len(data) >= 24 and data[0] == 136:
                yield ipaddress.IPv6Address(data[8:24]), data[26:32].hex(":").upper() if data[24:26] == b"\x02\x01" else ""


# ---- traceroute ----
class Hop:
    def __init__(self):
        self.hosts, self.sent, self.times, self.last, self.status = [], 0, [], None, ""
        self.waiting, self.next, self.history = {}, 0.0, []

    def answered(self, elapsed, host, status):
        self.last, self.status = elapsed, "" if status == "TTL exceeded" else status
        self.times.append(elapsed)
        self.history.append(elapsed)
        if host not in self.hosts:
            self.hosts.append(host)

    def missed(self, status=""):
        self.last, self.status = "timeout", status
        self.history.append(None)

    def spread(self):
        """Average, best, worst and standard deviation in milliseconds."""
        ms = [value * 1000 for value in self.times[-1000:]]
        return {"avg": statistics.fmean(ms), "best": min(ms), "worst": max(ms), "deviation": statistics.pstdev(ms)} if ms else {}


def trace(address, stopped, link="", source="", *, port=0, size=56, timeout=1.0, count=0, limit=30, dscp=0):
    """Trace the path to an address. Yields the list of hops after every change, until stopped or count is reached."""
    echo, hops, numbers, end = Echo(address, link, source, dscp=dscp, port=port), [Hop()], itertools.count(1), None
    try:
        while not stopped.is_set():
            now, changed = time.monotonic(), False
            for ttl, hop in enumerate(hops[:end], 1):
                for seq in [seq for seq, sent in hop.waiting.items() if now - sent > timeout]:
                    del hop.waiting[seq]
                    hop.missed()
                    changed = True
                if hop.waiting or now < hop.next or count and hop.sent >= count:
                    continue
                seq = next(numbers) & 0x7FFF
                echo.hops(ttl)
                hop.sent, hop.next, changed = hop.sent + 1, now + 1, True
                refused = echo.send(seq, size)
                if refused:
                    hop.missed(refused)
                else:
                    hop.waiting[seq] = time.monotonic()
            for seq, host, _, _, status in echo.receive(0.05):
                for ttl, hop in enumerate(hops, 1):
                    if seq in hop.waiting:
                        hop.answered(time.monotonic() - hop.waiting.pop(seq), host, status)
                        changed = True
                        if host == address or status not in ("", "TTL exceeded"):
                            end = min(end or ttl, ttl)
            if not end and hops[-1].history and len(hops) < limit:
                hops.append(Hop())
                changed = True
            if changed:
                yield hops[:end]
            if count and (end or len(hops) >= limit) and all(hop.sent >= count and not hop.waiting for hop in hops[:end]):
                return
    finally:
        echo.close()


# ---- scan of a network ----
NETBIOS = b"OR\0\0\0\1\0\0\0\0\0\0\x20CK" + b"A" * 30 + b"\0\0\x21\0\1"
SYSNAME = bytes((0x06, 8, 0x2B, 6, 1, 2, 1, 1, 5, 0))


def sysname_request():
    """An SNMP version 1 question for the system name, in the community "public"."""
    def part(kind, *body):
        body = b"".join(body)
        return bytes((kind, len(body))) + body
    names = part(0x30, part(0x30, SYSNAME, part(0x05)))
    question = part(0xA0, part(0x02, b"OROS"), part(0x02, b"\0"), part(0x02, b"\0"), names)
    return part(0x30, part(0x02, b"\0"), part(0x04, b"public"), question)


def sysname_reply(data):
    """The name in an SNMP answer, or "". It is the text that follows the name of the variable."""
    at = data.rfind(SYSNAME) + len(SYSNAME)
    if at < len(SYSNAME) or len(data) < at + 2 or data[at] != 0x04 or data[at + 1] > 127:
        return ""
    return printable(data[at + 2:at + 2 + data[at + 1]])


def netbios_reply(data):
    """The workstation name in a node status answer, or ""."""
    if len(data) < 57 or data[:2] != NETBIOS[:2]:
        return ""
    for at in range(57, min(len(data) - 17, 57 + 18 * data[56]), 18):
        if data[at + 15] == 0 and not data[at + 16] & 0x80:
            return printable(data[at:at + 15].rstrip(b" \0"))
    return ""


def printable(raw):
    return "".join(c for c in raw.decode("utf-8", "replace") if c.isprintable())[:63]


def reverse(address):
    try:
        return printable(socket.gethostbyaddr(str(address))[0].encode())
    except OSError:
        return ""


class Scan:
    """Look for hosts between two IPv4 addresses, by ARP on a network of the interface and by echo requests elsewhere."""

    def __init__(self, link, first, last):
        if not 0 <= int(last) - int(first) < 65536:
            raise ValueError("Scan at most 65536 addresses at a time")
        self.first, self.last, self.found, self.asked, self.jobs = int(first), int(last), {}, {}, {}
        self.arp = Arp(link)
        self.echo = Echo(first, link)
        self.query = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.query.setblocking(False)
        self.query.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, link.encode() + b"\0")
        self.pool, self.request = ThreadPoolExecutor(4), sysname_request()
        # Nothing answers this router for an address of its own.
        self.own = {item.ip for item in addresses()}

    def close(self):
        self.pool.shutdown(wait=False, cancel_futures=True)
        for sock in (self.arp, self.echo, self.query):
            sock.close()

    def run(self, stopped):
        """Yield {address: row} about ten times a second, sweeping the range over and over until stopped."""
        while not stopped.is_set():
            for number in range(self.first, self.last + 1):
                address = ipaddress.IPv4Address(number)
                self.asked[address] = time.monotonic()
                if address in self.own:
                    self.heard(address, "")
                if self.arp.near(address):
                    self.arp.ask(address)
                else:
                    self.echo.send(number & 0xFFFF, 56, address)
                if (number - self.first) % 16 == 15:
                    self.collect()
                    yield self.found
                    if stopped.is_set():
                        return
            for _ in range(25):
                self.collect()
                yield self.found
                if stopped.is_set():
                    return

    def collect(self):
        for address, mac in self.arp.receive(0.05):
            self.heard(address, mac)
        for _, address, _, _, status in self.echo.receive(0.02):
            if not status:
                self.heard(address, "")
        for address, job in list(self.jobs.items()):
            if job.done():
                del self.jobs[address]
                self.found[address]["dns"] = (name := job.result()) and name + "."
        while True:
            try:
                data, sender = self.query.recvfrom(2048)
            except BlockingIOError:
                return
            except OSError:
                # A host without the service answers "port unreachable".
                continue
            row = self.found.get(ipaddress.IPv4Address(sender[0]))
            if row is not None:
                row.update({"snmp": sysname_reply(data)} if sender[1] == 161 else {"netbios": netbios_reply(data)})

    def heard(self, address, mac):
        if address not in self.asked:
            return
        new = address not in self.found
        row = self.found.setdefault(address, {"address": str(address)})
        row["time"] = 0 if address in self.own else max(0, round((time.monotonic() - self.asked[address]) * 1000))
        if mac:
            row["mac-address"] = mac
        if new:
            self.jobs[address] = self.pool.submit(reverse, address)
            for port, packet in ((161, self.request), (137, NETBIOS)):
                try:
                    self.query.sendto(packet, (str(address), port))
                except OSError:
                    pass


# ---- CPU use ----
GROUPS = {"openros": "management", "python": "management", "ksoftirqd": "networking", "napi/": "networking",
          "kworker": "kernel", "rcu": "kernel", "migration": "kernel", "cpuhp": "kernel", "kswapd": "kernel", "jbd2": "disk",
          "dhc": "dhcp", "dnsmasq": "dns", "unbound": "dns", "sshd": "ssh", "charon": "ipsec", "pppd": "ppp",
          "hostapd": "wireless", "wpa_": "wireless"}


def group(name):
    """The class a program is counted in, or its own name."""
    return next((title for prefix, title in GROUPS.items() if name.startswith(prefix)), name)


def threads():
    """{thread: (class, CPU time, processor)} of everything that runs."""
    result = {}
    for folder in Path("/proc").glob("[0-9]*/task/[0-9]*"):
        try:
            name = (folder.parent.parent / "comm").read_text().strip()
            fields = (folder / "stat").read_text().rpartition(")")[2].split()
            result[folder.name] = group(name), int(fields[11]) + int(fields[12]), int(fields[36])
        except (OSError, ValueError, IndexError):
            continue
    return result


def processors():
    """{processor: (all, idle, interrupt) time}."""
    result = {}
    for line in Path("/proc/stat").read_text().splitlines():
        if re.match(r"cpu\d", line):
            name, *ticks = line.split()
            ticks = [int(value) for value in ticks[:8]]
            result[int(name[3:])] = sum(ticks), ticks[3] + ticks[4], ticks[5] + ticks[6]
    return result


class Profile:
    """CPU use by program, measured between two calls of sample()."""

    def __init__(self):
        self.threads, self.cpus = threads(), processors()

    def sample(self):
        """{processor: {class: percent}}. Every processor adds up to 100."""
        before, self.threads = self.threads, threads()
        earlier, self.cpus = self.cpus, processors()
        result, spans = {}, {}
        for cpu, now in self.cpus.items():
            total, idle, interrupts = (a - b for a, b in zip(now, earlier.get(cpu, now)))
            spans[cpu] = max(1, total)
            result[cpu] = {"idle": 100 * idle / spans[cpu], **({"interrupts": 100 * interrupts / spans[cpu]} if interrupts else {})}
        for thread, (name, ticks, cpu) in self.threads.items():
            spent = ticks - before.get(thread, (name, ticks, cpu))[1]
            if spent > 0 and cpu in result:
                result[cpu][name] = result[cpu].get(name, 0) + 100 * spent / spans[cpu]
        for names in result.values():
            known = sum(names.values())
            if known > 100:
                # Counters of threads and processors are not read at the same moment.
                names.update({name: value * 100 / known for name, value in names.items()})
            elif known < 99.95:
                names["unclassified"] = 100 - known
        return result
