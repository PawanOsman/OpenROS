# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Loopback-only forwarding cache for the managed dnsmasq instance.

It answers from the static records of the router first, then from the cache, and asks a server last.
"""
from collections import Counter, OrderedDict
import functools
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import select
import selectors
import socket
import ssl
import struct
import subprocess
import sys
import syslog
import threading
import time

import openros_dns_lists as names
import openros_dns_static as records
import openros_doh
import openros_ipsec_dns as ipsec_dns
import openros_ppp_dns as ppp_dns
import openros_rdnss as rdnss
import openros_provider as provider
import openros_storage as storage

ENDPOINT = ("127.0.0.1", 955)
# For the dnsmasq that serves the clients in a VRF. It cannot reach the loopback address, so it asks at its own address.
GATE = 956
SOCKET = "/run/openros-dns-cache.sock"
PLAN = Path("/run/openros-dns-plan")
PEERS = Path("/run/openros-peer-dns.conf")
HOSTS = Path("/etc/hosts")
# What an answer in the cache takes besides its own bytes.
ENTRY = 900
# The most that is asked of a server in one datagram. Larger ones are cut into pieces that can be lost or forged.
UPSTREAM = 1232
ROWS = 8192
MAX_CONTROL = 4 << 20


def _exact(conn, n):
    data = bytearray()
    while len(data) < n:
        buf = conn.recv(n - len(data))
        if not buf:
            raise ValueError("Short DNS message")
        data.extend(buf)
    return bytes(data)


def _get(conn):
    n = int.from_bytes(_exact(conn, 4), "big")
    if not 0 < n <= MAX_CONTROL:
        raise ValueError("Unexpected DNS control frame size")
    return json.loads(_exact(conn, n))


def _put(conn, value):
    data = json.dumps(value, separators=(",", ":")).encode()
    if len(data) > MAX_CONTROL:
        raise ValueError("DNS control response too large")
    conn.sendall(struct.pack("!I", len(data)) + data)


def control(action, **params):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(2)
        client.connect(SOCKET)
        _put(client, {"action": action, **params})
        reply = _get(client)
        if "error" in reply:
            raise ValueError("Managed DNS cache command failed")
        return reply


def used():
    """KiB of the cache that are in use."""
    try:
        return (control("used")["used"] + 1023) // 1024
    except (OSError, ValueError, KeyError):
        return 0


def configure(plan):
    try:
        old = json.loads(storage._read(PLAN))
    except FileNotFoundError:
        old = None
    if plan != old:
        storage._write(PLAN, json.dumps(plan).encode())
    try:
        provider.worker(__file__, "dns-cache")
        for _ in range(160):
            try:
                # A worker that has to listen elsewhere makes room for a new one.
                if not control("configure", plan=plan).get("restart"):
                    return old
            except (ConnectionRefusedError, FileNotFoundError, ConnectionResetError):
                pass
            time.sleep(.025)
        raise ValueError("The managed DNS cache could not start")
    except Exception:
        if old is not None:
            storage._write(PLAN, json.dumps(old).encode())
            try:
                control("configure", plan=old)
            except (OSError, ValueError):
                pass
        else:
            PLAN.unlink(missing_ok=True)
        raise


def _unicast(value, *, learned=False):
    addr = ipaddress.ip_address(value)
    if (addr.is_loopback or addr.is_unspecified or addr.is_multicast
            or getattr(addr, "ipv4_mapped", None)
            or "%" in value and not (learned and addr.is_link_local and value.rsplit("%", 1)[1].isdigit())):
        raise ValueError("Invalid DNS server address")
    return str(addr)


def _bound(sock, device):
    """A socket that works in a VRF, which its device names."""
    if device:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode() + b"\0")
    return sock


def _destination(value, device=None):
    addr = _unicast(value, learned=True)
    # Resolve the kernel's source address without sending a packet. A nameserver
    # pointing back at our listener would otherwise exhaust the query workers.
    family = socket.AF_INET6 if ":" in addr else socket.AF_INET
    host, _, zone = addr.partition("%")
    target = (host, 53, 0, int(zone or 0)) if family == socket.AF_INET6 else (host, 53)
    with socket.socket(family, socket.SOCK_DGRAM) as probe:
        _bound(probe, device).connect(target)
        if probe.getsockname()[0] == host:
            raise ValueError("An upstream server must not point back to this router")
    return addr


def _vpn_servers():
    try:
        values = Path("/run/openros-ovpn-dns.conf").read_text(encoding="ascii").split()
        # The transient TUN/TAP disappears on process exit. Check its kernel
        # index, so a stale publication cannot outlive a crashed session.
        if (3 <= len(values) <= 6
                and socket.if_nametoindex(values[0]) == int(values[1])):
            return tuple(_unicast(addr) for addr in values[2:])
    except (OSError, ValueError):
        pass
    return ()


def _servers(plan):
    if only := ipsec_dns.learned()[0]:
        return tuple(_unicast(addr) for addr in only)
    try:
        addresses = Path("/run/openros-lte-dns.conf").read_text().split()
        mobile = tuple(_unicast(addr) for addr in addresses[:8])
    except (OSError, ValueError):
        mobile = ()
    mobile += tuple(_unicast(addr) for addr in ppp_dns.servers())
    if plan["dynamic"]:
        try:
            text = PEERS.read_text()
            addrs = tuple(_unicast(s.split()[1]) for s in text.splitlines() if s.startswith("nameserver "))
            if addrs:
                return tuple(dict.fromkeys(addrs + mobile))
        except (OSError, IndexError, ValueError):
            pass
    static = tuple(plan["servers"])
    return tuple(dict.fromkeys(static + mobile if plan.get("explicit") else mobile + static))


def _exchange(question, addr, timeout, device):
    """One question to one server, over TCP when the answer does not fit in a datagram."""
    import dns.message
    import dns.query
    if not device:
        return dns.query.udp_with_fallback(question, addr, timeout=timeout)[0]
    family, until = socket.AF_INET6 if ":" in addr else socket.AF_INET, time.monotonic() + timeout
    with _bound(socket.socket(family, socket.SOCK_DGRAM), device) as sock:
        sock.setblocking(False)
        try:
            return dns.query.udp(question, addr, timeout=timeout, raise_on_truncation=True, sock=sock)
        except dns.message.Truncated:
            pass
    with _bound(socket.socket(family, socket.SOCK_STREAM), device) as sock:
        sock.settimeout(max(.05, until - time.monotonic()))
        sock.connect((addr, 53))
        sock.setblocking(False)
        return dns.query.tcp(question, addr, timeout=max(.05, until - time.monotonic()), sock=sock)


class Notices:
    """What the log says about a DNS over HTTPS server: a new problem at once, the same one again after a minute."""

    def __init__(self):
        self.lock, self.said = threading.Lock(), {}

    def tell(self, host, problem):
        now = time.monotonic()
        with self.lock:
            before = self.said.get(host)
            if problem is None and before is None or problem and before and before[0] == problem and now - before[1] < 60:
                return
            if problem:
                self.said[host] = (problem, now)
            else:
                del self.said[host]
        syslog.syslog(syslog.LOG_WARNING if problem else syslog.LOG_NOTICE,
                      f"DNS over HTTPS with {host}: " + (problem or "answers again"))


NOTICES = Notices()


def _secure(client, question):
    """The answer of a DNS over HTTPS server, or None. Why there is none is in the log."""
    import dns.exception
    import dns.flags
    import dns.message
    import dns.rcode
    question.id = 0
    try:
        reply = dns.message.from_wire(client.ask(question.to_wire()))
        if not question.is_response(reply) or reply.flags & dns.flags.TC:
            raise openros_doh.Failure("the server sent the answer to another question")
    except openros_doh.Failure as exc:
        NOTICES.tell(client.host, str(exc))
        return None
    except (ValueError, dns.exception.DNSException):
        NOTICES.tell(client.host, "the server sent something other than a DNS answer")
        return None
    NOTICES.tell(client.host, None)
    return reply if reply.rcode() not in (dns.rcode.REFUSED, dns.rcode.SERVFAIL) else None


def _query(upstream, question, limits=None):
    """upstream names the servers, and the DNS over HTTPS clients that are asked before them."""
    import dns.rcode
    import dns.exception
    import secrets
    limits = limits or records.limits()
    plain, clients = upstream
    device = limits["vrf"]
    deadline = time.monotonic() + limits["total"]
    for client in clients:
        reply = _secure(client, question)
        if reply is not None:
            return reply
        if time.monotonic() >= deadline:
            break
    waiting = list(plain)
    while waiting:
        # A server that did not answer in time is asked again after the others. One that refused is not.
        silent = []
        for addr in waiting:
            left = deadline - time.monotonic()
            if left <= .05:
                raise ValueError("No upstream response in time")
            try:
                question.id = secrets.randbits(16)
                reply = _exchange(question, _destination(addr, device), min(limits["server"], left), device)
                if question.is_response(reply) and reply.rcode() not in (dns.rcode.REFUSED, dns.rcode.SERVFAIL):
                    return reply
            except dns.exception.Timeout:
                silent.append(addr)
            except (OSError, ValueError, dns.exception.DNSException):
                pass
        waiting = silent
    raise ValueError("No usable upstream response")


class Cache:
    """Answers in the form they were sent, up to a number of bytes. The caller holds a lock."""

    def __init__(self, size):
        self.size = size
        self.clear()

    def clear(self):
        self.items, self.names, self.used = OrderedDict(), {}, 0

    def get(self, key, now):
        item = self.items.get(key)
        if item and item[1] <= now:
            self.drop(key)
            return None
        if item:
            self.items.move_to_end(key)
        return item

    def drop(self, key):
        item = self.items.pop(key, None)
        if item:
            self.used -= len(item[2]) + ENTRY
            self.names[key[0]].discard(key)
            if not self.names[key[0]]:
                del self.names[key[0]]

    def put(self, key, now, ttl, wire):
        self.drop(key)
        self.items[key] = (now, now + ttl, wire)
        self.names.setdefault(key[0], set()).add(key)
        self.used += len(wire) + ENTRY
        while self.used > self.size and self.items:
            self.drop(next(iter(self.items)))


class Lists:
    """Hands addresses to the process that may change the firewall, and waits a moment so that the rules know an address
    before the client does."""

    def __init__(self, sock):
        self.sock, self.lock = sock, threading.Lock()
        self.number, self.waiting, self.handed = 0, {}, {}
        if sock is not None:
            threading.Thread(target=self._confirm, daemon=True).start()

    def _confirm(self):
        while True:
            try:
                number = self.sock.recv(64)
                if not number:
                    return
                with self.lock:
                    done = self.waiting.pop(int(number), None)
                if done:
                    done.set()
            except (OSError, ValueError):
                return

    def add(self, items):
        now, done = time.monotonic(), threading.Event()
        with self.lock:
            fresh = []
            for item in items[:64]:
                key, end = tuple(item[:2]), now + item[2]
                sent = self.handed.get(key)
                if not sent or now - sent[0] > 10 or end > sent[1] + 2:
                    fresh.append(item)
                    self.handed[key] = (now, end)
            if len(self.handed) > 8192:
                self.handed.clear()
            if self.sock is None or not fresh:
                return
            self.number += 1
            number = self.number
            self.waiting[number] = done
            try:
                self.sock.send(json.dumps({"id": number, "items": fresh}).encode(), socket.MSG_DONTWAIT)
            except OSError:
                del self.waiting[number]
                return
        if not done.wait(1):
            with self.lock:
                self.waiting.pop(number, None)


class Trust:
    """What the router trusts for DNS over HTTPS, as the part of this program that stays root tells it."""

    def __init__(self, sock):
        self.sock, self.lock, self.known = sock, threading.Lock(), None

    def context(self, verify):
        if not verify:
            context = ssl.create_default_context()
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        else:
            with self.lock:
                if not self.known or time.monotonic() - self.known[0] > 10:
                    self.known = (time.monotonic(), self._made())
                context = self.known[1]
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        return context

    def _made(self):
        try:
            if self.sock is None:
                raise ValueError
            self.sock.settimeout(20)
            _put(self.sock, {})
            told = _get(self.sock)
            builtin, own = told["builtin"], told["own"]
        except (OSError, ValueError, KeyError):
            raise openros_doh.Failure("the trusted certificates cannot be read") from None
        if not builtin and not own:
            raise openros_doh.Failure("no certificate is trusted for dns, see the certificate settings")
        context = ssl.create_default_context(**({} if builtin else {"cadata": own}))
        if builtin and own:
            context.load_verify_locations(cadata=own)
        return context


class Resolver:
    def __init__(self, plan, lists=None, trust=None):
        self.lock = threading.RLock()
        self.named = {}
        self.epoch = 0
        self.plan = None
        self.cache = Cache(0)
        self.lists = Lists(lists)
        self.blocks, self.hits = {}, Counter()
        self.learned = rdnss.Learned()
        self.ra_listener = False
        self.trust, self.clients, self.found, self.gate = Trust(trust), {}, {}, plan.get("gate")
        self.guests, self.neighbors, self.stamp = records.Table(), records.Table(), None
        self.configure(plan)

    def block(self, wanted):
        """Follows the files of the block lists, {list: source}. What has not changed stays as it is."""
        blocks = {}
        for key, origin in wanted.items():
            try:
                known = self.blocks.get(key)
                blocks[key] = known if known and known.current(key, origin) else names.Names(key, origin)
            except (OSError, ValueError):
                # Its names are still on their way.
                continue
        self.blocks, self.hits = blocks, Counter({key: self.hits[key] for key in wanted})

    def configure(self, plan):
        with self.lock:
            self.block(plan["lists"])
            if plan == self.plan:
                return
            table = records.Table(plan["static"])
            limits = records.limits(plan["settings"])
            clients = self._clients(plan, limits)
            for key in self.clients.keys() - clients.keys():
                self.clients[key].close()
            self.plan, self.table, self.limits, self.clients = plan, table, limits, clients
            self.doh = next((client for key, client in clients.items() if key[0] is None), None)
            try:
                self.hosts = records.Table(records.hosts(HOSTS.read_text()))
            except (OSError, ValueError):
                self.hosts = records.Table()
            self.targets = {name: (r["addresses"], [client for key, client in clients.items() if key[0] == name])
                            for name, r in plan["rules"].items()}
            self.rules = {suffix: self.targets[key] for key, r in plan["rules"].items() for suffix in r["domains"]}
            self.defaults = _servers(plan)
            # Questions that wait for a server, and with some room all questions that are being answered.
            self.named = {}
            self.asking = threading.BoundedSemaphore(limits["queries"])
            self.slots = threading.BoundedSemaphore(limits["queries"] + 48)
            self.cache = Cache(limits["size"])
            self.epoch += 1

    def _clients(self, plan, limits):
        """A client for each DNS over HTTPS server. Those that do not change keep their connections."""
        doh = limits["doh"]
        wanted = [(None, doh["url"], doh["verify"], None)] if doh["url"] else []
        wanted += [(name, url, r.get("verify", True), r["bootstrap"].get(openros_doh.endpoint(url)[0]))
                   for name, r in plan["rules"].items() for url in r["urls"]]
        clients = {}
        for name, url, verify, address in wanted:
            key = (name, url, verify, address, doh["connections"], doh["queries"], doh["timeout"], limits["vrf"])
            clients[key] = self.clients.get(key) or openros_doh.Client(
                url, context=functools.partial(self.trust.context, verify), connections=doh["connections"],
                addresses=functools.partial(self._addresses, address), queries=doh["queries"], timeout=doh["timeout"],
                device=limits["vrf"])
        return clients

    def _addresses(self, fixed, host):
        """The addresses of a DNS over HTTPS server. The server cannot tell its own, so the records of the router and the
        usual servers do."""
        import dns.message
        import dns.rdatatype
        with self.lock:
            limits, servers = self.limits, self.defaults
            known = self.found.get(host)
        try:
            ipaddress.ip_address(host)
            fixed = host
        except ValueError:
            pass
        if fixed:
            found = [fixed]
        elif known and time.monotonic() < known[1]:
            found = known[0]
        else:
            found, life = [], 3600
            for kind in ("A", "AAAA"):
                with self.lock:
                    rows, end, last, _ = self._static(host, kind)
                if end == "done":
                    found += [row["data"] for _, same in rows for row in same if row["type"] == kind]
                elif end == "ask" and servers:
                    try:
                        reply = _query((servers, []), dns.message.make_query(last, kind, use_edns=0, payload=UPSTREAM), limits)
                    except ValueError:
                        continue
                    same = [rrset for rrset in reply.answer if rrset.rdtype == dns.rdatatype.from_text(kind)]
                    found += [data.address for rrset in same for data in rrset]
                    life = min([life, *(rrset.ttl for rrset in same)])
            if not found:
                raise openros_doh.Failure(f"the address of {host} cannot be found, which needs an ordinary server in "
                                          "servers or a static record")
            with self.lock:
                # Known for a short time only, so that a server that moved is found again.
                if len(self.found) >= 64:
                    self.found.clear()
                self.found[host] = (found, time.monotonic() + max(30, life))
        good = []
        for address in found:
            try:
                good.append(_destination(address, limits["vrf"]))
            except (OSError, ValueError):
                pass
        if not good:
            raise openros_doh.Failure(f"no address of {host} can be reached from this router")
        return good

    def flush(self):
        with self.lock:
            self.cache.clear()
            self.found = {}
            self.epoch += 1

    def _welcome(self):
        """The names of the hotspots change with them, and those of the neighbors as they come and go."""
        stamp = []
        for path in (records.GUESTS, records.NEIGHBORS):
            try:
                stamp.append(path.stat().st_mtime_ns)
            except OSError:
                stamp.append(None)
        if stamp != self.stamp:
            self.stamp = stamp
            self.guests, self.neighbors = (records.Table(records.plan(rows, ())) for rows in (records.guests(), records.neighbors()))

    def _static(self, name, kind):
        """Follow the static records from a name: the records found on the way, how it ended, the name it ended at and the
        record that says which server to ask."""
        found, seen = [], set()
        self._welcome()
        while True:
            rows = self.guests.find(name, kind)
            if rows is None:
                rows = self.table.find(name, kind)
            if rows is None:
                rows = self.hosts.find(name, kind)
            if rows is None:
                # Nobody signs what a neighbor says of itself, so it comes after all that the administrator wrote.
                rows = self.neighbors.find(name, kind)
            if rows is None:
                return found, "ask", name, None
            if not rows:
                return found, "nothing", name, None
            if rows[0]["type"] == "NXDOMAIN":
                return found, "gone", name, None
            if rows[0]["type"] == "FWD":
                return found, "ask", name, rows[0]
            found.append((name, rows))
            if rows[0]["type"] != "CNAME" or kind in ("CNAME", "ANY"):
                return found, "done", name, None
            seen.add(name)
            name = rows[0]["data"].rstrip(".")
            if name in seen or len(seen) > 16:
                # A circle of names leads nowhere.
                return [], "nothing", name, None

    @staticmethod
    def _records(owner, rows):
        import dns.rdata
        import dns.rdataclass
        import dns.rdatatype
        import dns.rrset
        result = []
        for kind in dict.fromkeys(row["type"] for row in rows):
            same = [row for row in rows if row["type"] == kind]
            for row in same:
                if "wire" not in row:
                    data = row["data"]
                    if kind == "TXT":
                        raw = data.encode()
                        parts = [raw[i:i + 255] for i in range(0, len(raw), 255)] or [b""]
                        data = " ".join('"' + "".join(f"\\{byte:03d}" for byte in part) + '"' for part in parts)
                    row["wire"] = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(kind), data)
            result.append(dns.rrset.from_rdata_list(owner, min(row["ttl"] for row in same), [row["wire"] for row in same]))
        return result

    def _lookup(self, q, entry, name):
        """The answer, and the addresses in it that belong in an address list."""
        import dns.flags
        import dns.message
        import dns.name
        import dns.rcode
        import dns.rdatatype
        kind = dns.rdatatype.to_text(entry.rdtype)
        with self.lock:
            limits = self.limits
            found, end, last, forward = self._static(name, kind)
            lists = [(row["list"], row["data"], row["ttl"] + limits["extra"], owner)
                     for owner, rows in found for row in rows if row.get("list")]
            answer = []
            for owner, rows in found:
                answer += self._records(entry.name if owner == name else dns.name.from_text(owner), rows)
        if end != "ask":
            reply = dns.message.make_response(q, True, limits["payload"])
            reply.flags |= dns.flags.AA
            if end == "gone":
                reply.set_rcode(dns.rcode.NXDOMAIN)
            reply.answer = answer
            return reply, lists
        if not answer:
            reply = self._ask(q, entry, name, kind, forward)
        else:
            inner = dns.message.make_query(last, entry.rdtype, use_edns=max(q.edns, -1), ednsflags=q.ednsflags,
                                           payload=q.payload or UPSTREAM)
            inner.flags = q.flags
            reply = self._ask(inner, inner.question[0], last, kind, forward)
            whole = dns.message.make_response(q, True, limits["payload"])
            whole.set_rcode(reply.rcode())
            whole.answer, whole.authority = answer + reply.answer, reply.authority
            reply = whole
        if forward and forward.get("list"):
            lists += [(forward["list"], data.address, rrset.ttl + limits["extra"], last) for rrset in reply.answer
                      if rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA) for data in rrset]
        return reply, lists

    def _server(self, name):
        """The addresses of a server that a record names. They are looked up as every other name, and again each minute."""
        with self.lock:
            until, found = self.named.get(name, (0, None))
            if until > time.monotonic():
                if not found:
                    raise ValueError("The server of this name has no address")
                return found
            # The search for a server that leads back to itself ends here. Others go on with the addresses of before.
            self.named[name] = time.monotonic() + 5, found or []
        try:
            found = [_unicast(address) for address in dict.fromkeys(row[4][0] for row in socket.getaddrinfo(name, 53, type=socket.SOCK_DGRAM))][:8]
        except OSError:
            found = []
        with self.lock:
            if len(self.named) > 512:
                self.named.clear()
            self.named[name] = time.monotonic() + (60 if found else 5), found
        if not found:
            raise ValueError("The server of this name has no address")
        return found

    def _ask(self, q, entry, name, kind, forward):
        """The answer of the cache or of a server for a name this router has no record of."""
        import dns.flags
        import dns.message
        import dns.rcode
        import dns.rdatatype
        current = time.monotonic()
        named = self._server(forward["host"]) if forward and "host" in forward else []

        def nowhere():
            reply = dns.message.make_response(q, True, limits["payload"])
            reply.set_rcode(dns.rcode.NXDOMAIN)
            return reply
        with self.lock:
            limits, asking = self.limits, self.asking
            defaults = _vpn_servers() or self.learned.current() or _servers(self.plan)
            if defaults != self.defaults:
                self.defaults = defaults
                self.flush()
            epoch, cache = self.epoch, self.cache
            # With a DNS over HTTPS server nothing is asked of the usual servers. They would see the name in clear text.
            rule = self.rules.get("*", ([], [self.doh]) if self.doh else (defaults, []))
            if forward:
                if "forwarder" in forward:
                    rule = self.targets[forward["forwarder"]]
                elif "servers" in forward or named:
                    rule = (named or forward["servers"], [])
            else:
                matched = False
                for suffix in records.parents(name):
                    if self.blocks:
                        number = names.hashed(suffix)
                        found = [key for key, listed in self.blocks.items() if number in listed]
                        if found:
                            self.hits.update(found)
                            return nowhere()
                    if not matched and suffix in self.rules:
                        rule = self.rules[suffix]
                        matched = True
                if not matched and records.private(name, kind):
                    rule = (records.nearby(rule[0]), [])
                    if not rule[0]:
                        return nowhere()
            key = (name, entry.rdtype, q.flags, q.edns, q.ednsflags, q.payload)
            eligible = not q.options and entry.rdtype not in (dns.rdatatype.ANY, dns.rdatatype.OPT)
            negative = (name, None, *key[2:])
            item = (cache.get(negative, current) or cache.get(key, current)) if eligible else None
        if item:
            start, _, wire = item
            reply = dns.message.from_wire(wire)
            reply.id, reply.question = q.id, q.question
            for section in (reply.answer, reply.authority, reply.additional):
                for rrset in section:
                    rrset.ttl = max(0, rrset.ttl - int(current - start))
            return reply
        if not asking.acquire(False):
            raise ValueError("Too many questions wait for a server")
        try:
            question = dns.message.from_wire(q.to_wire())
            if question.edns >= 0:
                question.use_edns(question.edns, question.ednsflags, min(question.payload, limits["payload"], UPSTREAM),
                                  options=question.options)
            response = _query(rule, question, limits)
        finally:
            asking.release()
        response.id = q.id
        for section in (response.answer, response.authority, response.additional):
            for rrset in section:
                rrset.ttl = min(rrset.ttl, limits["life"])
        if eligible and not response.options and not response.flags & dns.flags.TC:
            if not response.answer and response.rcode() in (dns.rcode.NXDOMAIN, dns.rcode.NOERROR):
                # Only an enclosing zone SOA can establish negative cache time.
                soa = [rr for rr in response.authority if rr.rdtype == dns.rdatatype.SOA
                       and rr.rdclass == entry.rdclass and entry.name.is_subdomain(rr.name)]
                if len(soa) != 1 or len(soa[0]) != 1:
                    return response
                soa[0].ttl = min(soa[0].ttl, next(iter(soa[0])).minimum)
                if response.rcode() == dns.rcode.NXDOMAIN:
                    key = negative
            elif response.rcode() != dns.rcode.NOERROR:
                return response
            ttl = min(rr.ttl for section in (response.answer, response.authority, response.additional) for rr in section)
            wire = response.to_wire(max_size=65535) if ttl > 0 else b""
            if 0 < len(wire) <= 8192:
                with self.lock:
                    if epoch == self.epoch:
                        # That a name does not exist holds for all its types.
                        old = list(cache.names.get(name, ())) if key == negative else [negative]
                        for prior in old:
                            if prior[2:] == key[2:]:
                                cache.drop(prior)
                        cache.put(key, current, ttl, wire)
        return response

    def resolve(self, raw, tcp):
        import dns.flags
        import dns.message
        import dns.rdatatype
        import dns.rdataclass
        import dns.rcode
        import dns.exception
        q = dns.message.from_wire(raw)
        if (q.flags & dns.flags.QR or q.opcode() or len(q.question) != 1 or q.had_tsig
                or q.answer or q.authority or q.additional or q.question[0].rdclass != dns.rdataclass.IN
                or q.question[0].rdtype in (dns.rdatatype.AXFR, dns.rdatatype.IXFR)):
            raise ValueError("Expected a single Internet DNS query")
        entry = q.question[0]
        if q.options:
            # A cookie is between the client and this router. It is not for other servers and does not change the answer.
            q.use_edns(q.edns, q.ednsflags, q.payload, options=[option for option in q.options if option.otype != 10])
        try:
            response, lists = self._lookup(q, entry, entry.name.to_text(omit_final_dot=True).lower())
            if lists:
                self.lists.add(lists)
        except Exception:
            response = dns.message.make_response(q)
            response.set_rcode(dns.rcode.SERVFAIL)
            response.flags |= dns.flags.RA
        try:
            wire = response.to_wire(max_size=65535 if tcp else max(512, min(q.payload, self.limits["payload"])))
            if tcp or not self.limits["cut"] or len(wire) <= self.limits["cut"]:
                return wire
            raise dns.exception.TooBig
        except dns.exception.TooBig:
            trunc = dns.message.make_response(q)
            trunc.flags |= dns.flags.TC | dns.flags.RA
            return trunc.to_wire()

    def _listed(self):
        """The answers in the cache as rows, as many as fit in one control message."""
        import dns.message
        import dns.rcode
        import dns.rdatatype
        with self.lock:
            items, now = list(self.cache.items.values()), time.monotonic()
        rows, room = {}, MAX_CONTROL // 2

        def row(name, kind, content, ttl, source):
            nonlocal room
            key = "*" + hashlib.sha256(repr((name, kind, content)).encode()).hexdigest()[:12].upper()
            rows[key] = {".id": key, "name": name, "type": kind, "data": content, "ttl": str(max(0, int(ttl))) + "s",
                         "source": source}
            room -= len(name) + len(content) + 120
        for start, end, wire in items:
            if end <= now:
                continue
            if room <= 0 or len(rows) >= ROWS:
                break
            message = dns.message.from_wire(wire)
            if not message.answer:
                entry = message.question[0]
                gone = message.rcode() == dns.rcode.NXDOMAIN
                row(entry.name.to_text(omit_final_dot=True), "ANY" if gone else dns.rdatatype.to_text(entry.rdtype),
                    "NXDOMAIN" if gone else "NODATA", end - now, "negative")
            for record in message.answer:
                for data in record:
                    row(record.name.to_text(omit_final_dot=True), dns.rdatatype.to_text(record.rdtype), data.to_text()[:1024],
                        record.ttl - int(now - start), "cache")
        return list(rows.values())

    def inspect(self, req):
        op = req["action"]
        with self.lock:
            if op == "configure":
                if req["plan"].get("gate") != self.gate:
                    return {"restart": True}
                self.configure(req["plan"])
                return {}
            if op == "flush":
                self.flush()
                return {}
            if op == "lists":
                self.block(self.plan["lists"])
                return {}
            if op == "hits":
                return dict(self.hits)
            if op == "ra":
                return {"available": self.ra_listener, "servers": list(self.learned.current()),
                        "domains":self.learned.search(), "use-search":self.learned.use_search}
            if op == "used":
                return {"used": self.cache.used}
        if op != "cache":
            raise ValueError
        return {"rows": self._listed()}


def _keep_lists(sock):
    """The part that stays root: it puts addresses into address lists, and only into those the static records name."""
    said = None
    while True:
        try:
            messages = [sock.recv(65536)]
            while len(messages) < 64 and messages[-1]:
                try:
                    messages.append(sock.recv(65536, socket.MSG_DONTWAIT))
                except BlockingIOError:
                    break
            if not messages[0]:
                return
        except OSError:
            return
        requests = []
        try:
            requests = [json.loads(message) for message in messages if message]
            allowed = {row["list"] for row in json.loads(storage._read(PLAN))["static"] if "list" in row}
            records.remember([(name, address, min(int(seconds), 21474836), records.host(origin))
                              for request in requests for name, address, seconds, origin in request["items"]
                              if name in allowed])
            said = None
        except Exception as exc:
            if str(exc) != said:
                said = str(exc)
                syslog.syslog(syslog.LOG_WARNING, "DNS answers were not put into their address list: " + said[:200])
        for request in requests:
            try:
                sock.send(b"%d" % int(request["id"]), socket.MSG_DONTWAIT)
            except (OSError, ValueError, KeyError, TypeError):
                pass


def _vouch(sock):
    """The part that stays root: it tells which certificates are trusted for DNS over HTTPS. Reading them takes much
    memory, so another process does it."""
    while True:
        try:
            _get(sock)
        except (OSError, ValueError):
            return
        try:
            done = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), "--trust"], stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=15, check=True)
            told = json.loads(done.stdout)
        except (OSError, ValueError, subprocess.SubprocessError):
            told = {}
        try:
            _put(sock, told)
        except (OSError, ValueError):
            return


def _trusted():
    from openros_certificates import anchors
    from openros_crl import DB, builtin
    tables = DB.load()
    return {"builtin": builtin("dns", tables), "own": "".join(anchors("dns", tables))}


def _together(sock):
    """The two halves of the worker end together. Alone, this one would keep the lock and its old lists for ever."""
    watch = select.poll()
    watch.register(sock, select.POLLRDHUP)
    watch.poll()
    os._exit(1)


def _run(plan, lists=None, trust=None):
    # Bind privileged ports before permanently dropping credentials. The only
    # control socket is root-owned, mode 0600 and checks the connecting UID.
    entries, gate = {}, plan.get("gate")
    admin = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    Path(SOCKET).unlink(missing_ok=True)
    os.umask(0o177)
    admin.bind(SOCKET)
    admin.listen(8)
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        for place, device in ((ENDPOINT, None), *([((gate["address"], GATE), gate["vrf"])] if gate else [])):
            server = socket.socket(socket.AF_INET, kind)
            try:
                if kind == socket.SOCK_STREAM:
                    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                _bound(server, device).bind(place)
                if kind == socket.SOCK_STREAM:
                    server.listen(32)
            except OSError as exc:
                if device is None:
                    raise
                server.close()
                syslog.syslog(syslog.LOG_WARNING, f"DNS cannot serve the clients in the VRF {device}: {exc.strerror}")
                continue
            # Only the router itself asks here. The kernel drops what comes from outside with an address of the router.
            entries[server] = place[0]
    try:
        advertisements = rdnss.listener()
    except OSError:
        advertisements = None
    account = pwd.getpwnam("nobody")
    os.setgroups([])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)
    engine = Resolver(plan, lists, trust)
    engine.ra_listener = advertisements is not None

    def process(sock, conn, address, raw, slots):
        try:
            if conn:
                with conn:
                    conn.settimeout(4)
                    for _ in range(16):
                        n = int.from_bytes(_exact(conn, 2), "big")
                        reply = engine.resolve(_exact(conn, n), True)
                        conn.sendall(struct.pack("!H", len(reply)) + reply)
            else:
                sock.sendto(engine.resolve(raw, False), address)
        except Exception:
            pass
        finally:
            slots.release()

    def administer(client):
        try:
            with client:
                client.settimeout(2)
                if struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1] == 0:
                    reply = engine.inspect(_get(client))
                    if reply.get("restart"):
                        # The plan is saved, and the next worker starts with it.
                        admin.close()
                    _put(client, reply)
                    if reply.get("restart"):
                        client.close()
                        os._exit(0)
        except (ValueError, KeyError, TypeError, OSError, struct.error):
            pass

    with selectors.DefaultSelector() as sel:
        for sock in (admin, *entries):
            sel.register(sock, selectors.EVENT_READ)
        if advertisements is not None:
            sel.register(advertisements, selectors.EVENT_READ)
        while True:
            for ready, _ in sel.select():
                try:
                    sock = ready.fileobj
                    if sock is advertisements:
                        with engine.lock:
                            engine.learned.receive(sock)
                        continue
                    if sock is admin:
                        # A long list of answers must not keep the questions waiting.
                        threading.Thread(target=administer, args=(admin.accept()[0],), daemon=True).start()
                        continue
                    conn, raw, slots = None, None, engine.slots
                    if sock.type == socket.SOCK_STREAM:
                        conn, addr = sock.accept()
                    else:
                        raw, addr = sock.recvfrom(65535)
                    if addr[0] != entries[sock] or not slots.acquire(False):
                        if conn:
                            conn.close()
                        continue
                    threading.Thread(target=process, args=(sock, conn, addr, raw, slots), daemon=True).start()
                except (ValueError, KeyError, OSError, struct.error):
                    continue


if __name__ == "__main__" and sys.argv[1:] == ["--trust"]:
    sys.stdout.write(json.dumps(_trusted()))
if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    # A crash in the unprivileged worker must not disable forwarding forever.
    while PLAN.exists():
        ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        asked, asking = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        pid = os.fork()
        if pid == 0:
            try:
                ours.close()
                asked.close()
                threading.Thread(target=_together, args=(theirs,), daemon=True).start()
                _run(json.loads(storage._read(PLAN)), theirs, asking)
            finally:
                os._exit(1)
        theirs.close()
        asking.close()
        witness = threading.Thread(target=_vouch, args=(asked,), daemon=True)
        witness.start()
        with ours, asked:
            _keep_lists(ours)
            # It ends with the other side, and the next worker is not made while it still runs.
            witness.join(20)
        if os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]):
            time.sleep(1)
