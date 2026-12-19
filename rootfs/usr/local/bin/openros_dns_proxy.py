# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Loopback-only forwarding cache for the managed dnsmasq instance."""
from collections import Counter, OrderedDict
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import selectors
import socket
import struct
import sys
import threading
import time

import openros_https as https
import openros_rdnss as rdnss
import openros_provider as provider
import openros_storage as storage

ENDPOINT = ("127.0.0.1", 955)
SOCKET = "/run/openros-dns-cache.sock"
PLAN = Path("/run/openros-dns-plan")
PEERS = Path("/run/openros-peer-dns.conf")
LIMIT = 1024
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


def configure(plan):
    try:
        old = json.loads(storage._read(PLAN))
    except FileNotFoundError:
        old = None
    if plan != old:
        storage._write(PLAN, json.dumps(plan).encode())
    try:
        provider.worker(__file__, "dns-cache")
        for _ in range(80):
            try:
                control("configure", plan=plan)
                return old
            except (ConnectionRefusedError, FileNotFoundError, ConnectionResetError):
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


def _destination(value):
    addr = _unicast(value, learned=True)
    # Resolve the kernel's source address without sending a packet. A nameserver
    # pointing back at our listener would otherwise exhaust the query workers.
    family = socket.AF_INET6 if ":" in addr else socket.AF_INET
    host, _, zone = addr.partition("%")
    target = (host, 53, 0, int(zone or 0)) if family == socket.AF_INET6 else (host, 53)
    with socket.socket(family, socket.SOCK_DGRAM) as probe:
        probe.connect(target)
        if probe.getsockname()[0] == host:
            raise ValueError("An upstream server must not point back to this router")
    return addr


def _vpn_servers():
    try:
        values = Path("/run/openros-ovpn-dns.conf").read_text(encoding="ascii").split()
        # The transient TUN/TAP disappears on process exit. Check its kernel
        # index, so a stale publication cannot outlive a crashed session.
        if (3 <= len(values) <= 6 and values[0].startswith("ovc")
                and socket.if_nametoindex(values[0]) == int(values[1])):
            return tuple(_unicast(addr) for addr in values[2:])
    except (OSError, ValueError):
        pass
    return ()


def _servers(plan):
    try:
        addresses = Path("/run/openros-lte-dns.conf").read_text().split()
        mobile = tuple(_unicast(addr) for addr in addresses[:8])
    except (OSError, ValueError):
        mobile = ()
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


def _parents(name):
    while name:
        yield name
        name = name.partition(".")[2]


def _query(upstream, question):
    import dns.flags
    import dns.message
    import dns.query
    import dns.rcode
    import dns.rdatatype
    import dns.exception
    import secrets
    plain, secure, bootstrap = upstream
    if secure and not Path("/run/openros-doh-trust").is_file():
        raise ValueError("DNS built-in trust is disabled")
    deadline = time.monotonic() + 5
    for url in secure:
        host, _ = https.endpoint(url)
        try:
            address = https.public_address(host)
        except ValueError:
            address = bootstrap.get(host)
        if not address:
            continue
        try:
            question.id = 0
            reply = dns.message.from_wire(https.fetch(url, limit=65535, address=address,
                                          message=question.to_wire(), timeout=max(.1, deadline - time.monotonic())))
            if (question.is_response(reply) and not reply.flags & dns.flags.TC
                    and reply.rcode() not in (dns.rcode.REFUSED, dns.rcode.SERVFAIL)):
                return reply
        except (ValueError, dns.exception.DNSException, OSError):
            pass
        if time.monotonic() >= deadline:
            break
    for addr in plain:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        try:
            question.id = secrets.randbits(16)
            reply, _ = dns.query.udp_with_fallback(question, _destination(addr), timeout=min(2., left))
            if question.is_response(reply) and reply.rcode() not in (dns.rcode.REFUSED, dns.rcode.SERVFAIL):
                return reply
        except (OSError, ValueError, dns.exception.DNSException):
            pass
    raise ValueError("No usable upstream response")


class Resolver:
    def __init__(self, plan):
        self.lock = threading.RLock()
        self.epoch = 0
        self.plan = None
        self.cache = OrderedDict()
        self.hits = Counter()
        self.learned = rdnss.Learned()
        self.ra_listener = False
        self.configure(plan)

    def configure(self, plan):
        with self.lock:
            if plan == self.plan:
                return
            self.plan = plan
            self.targets = {key: (r["addresses"], r["urls"], r["bootstrap"]) for key, r in plan["rules"].items()}
            self.rules = {suffix: self.targets[key] for key, r in plan["rules"].items() for suffix in r["domains"]}
            self.blocks = {}
            for key, names in plan["lists"].items():
                for name in names:
                    self.blocks.setdefault(name, set()).add(key)
            self.hits = Counter({k: self.hits[k] for k in plan["lists"]})
            self.defaults = _servers(plan)
            self.flush()

    def flush(self):
        with self.lock:
            self.cache.clear()
            self.epoch += 1

    def _lookup(self, q, entry, name):
        import dns.flags
        import dns.message
        import dns.rcode
        import dns.rdatatype
        current = time.monotonic()
        with self.lock:
            defaults = _vpn_servers() or self.learned.current() or _servers(self.plan)
            if defaults != self.defaults:
                self.defaults = defaults
                self.flush()
            epoch = self.epoch
            rule = self.rules.get("*", (defaults, [], {}))
            exception = self.plan["exact"].get(name) or next(
                (self.plan["children"][s] for s in _parents(name) if s in self.plan["children"]), None)
            if exception:
                rule = self.targets[exception]
            else:
                matched = False
                for suffix in _parents(name):
                    if suffix in self.blocks:
                        self.hits.update(self.blocks[suffix])
                        reply = dns.message.make_response(q)
                        reply.set_rcode(dns.rcode.NXDOMAIN)
                        reply.flags |= dns.flags.RA
                        return reply
                    if not matched and suffix in self.rules:
                        rule = self.rules[suffix]
                        matched = True
            key = (name, entry.rdtype, q.flags, q.edns, q.ednsflags, q.payload)
            eligible = not q.options and entry.rdtype not in (dns.rdatatype.ANY, dns.rdatatype.OPT)
            negative = (name, None, *key[2:])
            if eligible and negative in self.cache:
                if self.cache[negative][1] <= current:
                    del self.cache[negative]
                else:
                    key = negative
            item = self.cache.get(key) if eligible else None
            if item:
                start, expiry, original = item
                if current < expiry:
                    self.cache.move_to_end(key)
                    reply = copy.deepcopy(original)
                    reply.id, reply.question = q.id, q.question
                    for section in (reply.answer, reply.authority, reply.additional):
                        for rrset in section:
                            rrset.ttl = max(0, rrset.ttl - int(current - start))
                    return reply
                self.cache.pop(key)
        response = _query(rule, copy.deepcopy(q))
        response.id = q.id
        if eligible and not response.options and not response.flags & dns.flags.TC:
            if not response.answer and response.rcode() in (dns.rcode.NXDOMAIN,dns.rcode.NOERROR):
                # Only an enclosing zone SOA can establish negative cache time.
                soa = [rr for rr in response.authority if rr.rdtype==dns.rdatatype.SOA
                       and rr.rdclass==entry.rdclass and entry.name.is_subdomain(rr.name)]
                if len(soa)!=1 or len(soa[0])!=1:
                    return response
                soa[0].ttl = min(soa[0].ttl, next(iter(soa[0])).minimum)
                if response.rcode()==dns.rcode.NXDOMAIN:
                    key = negative
            elif response.rcode()!=dns.rcode.NOERROR:
                return response
            ttl = min(rr.ttl for section in (response.answer, response.authority, response.additional) for rr in section)
            if ttl > 0 and len(response.to_wire(max_size=65535)) <= 8192:
                with self.lock:
                    if epoch == self.epoch:
                        if key==negative:
                            for prior in tuple(self.cache):
                                if prior[0]==name and prior[2:]==key[2:]:
                                    del self.cache[prior]
                        else:
                            self.cache.pop(negative,None)
                        self.cache[key] = (current, current + min(ttl, 86400), response)
                        self.cache.move_to_end(key)
                        if len(self.cache) > LIMIT:
                            self.cache.popitem(last=False)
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
        try:
            response = self._lookup(q, entry, entry.name.to_text(omit_final_dot=True).lower())
        except Exception:
            response = dns.message.make_response(q)
            response.set_rcode(dns.rcode.SERVFAIL)
            response.flags |= dns.flags.RA
        try:
            return response.to_wire(max_size=65535 if tcp else max(512, min(q.payload, 4096)))
        except dns.exception.TooBig:
            trunc = dns.message.make_response(q)
            trunc.flags |= dns.flags.TC | dns.flags.RA
            return trunc.to_wire()

    def inspect(self, req):
        import dns.rdatatype
        import dns.rcode
        with self.lock:
            op = req["action"]
            if op == "configure":
                self.configure(req["plan"])
                return {}
            if op == "flush":
                self.flush()
                return {}
            if op == "hits":
                return dict(self.hits)
            if op == "ra":
                return {"available": self.ra_listener, "servers": list(self.learned.current()),
                        "domains":self.learned.search(), "use-search":self.learned.use_search}
            if op != "cache":
                raise ValueError
            now = time.monotonic()
            rows = {}
            for start, end, message in self.cache.values():
                if end <= now:
                    continue
                if not message.answer:
                    entry = message.question[0]
                    name = entry.name.to_text(omit_final_dot=True)
                    nx = message.rcode()==dns.rcode.NXDOMAIN
                    kind = "ANY" if nx else dns.rdatatype.to_text(entry.rdtype)
                    value = "NXDOMAIN" if nx else "NODATA"
                    key = "*"+hashlib.sha256(repr((name,kind,value)).encode()).hexdigest()[:12].upper()
                    rows[key] = {".id":key,"name":name,"type":kind,"data":value,"source":"negative",
                                 "ttl":str(max(0,int(end-now)))+"s"}
                    if len(rows)>=1024:
                        return {"rows": list(rows.values())}
                for record in message.answer:
                    for data in record:
                        name = record.name.to_text(omit_final_dot=True)
                        kind = dns.rdatatype.to_text(record.rdtype)
                        content = data.to_text()[:1024]
                        key = "*" + hashlib.sha256(repr((name, kind, content)).encode()).hexdigest()[:12].upper()
                        rows[key] = {".id": key, "name": name, "type": kind, "data": content,
                                     "ttl": str(max(0, record.ttl - int(now - start))) + "s", "source": "cache"}
                        if len(rows) >= 1024:
                            return {"rows": list(rows.values())}
            return {"rows": list(rows.values())}


def _run(plan):
    # Bind privileged ports before permanently dropping credentials. The only
    # control socket is root-owned, mode 0600 and checks the connecting UID.
    entries = []
    admin = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    Path(SOCKET).unlink(missing_ok=True)
    os.umask(0o177)
    admin.bind(SOCKET)
    admin.listen(8)
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        server = socket.socket(socket.AF_INET, kind)
        if kind == socket.SOCK_STREAM:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(ENDPOINT)
        if kind == socket.SOCK_STREAM:
            server.listen(32)
        entries.append(server)
    try:
        advertisements = rdnss.listener()
    except OSError:
        advertisements = None
    account = pwd.getpwnam("nobody")
    os.setgroups([])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)
    engine = Resolver(plan)
    engine.ra_listener = advertisements is not None
    slots = threading.BoundedSemaphore(48)

    def process(conn, address, raw):
        try:
            if conn:
                with conn:
                    conn.settimeout(4)
                    for _ in range(16):
                        n = int.from_bytes(_exact(conn, 2), "big")
                        reply = engine.resolve(_exact(conn, n), True)
                        conn.sendall(struct.pack("!H", len(reply)) + reply)
            else:
                entries[1].sendto(engine.resolve(raw, False), address)
        except Exception:
            pass
        finally:
            slots.release()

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
                        client, _ = admin.accept()
                        with client:
                            client.settimeout(2)
                            if struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1] == 0:
                                _put(client, engine.inspect(_get(client)))
                        continue
                    conn, raw = None, None
                    if sock is entries[0]:
                        conn, addr = sock.accept()
                    else:
                        raw, addr = sock.recvfrom(65535)
                    if addr[0] != ENDPOINT[0] or not slots.acquire(False):
                        if conn:
                            conn.close()
                        continue
                    threading.Thread(target=process, args=(conn, addr, raw), daemon=True).start()
                except (ValueError, KeyError, OSError, struct.error):
                    continue


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    # A crash in the unprivileged worker must not disable forwarding forever.
    while PLAN.exists():
        pid = os.fork()
        if pid == 0:
            try:
                _run(json.loads(storage._read(PLAN)))
            finally:
                os._exit(1)
        os.waitpid(pid, 0)
        time.sleep(1)
