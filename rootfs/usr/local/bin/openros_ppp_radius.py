# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Logins of PPP users while a RADIUS server knows some of them.

pppd asks either its own file of accounts or a RADIUS server, and never both. A router with use-radius=yes knows its own
users first, and asks the servers for the others. So pppd asks this module, which the scheduler runs. It listens on the
loopback address only and answers to the pppd processes of the router: a user of the router gets the answer from the
accounts here, and every other login goes on to the RADIUS servers in their order. The reports of a session go to a
server only when a server let its user in.

What a login was is kept in a file in /run, because only the RADIUS server and this module know the user of such a session."""
import hashlib
import hmac
import ipaddress as ip
import json
import logging
import os
from pathlib import Path
import re
import secrets as random
import socket
import struct
import syslog
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import openros_access as access
import openros_hotspot_radius as wire
import openros_storage as storage

HERE, AUTHENTICATION, ACCOUNTING = "127.0.0.1", 46174, 46175
SECRET = access.PPP / "openros-radius.servers"
LOGINS = Path("/run/openros-ppp-logins.json")
HOSTS, MARK = Path("/etc/hosts"), "# the name of this router"
MICROSOFT, MIKROTIK = 311, wire.MIKROTIK
CHALLENGE, RESPONSE, SUCCESS = (MICROSOFT, 11), (MICROSOFT, 25), (MICROSOFT, 26)
# pppd takes the link up without MPPE, and the keys for it are of no use then.
KEYS = {(MICROSOFT, number) for number in (7, 8, 12, 16, 17)}
# What an answer of pppd or of a server says about the way it was sent.
OWN = {4, 5, 32, 33, 61, 79, 80, 87}
# A question that comes again gets the same answer for so many seconds, and an address stays with a login so long.
AGAIN, HOLD = 30, 60
PORT_TYPES = {"pppoe": 15, "l2tp": 5, "ppp": 0}
# What pppd does something with. The rest is for this router.
TAKEN = {6, 7, 8, 12, 18, 25, 27, 28, 85, (MICROSOFT, 2), SUCCESS, (MICROSOFT, 28), (MICROSOFT, 29)}


# ---- the proof of a user ----
def md4(data):
    """RFC 1320. OpenSSL no longer has it, and MS-CHAP does."""
    def turn(value, bits):
        value &= 0xFFFFFFFF
        return (value << bits | value >> 32 - bits) & 0xFFFFFFFF
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]
    data += b"\x80" + bytes((55 - len(data)) % 64) + struct.pack("<Q", 8 * len(data))
    rounds = (
        (lambda x, y, z: x & y | ~x & z, 0, (3, 7, 11, 19), range(16)),
        (lambda x, y, z: x & y | x & z | y & z, 0x5A827999, (3, 5, 9, 13), [4 * (i % 4) + i // 4 for i in range(16)]),
        (lambda x, y, z: x ^ y ^ z, 0x6ED9EBA1, (3, 9, 11, 15), [int(f"{i:04b}"[::-1], 2) for i in range(16)]))
    for at in range(0, len(data), 64):
        words, (a, b, c, d) = struct.unpack("<16I", data[at:at + 64]), state
        for mix, add, shifts, order in rounds:
            for step, index in enumerate(order):
                a, b, c, d = d, turn(a + (mix(b, c, d) & 0xFFFFFFFF) + words[index] + add, shifts[step % 4]), b, c
        state = [(old + new) & 0xFFFFFFFF for old, new in zip(state, (a, b, c, d))]
    return struct.pack("<4I", *state)


def _des(key, block):
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    from cryptography.hazmat.primitives.ciphers import Cipher, modes
    bits = int.from_bytes(key, "big")
    # Every eighth bit of a DES key is a parity bit, which nobody looks at.
    spread = bytes((bits >> 49 - 7 * i & 0x7F) << 1 for i in range(8))
    # With one key three times the triple cipher is the single one.
    turn = Cipher(TripleDES(spread * 3), modes.ECB()).encryptor()
    return turn.update(block) + turn.finalize()


def proof(user, password, challenge, response):
    """RFC 2759: what a server tells a user who knows the password, or None."""
    if len(response) != 50 or not 8 <= len(challenge) <= 32:
        return None
    peer, given = response[2:18], response[26:50]
    # A Windows domain in front of the name does not count.
    name = user.rpartition(b"\\")[2]
    mixed = hashlib.sha1(peer + challenge + name).digest()[:8]
    digest = md4(password.encode("utf-16-le"))
    padded = digest + bytes(5)
    expected = b"".join(_des(padded[at:at + 7], mixed) for at in (0, 7, 14))
    if not hmac.compare_digest(expected, given):
        return None
    first = hashlib.sha1(md4(digest) + given + b"Magic server to client signing constant").digest()
    second = hashlib.sha1(first + mixed + b"Pad to make it do more than one iteration").digest()
    return response[:1] + b"S=" + second.hex().upper().encode()


# ---- who is there ----
def _records():
    try:
        return json.loads(storage._read(LOGINS, 4 << 20))
    except (OSError, ValueError):
        return {}


_writing = threading.Lock()


def _keep(change):
    """Change the records of the logins. Those of programs that ended go."""
    with _writing:
        rows = {pid: row for pid, row in _records().items() if _birth(pid) == row["birth"]}
        change(rows)
        storage._write(LOGINS, json.dumps(rows).encode())


def _birth(pid):
    try:
        return int((Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()[19])
    except (OSError, IndexError, ValueError):
        return None


def login(owner):
    """What is known of the user of a pppd of access.pppd_owner(): {user, radius, address, profile, ...}, or None."""
    row = _records().get(str(owner[1]))
    return row if row and row["birth"] == owner[2] else None


def _asking(port):
    """The pppd process that sent a question from this port, in the form of access.pppd_owner()."""
    wanted = f"0100007F:{port:04X}"
    line = next((line.split() for line in Path("/proc/net/udp").read_text().splitlines()[1:]
                 if line.split()[1] in (wanted, f"00000000:{port:04X}")), None)
    if line is None:
        return None
    for proc in Path("/proc").glob("[0-9]*"):
        try:
            if (proc / "comm").read_text().strip() != "pppd":
                continue
            if any(os.readlink(entry) == f"socket:[{line[9]}]" for entry in (proc / "fd").iterdir()):
                return access.pppd_process(proc.name)
        except OSError:
            continue
    return None


# ---- the accounts of this router ----
def _account(tables, service, user, caller):
    """The enabled secret for a user of a service, None when there is none, or False when it is for another caller."""
    from openros_ppp_tunnels import pppd_bindings
    found = None
    for row in tables[access.SECRET]:
        if row["disabled"] or row["name"] != user or access.told(row) not in ("any", service):
            continue
        if pppd_bindings().get((service, user), {}).get("disabled"):
            return False
        if row.get("caller-id") and row["caller-id"].upper() != caller:
            found = False
            continue
        return row
    return found


def _granted(row, extra=()):
    """What an account of this router allows, as attributes."""
    result = [(6, _number(2)), (7, _number(1)), (8, socket.inet_aton(row["remote-address"]))]
    for key, kind in (("session-timeout", 27), ("idle-timeout", 28)):
        if row.get(key):
            result.append((kind, _number(row[key])))
    dns = [address for address in row.get("dns-server", "").split(",") if address]
    result += [((MICROSOFT, 28 + n), socket.inet_aton(address)) for n, address in enumerate(dns[:2])]
    return result + list(extra)


def _number(value):
    return struct.pack("!I", int(value) & 0xFFFFFFFF)


def _profile(tables, owner):
    """The default profile of the server that a pppd works for."""
    service, name = owner[0], None
    if service == "pppoe":
        import openros_pppoe
        name = (openros_pppoe.session(owner) or {}).get("default-profile")
    elif service == "l2tp":
        import openros_routing_l2tp as l2tp
        name = l2tp.DB.load()[l2tp.SERVER][0].get("default-profile")
    else:
        import openros_lines as lines
        name = (lines.answering(owner) or {}).get("profile")
    return next((row for row in tables[access.PROFILE] if row["name"] == (name or "default")), {})


_held = {}


def _free(tables, name):
    """An address of a pool that no account, no session and no interface of the router has."""
    if not access._pool_name(name):
        return name or None
    ranges = access._pools(shared=True).get(name)
    if ranges is None:
        return None
    now = time.monotonic()
    with _writing:
        for address in [address for address, until in _held.items() if until < now]:
            del _held[address]
        used = {*_held, *access._leases(tables).values(), *access._reserved(), *_neighbors(),
                *(row.get(key) for path in (access.PROFILE, access.SECRET) for row in tables[path]
                  for key in ("local-address", "remote-address"))}
        for first, last in ranges:
            for number in range(int(first), int(last) + 1):
                address = str(ip.IPv4Address(number))
                if address not in used:
                    _held[address] = now + HOLD
                    return address
    return None


def _neighbors():
    """The other ends of the links that are up."""
    from openros_network import command
    links = json.loads(command("ip", "-j", "-4", "address", "show"))
    return {address[key].split("/")[0] for link in links for address in link.get("addr_info", ()) for key in ("address", "local")
            if address.get(key)}


# ---- questions and answers ----
def _read(data):
    """The attributes of a packet: [(kind or (vendor, kind), value)]."""
    if len(data) < 20 or struct.unpack("!H", data[2:4])[0] != len(data):
        raise ValueError("Not a RADIUS packet")
    found, at = [], 20
    while at < len(data):
        size = data[at + 1] if at + 1 < len(data) else 0
        if size < 2 or at + size > len(data):
            raise ValueError("Not a RADIUS packet")
        kind, value = data[at], data[at + 2:at + size]
        if kind == 26 and len(value) > 6:
            vendor, sub, length = struct.unpack("!IBB", value[:6])
            if length != len(value) - 4:
                raise ValueError("Not a RADIUS packet")
            kind, value = (vendor, sub), value[6:]
        found.append((kind, value))
        at += size
    return found


def _packed(found):
    return b"".join(wire.attribute(kind[1], value, kind[0]) if isinstance(kind, tuple) else wire.attribute(kind, value)
                    for kind, value in found)


def _signed(code, question, found, secret):
    """An answer to pppd."""
    body = _packed(found)
    head = struct.pack("!BBH", code, question[1], 20 + len(body))
    return head + hashlib.md5(head + question[4:20] + body + secret).digest() + body


def _key():
    """What this module and pppd share. It is made with the files for pppd."""
    match = re.search(rf"^{re.escape(HERE)}\t([0-9a-f]{{32}})$", storage._read(SECRET).decode(), re.M)
    if not match:
        raise ValueError("pppd has no secret for the logins")
    return match[1].encode()


def _about(owner, caller):
    """What this router tells a server about the link of a user."""
    result = [(32, socket.gethostname().encode()[:253]), (61, _number(PORT_TYPES[owner[0]])), (6, _number(2)), (7, _number(1))]
    if caller:
        result.append((31, caller.encode()))
    if owner[0] == "pppoe":
        import openros_pppoe
        row = openros_pppoe.session(owner)
        if row:
            result += [(87, openros_pppoe.session_port(row, owner).encode())]
            if row.get("service-name"):
                result.append((30, row["service-name"].encode()))
    return result


def session_id(owner):
    """The number of a session for its reports and for the lists."""
    return "81" + hashlib.sha256(f"{owner[1]} {owner[2]}".encode()).hexdigest()[:6].upper()


def _servers():
    return [row for row in access.servers("ppp")]


def _named(row, user):
    """A server with a realm of its own gets the name with it."""
    return user + b"@" + row["realm"].encode() if row.get("realm") and b"@" not in user else user


def admit(question, port, tables=None, owner=None):
    """The answer to the login of one pppd: (code, attributes)."""
    found = _read(question)
    first = {}
    for kind, value in found:
        first.setdefault(kind, value)
    owner = owner or _asking(port)
    if owner is None or 1 not in first:
        raise ValueError("No link of this router asks")
    tables = tables or access._load()["tables"]
    user, caller = first[1], access.caller(owner)
    name = user.decode("utf-8", "replace")
    row = _account(tables, owner[0], name, caller)
    kept = {"birth": owner[2], "service": owner[0], "user": name, "caller": caller, "since": int(time.time())}
    if row is not None:
        good = row and _own(tables, owner, row, user, first)
        if not good:
            _refused(name, caller, "another caller-id or no use of this service" if row is False else "the password or the profile")
            return 3, [(18, b"Invalid user name or password")]
        address, attributes = good
        _keep(lambda rows: rows.update({str(owner[1]): {**kept, "radius": False, "address": address, "profile": row["profile"]}}))
        return 2, attributes
    return _elsewhere(tables, owner, kept, user, first)


def _own(tables, owner, row, user, first):
    """The address and the attributes of a user of this router, or None."""
    said = proof(user, row["password"], first.get(CHALLENGE, b""), first.get(RESPONSE, b""))
    effective = access._effective(row, tables)
    if (said is None or not effective.get("remote-address")
            or effective.get("use-encryption") == "required" and owner[0] in access.OPEN):
        return None
    return effective["remote-address"], _granted(effective, [(SUCCESS, said)])


def _elsewhere(tables, owner, kept, user, first):
    """Let the servers decide, one after the other."""
    proofs = [(kind, first[kind]) for kind in (CHALLENGE, RESPONSE) if kind in first]
    about = [*_about(owner, kept["caller"]), (44, session_id(owner).encode())]
    for server in (row for row in _servers() if not row.get("accounting-backup")):
        question = _packed([(1, _named(server, user)), *about, *proofs])
        answer = wire._talk(server, server["authentication-port"], 1, question, None, (2, 3))
        if not answer:
            continue
        code, given = answer
        given = [(kind, value) for kind, value in given if kind not in OWN and kind not in KEYS]
        if code == 3:
            _refused(kept["user"], kept["caller"], "the RADIUS server")
            return 3, [(kind, value) for kind, value in given if kind in TAKEN]
        return _welcome(tables, owner, kept, given)
    _refused(kept["user"], kept["caller"], "no RADIUS server answers" if _servers() else "there is no such user")
    return 3, [(18, b"No server knows this user")]


def _text(found, kind):
    said = dict(reversed(found)).get(kind, b"").decode("utf-8", "replace")
    return said if said.isprintable() else ""


def _welcome(tables, owner, kept, given):
    """A user of a RADIUS server: with the address and the profile that the server names, or with those of our server."""
    names = {row["name"]: row for row in tables[access.PROFILE]}
    profile = names.get(_text(given, (MIKROTIK, 3))) or _profile(tables, owner)
    if profile.get("use-encryption") == "required" and owner[0] in access.OPEN:
        _refused(kept["user"], kept["caller"], f"PPPoE is not encrypted, and the profile {profile['name']} asks for it")
        return 3, [(18, b"This link is not encrypted")]
    first = dict(reversed(given))
    address = first.get(8, b"")
    if len(address) != 4 or address in (b"\xff" * 4, b"\xff\xff\xff\xfe", bytes(4)):
        address = _free(tables, _text(given, 88) or profile.get("remote-address", ""))
        if not address:
            _refused(kept["user"], kept["caller"], f"the pool of the profile {profile.get('name', 'default')} has no address for it")
            return 3, [(18, b"There is no free address")]
        given = [(kind, value) for kind, value in given if kind != 8] + [(8, socket.inet_aton(address))]
    else:
        address = str(ip.IPv4Address(address))
    for key, kind in (("session-timeout", 27), ("idle-timeout", 28)):
        if profile.get(key) and kind not in first:
            given.append((kind, _number(profile[key])))
    if not {(MICROSOFT, 28), (MICROSOFT, 29)} & first.keys():
        dns = [address for address in profile.get("dns-server", "").split(",") if address]
        given += [((MICROSOFT, 28 + n), socket.inet_aton(address)) for n, address in enumerate(dns[:2])]
    settings = tables[access.AAA][0]
    if 85 not in first and settings.get("interim-update"):
        given.append((85, _number(max(60, settings["interim-update"]))))
    kept.update({"radius": True, "address": address, "profile": profile.get("name", "default"),
                 "rate-limit": _text(given, (MIKROTIK, 8)), "address-list": _text(given, (MIKROTIK, 19))})
    _keep(lambda rows: rows.update({str(owner[1]): kept}))
    return 2, [(kind, value) for kind, value in given if kind in TAKEN]


def _refused(user, caller, why):
    shown = "".join(char if char.isprintable() else "?" for char in user)[:64]
    syslog.syslog(syslog.LOG_WARNING | syslog.LOG_DAEMON, f"PPP login failure for user {shown}" + (f" from {caller}" if caller else "") + f": {why}")


def report(question, port, owner=None):
    """One report of a pppd. Returns the packets for the servers: None when they are not to know of this session."""
    owner = owner or _asking(port)
    row = owner and login(owner)
    if not row or not row["radius"] or access._load()["tables"][access.AAA][0].get("accounting") is False:
        return None
    found = [(kind, value) for kind, value in _read(question) if kind not in OWN | {1, 6, 7, 30, 31, 44, 55}]
    found.append((55, _number(int(time.time()))))
    return lambda server: _packed([(1, _named(server, row["user"].encode())), *_about(owner, row["caller"]),
                                   (44, session_id(owner).encode()), *found])


# ---- in the scheduler ----
class Front:
    """Two ports of the loopback address. A question may wait for a server, so each has a thread."""

    def __init__(self):
        self.sockets, self.pool, self.answers, self.busy = (), None, {}, set()

    def open(self):
        self.sockets = []
        for port in (AUTHENTICATION, ACCOUNTING):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sockets.append(sock)
            sock.bind((HERE, port))
        self.pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="ppp")
        for sock, work in zip(self.sockets, (self.login, self.account)):
            threading.Thread(target=self.serve, args=(sock, work), name="ppp", daemon=True).start()

    def close(self):
        for sock in self.sockets:
            sock.close()
        if self.pool:
            self.pool.shutdown(wait=False, cancel_futures=True)
        self.sockets, self.pool = (), None

    def serve(self, sock, work):
        while True:
            try:
                data, peer = sock.recvfrom(4097)
            except OSError:
                if sock.fileno() < 0:
                    return
                continue
            key, now = (peer, data[:20]), time.monotonic()
            for old in [old for old, (until, _) in self.answers.items() if until < now]:
                del self.answers[old]
            if key in self.answers:
                sock.sendto(self.answers[key][1], peer)
            elif key not in self.busy and peer[0] == HERE and self.pool:
                self.busy.add(key)
                self.pool.submit(self.turn, sock, work, key, data, peer)

    def turn(self, sock, work, key, data, peer):
        try:
            work(sock, key, data, peer)
        except (OSError, ValueError, KeyError) as exc:
            syslog.syslog(syslog.LOG_WARNING, f"A PPP login could not be checked ({type(exc).__name__})")
        except Exception:
            logging.exception("PPP login")
        finally:
            self.busy.discard(key)

    def send(self, sock, key, data, peer, code, found):
        answer = _signed(code, data, found, _key())
        self.answers[key] = time.monotonic() + AGAIN, answer
        sock.sendto(answer, peer)

    def login(self, sock, key, data, peer):
        if data[:1] == b"\x01":
            self.send(sock, key, data, peer, *admit(data, peer[1]))

    def account(self, sock, key, data, peer):
        if data[:1] != b"\x04":
            return
        told = report(data, peer[1])
        # pppd waits for this answer, and a server may take longer.
        self.send(sock, key, data, peer, 5, [])
        if told:
            for server in _servers():
                if wire._talk(server, server["accounting-port"], 4, told(server), None, (5,)):
                    break


def _returned():
    """Tell the servers that every session from before the start of this router has ended. A power cut leaves no reports, and
    a server that still counts the old session of a user could refuse the new one."""
    began = int(time.time() - float(Path("/proc/uptime").read_text().split()[0]))
    news = _packed([(40, _number(7)), (32, socket.gethostname().encode()[:253]), (55, _number(began))])
    waiting = {(server["address"], server["accounting-port"]) for server in _servers()}
    for _ in range(12):
        for server in _servers():
            place = server["address"], server["accounting-port"]
            if place in waiting and wire._talk(server, place[1], 4, news, None, (5,)):
                waiting.discard(place)
        if not waiting:
            return
        time.sleep(10)  # The server may be a program of this router that starts after this one.


def patience(tables):
    """Seconds that a login may take: every server is asked in its turn."""
    return 3 + sum(wire.TRIES * min(max(access._seconds(row), 1), 10) for row in access._asked(tables)
                   if not row.get("accounting-backup"))


def wanted():
    try:
        return bool(access._load()["tables"][access.AAA][0]["use-radius"]) if access.STATE.exists() else False
    except (OSError, ValueError):
        return False


def _resolvable():
    """The RADIUS plug-in of pppd wants an address for the name of the router, and fails every login without one."""
    name, text = socket.gethostname(), HOSTS.read_text()
    lines = [line.split() for line in text.splitlines()]
    if any(line[:1] == [HERE] and name in line for line in lines):
        return
    kept = [line for line in text.splitlines() if not line.endswith(MARK)]
    storage._write(HOSTS, ("\n".join([*kept, f"{HERE} {name} {MARK}"]) + "\n").encode())
    HOSTS.chmod(0o644)


def run():
    front, stamp, warned = None, None, 0.0
    while True:
        try:
            if front:
                _resolvable()
            now = access.STATE.stat().st_mtime_ns if access.STATE.exists() else 0
            if now != stamp or front is None and stamp:
                on = wanted()
                if on and front is None:
                    fresh = Front()
                    try:
                        fresh.open()
                    except OSError:
                        fresh.close()
                        raise
                    front = fresh
                    if not LOGINS.exists() and access._load()["tables"][access.AAA][0].get("accounting") is not False:
                        threading.Thread(target=_returned, name="ppp", daemon=True).start()
                elif not on and front:
                    front.close()
                    front = None
                stamp = now
        except (OSError, ValueError) as exc:
            if time.monotonic() >= warned:
                syslog.syslog(syslog.LOG_WARNING, f"PPP users of a RADIUS server cannot sign in now ({type(exc).__name__})")
                warned = time.monotonic() + 600
        time.sleep(1)
