# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Opt-in SOCKS5 access to named, managed HTTPS endpoints on this appliance.

No arbitrary destinations, unauthenticated command, DNS lookups or UDP relays.
Use a local client or an explicitly selected WireGuard interface.
"""
import asyncio
import hashlib
import hmac
import ipaddress as ip
import json
from pathlib import Path
import re
import secrets
import socket
import struct
import sys
import time
from contextlib import asynccontextmanager, suppress

import openros_provider as provider
import openros_storage as storage
import openros_network as net

BASE = "ip/socks"
USERS,ACCESS,CONNECTIONS = [BASE+"/"+s for s in ("users","access","connections")]
CLIENT = "ip/socksify"
SINGLE = {BASE}
SCHEMAS = {
    BASE: ("set", "?enabled local-address interface #port connection-idle-timeout #max-connections "
           "vrf version authentication-method !status !active-connections !accepted !denied"),
    USERS: (provider.EDIT, "*name *password ?only-one rate-limit ?disabled !active !password-set"),
    ACCESS: (provider.EDIT + " move", "*src-address src-port *dst-address *dst-port action user ?disabled comment !hits"),
    CONNECTIONS: ("disconnect", "!src-address !src-port !dst-address !dst-port !type !tx !rx !user !uptime"),
    CLIENT: (provider.EDIT, "*name #connection-timeout #port *socks5-server #socks5-port *socks5-user *socks5-password "
             "*dst-address #dst-port ?disabled comment !active !status !password-set"),
}
HINTS = {
    BASE: "SOCKS5 CONNECT for managed HTTPS services only. Loopback or an assigned WireGuard address. "
          "Enable a user and an explicit access rule first. No public listener or password transport on an open LAN.",
    ACCESS: "Ordered first match. Only exact IPv4 sources and destinations. Destination must be a configured HTTPS service. Default deny.",
    USERS: "Independent SOCKS users. Enter 12–128 printable characters in the password field. Rate limit in bit/s, k or M, optional upload/download.",
    CONNECTIONS: "Active authenticated HTTPS connections. Disconnect stops one selected session.",
    CLIENT: "Loopback TCP listener for a fixed managed HTTPS destination through the local authenticated SOCKS5 service. "
            "Use a dedicated local application port. The destination certificate must be verified by the application.",
}
DEFAULTS = {
    BASE: {"enabled":False, "local-address":"127.0.0.1", "interface":"lo", "port":1080,
           "connection-idle-timeout":"2m", "max-connections":16, "vrf":"main",
           "version":"5", "authentication-method":"password"},
    ACCESS: {"action":"deny","disabled":True},
    USERS: {"only-one":True,"disabled":True},
    CLIENT: {"disabled":True, "connection-timeout":10, "port":1090, "socks5-port":1080, "dst-port":443},
}
SECRET_FIELDS = {USERS:{"password"},CLIENT:{"socks5-password"}}
RUN = Path("/run/openros-socks")
STATUS = RUN/"status"
PRIVATE = tuple(map(ip.ip_network,("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))


def _address(s):
    a = ip.IPv4Interface(s)
    if a.network.prefixlen!=32 or not (str(a.ip)=="127.0.0.1" or any(a.ip in p for p in PRIVATE)):
        raise ValueError("Specify one private IPv4 address or 127.0.0.1")
    return str(a.ip)


def _limits(s):
    if not s or s=="0":
        return 0,0
    values = s.split("/")
    if len(values)>2:
        raise ValueError("Use upload/download rates")
    result = []
    for part in values:
        m = re.fullmatch(r"([1-9][0-9]{0,8})([kKmM]?)",part)
        if not m:
            raise ValueError("Use a rate such as 256k/2M")
        value = int(m[1])*{"":1,"k":1000,"m":1000000}[m[2].lower()]
        result.append(net.number(value,8000,100000000)//8)
    return result[0],result[-1]


def _timeout(cfg):
    m = re.fullmatch(r"(\d{1,4})(s|m)?",cfg["connection-idle-timeout"])
    if not m:
        raise ValueError("Use an idle timeout such as 2m")
    return net.number(int(m[1])*(60 if m[2]=="m" else 1),5,3600)


def _port(part):
    return net.number(part,1,65535)


def _allowed(t, addr, port, dest, dst_port, user):
    for r in t[ACCESS]:
        if (r["disabled"] or _address(r["src-address"])!=addr or r.get("user") and r["user"]!=user
                or r.get("src-port") and int(r["src-port"])!=port
                or _address(r["dst-address"])!=dest or int(r["dst-port"])!=dst_port):
            continue
        return r
    return None


def _validate(t):
    cfg = t[BASE][0]
    if cfg["version"]!="5" or cfg["authentication-method"]!="password" or cfg["vrf"]!="main":
        raise ValueError("Use version 5, password authentication and the main table")
    local = _address(cfg["local-address"])
    if local!=cfg["local-address"] or (net.name(cfg["interface"])=="lo")!=(local=="127.0.0.1"):
        raise ValueError("Specify a local address on the selected interface")
    _timeout(cfg)
    net.number(cfg["max-connections"],1,32)
    ports = {net.number(cfg["port"],1024,65535)}
    users = {r["name"]:r for r in t[USERS]}
    if len(users)>64 or len(t[ACCESS])>128 or len(t[CLIENT])>16:
        raise ValueError("SOCKS configuration capacity exceeded")
    for r in users.values():
        if not re.fullmatch(r"[0-9a-f]{32}:[0-9a-f]{64}",r["password"]):
            raise ValueError("Invalid SOCKS user verifier")
        _limits(r.get("rate-limit"))
    for r in t[ACCESS]:
        _address(r["src-address"])
        _address(r["dst-address"])
        _port(r["dst-port"])
        if r.get("src-port"):
            _port(r["src-port"])
        if r["action"] not in ("allow","deny") or r.get("user") and r["user"] not in users:
            raise ValueError("Select allow or deny and an existing user")
    if cfg["enabled"] and (not any(not u["disabled"] for u in users.values())
                          or not any(not r["disabled"] and r["action"]=="allow" for r in t[ACCESS])):
        raise ValueError("Enable a user and a destination-specific access rule first")
    for r in t[CLIENT]:
        _address(r["dst-address"])
        _port(r["dst-port"])
        _port(r["socks5-port"])
        if r["socks5-server"]!="127.0.0.1" or r["socks5-user"] not in users:
            raise ValueError("Select the local SOCKS5 listener and an existing account")
        net.number(r["connection-timeout"],1,60)
        if not 12<=len(r["socks5-password"].encode())<=128:
            raise ValueError("Provide the local SOCKS password")
        if not r["disabled"]:
            if net.number(r["port"],1024,65535) in ports:
                raise ValueError("Duplicate local port")
            ports.add(r["port"])
            if (r["socks5-port"]!=cfg["port"] or local!="127.0.0.1" or users[r["socks5-user"]]["disabled"]):
                raise ValueError("The local listener and user must match this application mapping")


DB = provider.Database("socks", SCHEMAS, DEFAULTS, SINGLE, _validate, secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def check_detach(devices, *, address=None):
    cfg = DB.read(BASE)[0]
    if cfg["enabled"] and cfg["interface"] in devices and address in (None,cfg["local-address"]):
        raise ValueError("Stop the SOCKS listener before removing its interface")


def _password(value, salt):
    return hashlib.scrypt(value, salt=salt, n=16384, r=8, p=1, dklen=32, maxmem=32<<20).hex()


def _prepare(path, attrs):
    if path==USERS and "password" in attrs:
        value = attrs["password"].encode()
        if not 12<=len(value)<=128 or not attrs["password"].isprintable():
            raise ValueError("Use a separate SOCKS password of 12–128 bytes")
        salt = secrets.token_bytes(16)
        attrs["password"] = salt.hex()+":"+_password(value,salt)


def _endpoints():
    from openros_management import management_config
    from openros_board_peer import DB as boards, BASE as peers
    address = management_config().get("OPENROS_LISTEN","127.0.0.1")
    targets = {(address,443)}
    for r in boards.read(peers):
        if not r["disabled"] and r.get("certificate-fingerprint") and r["port"]==443:
            targets.add((r["address"],r["port"]))
    return targets


def _bind(cfg):
    device = cfg["interface"]
    if device!="lo":
        if device not in net.command("wg","show","interfaces").split():
            raise ValueError("Use a WireGuard interface or lo")
        addresses = json.loads(net.command("ip","-j","-4","address","show","dev",device))
        if not any(a["local"]==cfg["local-address"] for r in addresses for a in r["addr_info"]):
            raise ValueError("Choose the WireGuard interface address")
    result = socket.socket()
    try:
        result.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,device.encode()+b"\0")
        result.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        result.bind((cfg["local-address"],cfg["port"]))
        result.setblocking(False)
        return result
    except Exception:
        result.close()
        raise


def _digest(t):
    return hashlib.sha256(json.dumps(t,sort_keys=True).encode()).hexdigest()


def _config(t):
    cfg = t[BASE][0]
    if cfg["enabled"]:
        yield cfg
        for item in t[CLIENT]:
            if not item["disabled"]:
                yield {**item,"interface":"lo","local-address":"127.0.0.1"}


def _apply(now, previous):
    if now==previous:
        return
    if previous[BASE][0]["enabled"] and now[BASE][0]["enabled"] and now!=previous:
        raise ValueError("Stop the proxy before changing bindings, permissions or credentials")
    if now[BASE][0]["enabled"]:
        permitted = _endpoints()
        for rule in now[ACCESS]:
            if (not rule["disabled"] and rule["action"]=="allow"
                    and (_address(rule["dst-address"]),int(rule["dst-port"])) not in permitted):
                raise ValueError("Select a managed HTTPS endpoint on port 443")
        for r in _config(now):
            if "socks5-user" in r:
                name = r["socks5-user"]
                user = next(u for u in now[USERS] if u["name"]==name)
                match = _allowed(now,"127.0.0.1",0,_address(r["dst-address"]),r["dst-port"],name)
                if not match or match["action"]!="allow" or not _authenticated(user,r["socks5-password"].encode()):
                    raise ValueError("Mapping requires a valid password and a matching local allow rule")
    for cfg in _config(now):
        with _bind(cfg):
            pass


def _state(t):
    try:
        status = json.loads(storage._read(STATUS,65536))
        if status["revision"]==_digest(t) and 0<=time.monotonic()-status["stamp"]<4:
            return status
    except FileNotFoundError:
        pass
    return {}


def read(path):
    with provider.locked(DB.name):
        t = DB.load()
    status = _state(t)
    links = status.get("links",[])
    if path==CONNECTIONS:
        return links
    result = []
    for r in t[path]:
        item = DB.public(path,r)
        if path==BASE:
            item.update({"status":"disabled" if not r["enabled"] else status.get("status","unavailable"),
                         "active-connections":len(links),"accepted":status.get("accepted",0),"denied":status.get("denied",0)})
        if path==USERS:
            item.update({"password-set":True,"active":sum(link["user"]==r["name"] for link in links)})
        if path==ACCESS:
            item["hits"] = status.get("hits",{}).get(r[".id"],0)
        if path==CLIENT:
            item.update({"active":status.get("clients",{}).get(r[".id"],0),"password-set":True,
                         "status":"disabled" if r["disabled"] else status.get("status","stopped")})
        result.append(item)
    return result


def change(path,verb,attrs):
    if path==CONNECTIONS:
        if verb!="disconnect" or set(attrs)!={".id"} or not any(r[".id"]==attrs[".id"] for r in read(path)):
            raise ValueError("Select an active connection")
        storage._write(RUN/("stop-"+attrs[".id"][1:]),b"1")
        return {".id":attrs[".id"],"status":"disconnect requested"}
    if verb=="move":
        if path!=ACCESS or set(attrs)!={".id","destination"}:
            raise ValueError("Choose an access rule and destination")
        with provider.locked(DB.name):
            t = DB.load()
            if t[BASE][0]["enabled"]:
                raise ValueError("Disable the service before reordering access rules")
            rows = t[ACCESS]
            target = next((r for r in rows if r[".id"]==attrs[".id"]),None)
            if target is None:
                raise ValueError("Unknown rule")
            rows.remove(target)
            dest = next((i for i,r in enumerate(rows) if r[".id"]==attrs["destination"]),None)
            if dest is None and attrs["destination"]!="end":
                raise ValueError("Unknown destination")
            rows.insert(dest if dest is not None else len(rows),target)
            storage._write(DB.path,json.dumps({"schema":1,"tables":t}).encode())
            return target
    result = DB.change(path,verb,attrs,prepare=_prepare,apply=_apply)
    boot()
    return result


def boot():
    if DB.load()[BASE][0]["enabled"]:
        RUN.mkdir(mode=0o700,exist_ok=True)
        provider.worker(__file__,DB.name)


def _authenticated(row, password):
    salt, expected = row["password"].split(":")
    return hmac.compare_digest(_password(password,bytes.fromhex(salt)),expected)


@asynccontextmanager
async def _deadline(seconds):
    timer = asyncio.get_running_loop().call_later(seconds,asyncio.current_task().cancel)
    try:
        yield
    finally:
        timer.cancel()


async def _octets(reader, maximum):
    length = (await reader.readexactly(1))[0]
    if not 0<length<=maximum:
        raise ValueError("Invalid credential length")
    return await reader.readexactly(length)


async def _send(writer,data):
    writer.write(data)
    await writer.drain()


def _reply(status,addr="0.0.0.0",port=0):
    return bytes((5,status,0,1))+socket.inet_aton(addr)+struct.pack("!H",port)


async def _login(reader,writer):
    version,n = await reader.readexactly(2)
    if version!=5 or not 1<=n<=16 or 2 not in await reader.readexactly(n):
        await _send(writer,b"\x05\xff")
        raise ValueError("Password authentication required")
    await _send(writer,b"\x05\x02")
    if await reader.readexactly(1)!=b"\x01":
        raise ValueError("Invalid authentication version")
    return (await _octets(reader,63)).decode("ascii"),await _octets(reader,128)


async def _request(reader,writer):
    version,command,reserved,kind = await reader.readexactly(4)
    if (version,command,reserved,kind)!=(5,1,0,1):
        await _send(writer,_reply(8 if kind!=1 else 7))
        raise ValueError("Expected IPv4 CONNECT")
    return socket.inet_ntoa(await reader.readexactly(4)),int.from_bytes(await reader.readexactly(2),"big")


async def _pump(reader,writer,state,direction,rate=0):
    while True:
        data = await reader.read(min(16384, max(1,rate//4)) if rate else 16384)
        if not data:
            if writer.can_write_eof():
                writer.write_eof()
            return
        await _send(writer,data)
        state[direction] += len(data)
        state["last"] = time.monotonic()
        if rate:
            await asyncio.sleep(len(data)/rate)


async def _transfer(pair,upstream,state,rates=(0,0)):
    tasks = [asyncio.create_task(_pump(pair[0],upstream[1],state,"tx",rates[0])),
             asyncio.create_task(_pump(upstream[0],pair[1],state,"rx",rates[1]))]
    try:
        await asyncio.gather(*tasks)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks,return_exceptions=True)


class Service:
    def __init__(self,t):
        self.t = t
        self.config = t[BASE][0]
        self.maximum = self.config["max-connections"]
        self.expiry = _timeout(self.config)
        self.status = {"revision":_digest(t),"accepted":0,"denied":0,"hits":{},"clients":{}}
        self.tasks = {}
        self.links = {}
        self.reserved = {}
        self.login = asyncio.Semaphore(2)
        self.attempts = []
        self.listeners = []

    async def serve(self,reader,writer):
        source,src_port = writer.get_extra_info("peername")
        if not any(not r["disabled"] and r["action"]=="allow" and _address(r["src-address"])==source
                   for r in self.t[ACCESS]):
            raise ValueError("Unapproved source")
        upstream = None
        session = "*"+secrets.token_hex(4).upper()
        try:
            async with _deadline(12):
                user,password = await _login(reader,writer)
                now = time.monotonic()
                self.attempts = [ts for ts in self.attempts if now-ts<10]
                if len(self.attempts)>=16:
                    raise ValueError("Login attempt limit")
                self.attempts.append(now)
                account = next((u for u in self.t[USERS] if u["name"]==user and not u["disabled"]),None)
                async with self.login:
                    valid = account and await asyncio.to_thread(_authenticated,account,password)
                del password
                if not valid or account["only-one"] and user in self.reserved.values():
                    await _send(writer,b"\x01\x01")
                    raise ValueError("Authentication refused")
                self.reserved[session] = user
                await _send(writer,b"\x01\x00")
                dest,port = await _request(reader,writer)
                rule = _allowed(self.t,source,src_port,dest,port,user)
                if rule:
                    counts = self.status["hits"]
                    counts[rule[".id"]] = 1+counts.get(rule[".id"],0)
                if not rule or rule["action"]!="allow" or (dest,port) not in await asyncio.to_thread(_endpoints):
                    await _send(writer,_reply(2))
                    raise ValueError("Destination denied")
                try:
                    upstream = await asyncio.open_connection(dest,port,family=socket.AF_INET,limit=16384)
                except OSError:
                    await _send(writer,_reply(5))
                    raise
                await _send(writer,_reply(0,*upstream[1].get_extra_info("sockname")))
            state = {".id":session,"user":user,"src-address":source,"src-port":src_port,
                     "dst-address":dest,"dst-port":port,"tx":0,"rx":0,"type":"tcp",
                     "started":time.monotonic(),"last":time.monotonic()}
            self.links[session] = (state,asyncio.current_task())
            self.status["accepted"] += 1
            with suppress(OSError):
                await _transfer((reader,writer),upstream,state,_limits(account.get("rate-limit")))
        finally:
            if upstream:
                upstream[1].close()
            self.links.pop(session,None)
            self.reserved.pop(session,None)

    async def mapped(self,reader,writer,cfg):
        # A mapping cannot select a different server, method or destination at run time.
        if writer.get_extra_info("peername")[0]!="127.0.0.1":
            return
        dest = _address(cfg["dst-address"])
        user = cfg["socks5-user"].encode()
        password = cfg["socks5-password"].encode()
        clients = self.status["clients"]
        ref = cfg[".id"]
        clients[ref] = clients.get(ref,0)+1
        upstream = None
        try:
            async with _deadline(cfg["connection-timeout"]):
                upstream = await asyncio.open_connection("127.0.0.1",self.config["port"],limit=16384)
                rx,tx = upstream
                await _send(tx,b"\x05\x01\x02")
                if await rx.readexactly(2)!=b"\x05\x02":
                    raise ValueError("Password negotiation failed")
                await _send(tx,bytes((1,len(user)))+user+bytes((len(password),))+password)
                if await rx.readexactly(2)!=b"\x01\x00":
                    raise ValueError("Local authentication refused")
                await _send(tx,_reply(1,dest,cfg["dst-port"]))
                if (await rx.readexactly(10))[:4]!=b"\x05\x00\x00\x01":
                    raise ValueError("Local admission refused")
            await _transfer((reader,writer),upstream,{"tx":0,"rx":0,"last":time.monotonic()})
        finally:
            clients[ref] -= 1
            if upstream:
                upstream[1].close()

    def accept(self,cfg,reader,writer):
        mapped = "socks5-server" in cfg
        if sum(v==mapped for v in self.tasks.values())>=self.maximum:
            self.status["denied"] += 1
            writer.close()
            return

        async def session():
            try:
                if mapped:
                    await self.mapped(reader,writer,cfg)
                else:
                    await self.serve(reader,writer)
            except (ValueError,OSError,asyncio.IncompleteReadError,RuntimeError):
                if not mapped:
                    self.status["denied"] += 1
            finally:
                writer.close()
                self.tasks.pop(asyncio.current_task(),None)
        self.tasks[asyncio.create_task(session())] = mapped

    async def start(self):
        for cfg in _config(self.t):
            sock = _bind(cfg)
            try:
                listener = await asyncio.start_server(lambda r,w,c=cfg: self.accept(c,r,w),
                                                      sock=sock,limit=16384,backlog=self.maximum)
            except BaseException:
                sock.close()
                raise
            self.listeners.append(listener)

    def publish(self,status,approved):
        now = time.monotonic()
        links = []
        for ref,(link,task) in self.links.items():
            stop = RUN/("stop-"+ref[1:])
            if (now-link["last"]>=self.expiry or stop.exists()
                    or (link["dst-address"],link["dst-port"]) not in approved):
                stop.unlink(missing_ok=True)
                task.cancel()
                continue
            item = {k:v for k,v in link.items() if k not in ("last","started")}
            item["uptime"] = str(int(now-link["started"]))+"s"
            links.append(item)
        storage._write(STATUS,json.dumps({**self.status,"links":links,"stamp":now,"status":status}).encode())

    async def close(self):
        for listener in self.listeners:
            listener.close()
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks,return_exceptions=True)
        for listener in self.listeners:
            await listener.wait_closed()


async def _supervise():
    while True:
        service = None
        try:
            t = DB.load()
            if not t[BASE][0]["enabled"]:
                STATUS.unlink(missing_ok=True)
                await asyncio.sleep(1)
                continue
            service = Service(t)
            await service.start()
            while DB.load()==t:
                approved = await asyncio.to_thread(_endpoints)
                if DB.load()!=t:
                    break
                service.publish("listening",approved)
                await asyncio.sleep(0.5)
        except (OSError,ValueError,RuntimeError,KeyError):
            if service:
                service.publish("unavailable",set())
        finally:
            if service:
                await service.close()
        await asyncio.sleep(0.5)


if __name__=="__main__" and sys.argv[1:]==["--worker"]:
    asyncio.run(_supervise())
