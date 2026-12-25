# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""An opt-in SOCKS5 server for users with a password, and for what the access rules allow.

It connects to IPv4 addresses and to names that have one. It has no other command, takes nobody without a password and never
leads to the router itself. With one loopback or WireGuard address it leads to the managed HTTPS services only.

An item of Socksify can also name another SOCKS5 server. The connections that a NAT rule redirects to its port then go
through that server, also those of clients in the network, and any destination is possible there.
"""
import asyncio
import hashlib
import hmac
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import resource
import secrets
import socket
import struct
import subprocess
import sys
import syslog
import time
from contextlib import asynccontextmanager, suppress

import openros_provider as provider
import openros_storage as storage
import openros_network as net

BASE = "ip/socks"
USERS,ACCESS,CONNECTIONS = [BASE+"/"+s for s in ("users","access","connections")]
CLIENT = "ip/socksify"
SINGLE = {BASE}
# Every address of the router.
ANY = "0.0.0.0"
SCHEMAS = {
    BASE: ("set", "?enabled local-address interface #port connection-idle-timeout #max-connections "
           "vrf version authentication-method !status !active-connections !accepted !denied"),
    USERS: (provider.EDIT, "*name *password ?only-one rate-limit ?disabled !active !password-set"),
    ACCESS: (provider.EDIT + " move", "src-address src-port dst-address dst-port action user ?disabled comment !hits"),
    CONNECTIONS: ("disconnect", "!src-address !src-port !dst-address !dst-port !type !tx !rx !user !uptime"),
    CLIENT: (provider.EDIT, "*name #connection-timeout #port *socks5-server #socks5-port socks5-user socks5-password "
             "dst-address #dst-port ?disabled comment !active !status !password-set !last-error"),
}
HINTS = {
    BASE: "SOCKS5 CONNECT for users of its own. The port stays closed until a user is enabled and an access rule allows something. "
          "Passwords and data go over the network as they are, so let in only networks you trust. With one loopback or WireGuard "
          "address as local-address it leads to the managed HTTPS services only.",
    ACCESS: "Ordered first match. An empty address or port stands for any. What no rule allows is refused. No rule leads to the "
            "addresses of the router itself.",
    USERS: "Independent SOCKS users. Enter 12–128 printable characters in the password field. Rate limit in bit/s, k or M, optional upload/download.",
    CONNECTIONS: "Active authenticated HTTPS connections. Disconnect stops one selected session.",
    CLIENT: "With another SOCKS5 server: connections that a NAT redirect rule sends to the port go through that server. "
            "The port answers nothing else. The user and password go to that server in clear text. "
            "With 127.0.0.1: loopback TCP listener for managed HTTPS destinations through the local authenticated SOCKS5 service. "
            "Without dst-address it takes connections of this router that a NAT redirect rule sends to its port, and keeps "
            "their destination. "
            "Use a dedicated local application port. The destination certificate must be verified by the application.",
}
DEFAULTS = {
    BASE: {"enabled":False, "local-address":ANY, "interface":"", "port":1080,
           "connection-idle-timeout":"2m", "max-connections":200, "vrf":"main",
           "version":"5", "authentication-method":"password"},
    ACCESS: {"action":"deny","disabled":True},
    USERS: {"only-one":False,"disabled":False},
    CLIENT: {"disabled":True, "connection-timeout":10, "port":1090, "socks5-port":1080, "dst-port":443},
}
SECRET_FIELDS = {USERS:{"password"},CLIENT:{"socks5-password"}}
RUN = Path("/run/openros-socks")
STATUS = RUN/"status"
# How many connections all items with another SOCKS5 server have together.
OUTSIDE = 256
PRIVATE = tuple(map(ip.ip_network,("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")))


def _address(s):
    a = ip.IPv4Interface(s)
    if a.network.prefixlen!=32 or not (str(a.ip)=="127.0.0.1" or any(a.ip in p for p in PRIVATE)):
        raise ValueError("Specify one private IPv4 address or 127.0.0.1")
    return str(a.ip)


def _covers(networks, address):
    return not networks or ip.IPv4Address(address) in ip.IPv4Network(networks, strict=False)


def _ports(value):
    """One port or a range, as (first, last)."""
    first, dash, last = str(value).partition("-")
    pair = _port(first), _port(last if dash else first)
    if pair[0] > pair[1]:
        raise ValueError("The first port of a range is the smaller one")
    return pair


def _within(ports, port):
    return not ports or _ports(ports)[0] <= port <= _ports(ports)[1]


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
    m = re.fullmatch(r"(?=.)(?:(\d{1,2})h)?(?:(\d{1,4})m)?(?:(\d{1,4})s?)?",cfg["connection-idle-timeout"])
    if not m:
        raise ValueError("Use an idle timeout such as 2m")
    hours,minutes,secs = (int(part or 0) for part in m.groups())
    return net.number(hours*3600+minutes*60+secs,5,3600)


def _port(part):
    return net.number(part,1,65535)


def _outside(row):
    """Whether an item of Socksify works with another SOCKS5 server than the one of this router."""
    return row["socks5-server"]!="127.0.0.1"


def _server(row):
    try:
        address = ip.IPv4Address(row["socks5-server"])
    except ValueError:
        address = ip.IPv4Address(0)
    if address.is_loopback or address.is_unspecified or address.is_multicast or address.is_reserved:
        raise ValueError("Give the IPv4 address of a SOCKS5 server")
    if row.get("dst-address"):
        raise ValueError("A fixed destination works with the SOCKS5 service of this router only")
    user,password = row.get("socks5-user",""),row.get("socks5-password","")
    if password and not user:
        raise ValueError("The password of a SOCKS5 server needs its user")
    if not (user+password).isprintable() or any(len(text.encode())>255 for text in (user,password)):
        raise ValueError("The user and the password have up to 255 printable characters")
    net.number(row["connection-timeout"],1,3000)
    _port(row["port"])


def items():
    """{name: (its port, "server . port", why no firewall rule can use it)} of the items of Socksify."""
    return {row["name"]: (row["port"],f"{row['socks5-server']} . {row['socks5-port']}",
                          "is turned off" if row["disabled"] else "" if _outside(row) else
                          "is for the SOCKS5 service of this router itself")
            for row in DB.load()[CLIENT]}


def _follow(old="",new=""):
    """Bring the firewall rules with the action socksify in line, once no lock is held here any more."""
    import openros_firewall
    from openros_firewall_rules import unserved
    try:
        openros_firewall.follow(CLIENT,old,new)
        idle = [rule for rule in openros_firewall._load()["rules"] if new and rule.get("socksify-service")==new
                and not rule.get("disabled") and unserved(rule)]
        if idle:
            syslog.syslog(syslog.LOG_WARNING,f"Firewall: NAT rules with action=socksify that do nothing now: {len(idle)}. "
                          "Their connections go on without the SOCKS5 server")
    except (OSError,ValueError,subprocess.SubprocessError) as exc:
        print("OpenROS could not update the firewall:",str(exc)[:120],file=sys.stderr)


def _allowed(t, addr, port, dest, dst_port, user):
    for r in t[ACCESS]:
        if (r["disabled"] or not _covers(r.get("src-address"), addr) or r.get("user") and r["user"]!=user
                or not _within(r.get("src-port"), port)
                or not _covers(r.get("dst-address"), dest) or not _within(r.get("dst-port"), dst_port)):
            continue
        return r
    return None


def _validate(t):
    cfg = t[BASE][0]
    if cfg["version"]!="5" or cfg["authentication-method"]!="password" or cfg["vrf"]!="main":
        raise ValueError("Use version 5, password authentication and the main table. Without users the server would be open to everybody")
    local = cfg["local-address"]
    if (local==ANY)!=(cfg["interface"]=="") or local!=ANY and (
            local!=_address(local) or (net.name(cfg["interface"])=="lo")!=(local=="127.0.0.1")):
        raise ValueError("Specify a local address on the selected interface, or 0.0.0.0 and no interface")
    _timeout(cfg)
    net.number(cfg["max-connections"],1,500)
    ports = {net.number(cfg["port"],1,65535)}
    users = {r["name"]:r for r in t[USERS]}
    if len(users)>64 or len(t[ACCESS])>128 or len(t[CLIENT])>16:
        raise ValueError("SOCKS configuration capacity exceeded")
    for r in users.values():
        if not re.fullmatch(r"[0-9a-f]{32}:[0-9a-f]{64}",r["password"]):
            raise ValueError("Invalid SOCKS user verifier")
        _limits(r.get("rate-limit"))
    for r in t[ACCESS]:
        for key in ("src-address", "dst-address"):
            if r.get(key):
                ip.IPv4Network(r[key], strict=False)
        for key in ("src-port", "dst-port"):
            if r.get(key):
                _ports(r[key])
        if r["action"] not in ("allow","deny") or r.get("user") and r["user"] not in users:
            raise ValueError("Select allow or deny and an existing user")
    for r in t[CLIENT]:
        if r.get("dst-address"):
            _address(r["dst-address"])
        _port(r["dst-port"])
        _port(r["socks5-port"])
        if _outside(r):
            _server(r)
            if not r["disabled"]:
                if r["port"] in ports and (cfg["enabled"] or r["port"]!=cfg["port"]):
                    raise ValueError("Duplicate local port")
                ports.add(r["port"])
            continue
        if r.get("socks5-user") not in users:
            raise ValueError("Select the local SOCKS5 listener and an existing account")
        net.number(r["connection-timeout"],1,60)
        if not 12<=len(r.get("socks5-password","").encode())<=128:
            raise ValueError("Provide the local SOCKS password")
        if not r["disabled"]:
            if net.number(r["port"],1024,65535) in ports:
                raise ValueError("Duplicate local port")
            ports.add(r["port"])
            if (r["socks5-port"]!=cfg["port"] or local not in ("127.0.0.1",ANY) or users[r["socks5-user"]]["disabled"]):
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
    if device not in ("","lo"):
        if device not in net.command("wg","show","interfaces").split():
            raise ValueError("Use a WireGuard interface or lo")
        addresses = json.loads(net.command("ip","-j","-4","address","show","dev",device))
        if not any(a["local"]==cfg["local-address"] for r in addresses for a in r["addr_info"]):
            raise ValueError("Choose the WireGuard interface address")
    result = socket.socket()
    try:
        if device:
            result.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,device.encode()+b"\0")
        result.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        result.bind((cfg["local-address"],cfg["port"]))
        result.setblocking(False)
        return result
    except Exception:
        result.close()
        raise


def _leads(cfg, source, dest, port):
    """What a destination is for this server: "managed", "open", or "" for one that no rule can open. The server is inside of
    the firewall of the router, so nobody gets to the services of the router itself through it."""
    wide = cfg["local-address"]==ANY
    if (not wide or source=="127.0.0.1") and (dest,port) in _endpoints():
        return "managed"
    address = ip.IPv4Address(dest)
    if (not wide or address.is_loopback or address.is_unspecified or address.is_multicast or address.is_link_local
            or address.is_reserved or _own(dest)):
        return ""
    return "open"


def _own(dest):
    """Whether an address belongs to this router, or to everybody in a network of it."""
    if any(item["local"]==dest for row in json.loads(net.command("ip","-j","-4","address","show")) for item in row.get("addr_info",())):
        return True
    return json.loads(net.command("ip","-j","-4","route","get",dest))[0].get("type","unicast")!="unicast"


def _digest(t):
    return hashlib.sha256(json.dumps(t,sort_keys=True).encode()).hexdigest()


def waiting(t):
    """What the server still needs before it opens its port. Nobody can use it without signing in."""
    if all(u["disabled"] for u in t[USERS]):
        return "waiting for a user"
    if not any(not r["disabled"] and r["action"]=="allow" for r in t[ACCESS]):
        return "waiting for an access rule"
    return ""


def _config(t, closed=False):
    """The ports to open. closed: also those of a server that still waits for a user or a rule."""
    cfg = t[BASE][0]
    serves = cfg["enabled"] and (closed or not waiting(t))
    if serves:
        yield cfg
    for item in t[CLIENT]:
        if not item["disabled"] and _outside(item):
            # A redirect rule sends a connection to the address of the interface where it came in.
            yield {**item,"interface":"","local-address":"0.0.0.0"}
        elif not item["disabled"] and serves:
            yield {**item,"interface":"lo","local-address":"127.0.0.1"}


def _held():
    """The ports the service has open at the moment. It closes that of a removed item only a second later."""
    try:
        status = json.loads(storage._read(STATUS,65536))
        return set(status["ports"]) if 0<=time.monotonic()-status["stamp"]<4 else set()
    except (OSError,ValueError,KeyError,TypeError):
        return set()


def _apply(now, previous):
    if now==previous:
        return
    if now[BASE][0]["enabled"]:
        permitted = _endpoints() if now[BASE][0]["local-address"]!=ANY else ()
        for rule in now[ACCESS] if permitted else ():
            if (not rule["disabled"] and rule["action"]=="allow"
                    and not any(_covers(rule.get("dst-address"),dest) and _within(rule.get("dst-port"),port) for dest,port in permitted)):
                raise ValueError("With one address as local-address the server leads to the managed HTTPS services only. "
                                 "local-address=0.0.0.0 without an interface opens it for other destinations")
        for r in _config(now):
            if "socks5-server" in r and not _outside(r):
                name = r["socks5-user"]
                user = next(u for u in now[USERS] if u["name"]==name)
                match = (_allowed(now,"127.0.0.1",0,_address(r["dst-address"]),r["dst-port"],name) if r.get("dst-address")
                         else {"action":"allow"})
                if not match or match["action"]!="allow" or not _authenticated(user,r["socks5-password"].encode()):
                    raise ValueError("Mapping requires a valid password and a matching local allow rule")
    taken = {(cfg["local-address"],cfg["port"]) for cfg in _config(previous,True)}
    for cfg in _config(now,True):
        if (cfg["local-address"],cfg["port"]) not in taken and cfg["port"] not in _held():
            try:
                _bind(cfg).close()
            except OSError as exc:
                raise ValueError(f"Port {cfg['port']} cannot be used. {exc.strerror}") from None


def _target(cfg, sock):
    """Where a mapped connection goes: the destination of its item, or the one it had before a redirect rule."""
    if cfg.get("dst-address"):
        return _address(cfg["dst-address"]),cfg["dst-port"]
    data = sock.getsockopt(socket.SOL_IP,80,16)   # SO_ORIGINAL_DST
    dest = socket.inet_ntoa(data[4:8]),int.from_bytes(data[2:4],"big")
    if dest==sock.getsockname():
        raise ValueError("No redirect rule sent this connection")
    return dest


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
            item.update({"status":"disabled" if not r["enabled"] else waiting(t) or status.get("status","unavailable"),
                         "active-connections":len(links),"accepted":status.get("accepted",0),"denied":status.get("denied",0)})
        if path==USERS:
            item.update({"password-set":True,"active":sum(link["user"]==r["name"] for link in links)})
        if path==ACCESS:
            item["hits"] = status.get("hits",{}).get(r[".id"],0)
        if path==CLIENT:
            fault = status.get("faults",{}).get(r[".id"],"")
            item.update({"active":status.get("clients",{}).get(r[".id"],0),"password-set":bool(r.get("socks5-password")),
                         "status":"disabled" if r["disabled"] else status.get("status","stopped"),"last-error":fault})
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
    # The rules that name a removed item keep the number the console had for it.
    left = attrs.get("left-as") if path==CLIENT and verb=="remove" else None
    if left and not re.fullmatch(r"\*[0-9A-F]{1,8}",left):
        raise ValueError("Expected the number of the item")
    attrs = {key:value for key,value in attrs.items() if key!="left-as" or not left}
    known = {row[".id"]:row["name"] for row in DB.load()[CLIENT]} if path==CLIENT else {}
    result = DB.change(path,verb,attrs,prepare=_prepare,apply=_apply)
    boot()
    if path==CLIENT:
        old = known.get(result[".id"],"")
        _follow(old,left or result[".id"] if verb=="remove" else result["name"] if old else "")
    return result


def boot():
    if any(_config(DB.load())):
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
    """The destination a client asks for. The address of a name is looked up once, and the rules judge that address."""
    version,command,reserved,kind = await reader.readexactly(4)
    if (version,command,reserved)!=(5,1,0) or kind not in (1,3):
        await _send(writer,_reply(8 if kind not in (1,3) else 7))
        raise ValueError("Expected CONNECT to an IPv4 address or a name")
    if kind==1:
        return socket.inet_ntoa(await reader.readexactly(4)),int.from_bytes(await reader.readexactly(2),"big")
    name = (await _octets(reader,255)).decode("ascii")
    port = int.from_bytes(await reader.readexactly(2),"big")
    try:
        if not re.fullmatch(r"[A-Za-z0-9_.-]+",name):
            raise ValueError("Not a name")
        found = await asyncio.get_running_loop().getaddrinfo(name,port,family=socket.AF_INET,type=socket.SOCK_STREAM)
        return found[0][4][0],port
    except (OSError,ValueError,IndexError):
        await _send(writer,_reply(4))
        raise ValueError("The name has no address") from None


async def _ask(stream,cfg,dest,port,methods):
    """Have a SOCKS5 server connect to a destination. methods: the ways to sign in that are fine."""
    reader,writer = stream
    await _send(writer,bytes((5,len(methods),*methods)))
    version,method = await reader.readexactly(2)
    if version!=5 or method not in methods:
        raise ValueError("The SOCKS5 server takes none of our ways to sign in")
    if method==2:
        user,password = cfg["socks5-user"].encode(),cfg["socks5-password"].encode()
        await _send(writer,bytes((1,len(user)))+user+bytes((len(password),))+password)
        if (await reader.readexactly(2))[1]!=0:
            raise ValueError("The SOCKS5 server refuses the user or the password")
    await _send(writer,_reply(1,dest,port))
    version,status,_,kind = await reader.readexactly(4)
    if version!=5 or status!=0:
        raise ValueError(f"The SOCKS5 server refused a connection with code {status}")
    if kind not in (1,3,4):
        raise ValueError("The answer of the SOCKS5 server cannot be read")
    size = (await reader.readexactly(1))[0] if kind==3 else 4 if kind==1 else 16
    await reader.readexactly(size+2)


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
        self.status = {"revision":_digest(t),"accepted":0,"denied":0,"hits":{},"clients":{},"faults":{}}
        self.missing = []
        self.tasks = {}
        self.links = {}
        self.reserved = {}
        self.login = asyncio.Semaphore(2)
        self.attempts = {}
        # Who signed in once does not cost the work of checking a password again. The passwords themselves are not kept.
        self.key = secrets.token_bytes(32)
        self.proven = {}
        self.listeners = []
        self.running = True

    def renew(self,t):
        """Take changed users and rules without a new start. False when the listeners change too."""
        if any(t[path]!=self.t[path] for path in (BASE,CLIENT)) or waiting(t)!=waiting(self.t):
            return False
        old,self.t = {u["name"]:u for u in self.t[USERS]},t
        self.status["revision"] = _digest(t)
        users = {u["name"]:u for u in t[USERS] if not u["disabled"]}
        for link,task in self.links.values():
            name = link["user"]
            rule = _allowed(t,link["src-address"],link["src-port"],link["dst-address"],link["dst-port"],name)
            if users.get(name,{}).get("password")!=old.get(name,{}).get("password","-") or not rule or rule["action"]!="allow":
                task.cancel()
        self.proven = {name:proof for name,proof in self.proven.items()
                       if name in users and users[name]["password"]==old.get(name,{}).get("password")}
        return True

    async def knows(self,account,password,source=""):
        """Whether this is the password of the account. Each address can only try so many in a while, and all together too."""
        proof = hmac.digest(self.key,password,"sha256")
        if hmac.compare_digest(self.proven.get(account["name"],b"") if account else b"",proof):
            return True
        now = time.monotonic()
        recent = ((address,[ts for ts in times if now-ts<10]) for address,times in self.attempts.items())
        self.attempts = {address:times for address,times in recent if times}
        mine = self.attempts.setdefault(source,[])
        if len(mine)>=16 or sum(map(len,self.attempts.values()))>=100:
            raise ValueError("Login attempt limit")
        mine.append(now)
        async with self.login:
            # An unknown user takes as long as a wrong password, so that nobody finds out which users there are.
            valid = await asyncio.to_thread(_authenticated,account or {"password":"00"*16+":"+"00"*32},password)
        if valid and account:
            self.proven[account["name"]] = proof
        return bool(valid and account)

    async def serve(self,reader,writer):
        source,src_port = writer.get_extra_info("peername")
        if not any(not r["disabled"] and r["action"]=="allow" and _covers(r.get("src-address"), source)
                   for r in self.t[ACCESS]):
            raise ValueError("Unapproved source")
        upstream = None
        session = "*"+secrets.token_hex(4).upper()
        try:
            async with _deadline(12):
                user,password = await _login(reader,writer)
                account = next((u for u in self.t[USERS] if u["name"]==user and not u["disabled"]),None)
                valid = await self.knows(account,password,source)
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
                kind = ""
                if rule and rule["action"]=="allow":
                    with suppress(ValueError,RuntimeError,OSError,subprocess.SubprocessError):
                        kind = await asyncio.to_thread(_leads,self.config,source,dest,port)
                if not kind:
                    await _send(writer,_reply(2))
                    raise ValueError("Destination denied")
                try:
                    upstream = await asyncio.open_connection(dest,port,family=socket.AF_INET,limit=16384)
                except OSError:
                    await _send(writer,_reply(5))
                    raise
                await _send(writer,_reply(0,*upstream[1].get_extra_info("sockname")))
            state = {".id":session,"user":user,"src-address":source,"src-port":src_port,
                     "dst-address":dest,"dst-port":port,"tx":0,"rx":0,"type":"out","managed":kind=="managed",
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
        # A mapping cannot select a different server or method at run time. A redirected connection keeps the address it
        # came from. It is one of this router, since the listener is bound to the loopback device.
        if cfg.get("dst-address") and writer.get_extra_info("peername")[0]!="127.0.0.1":
            return
        sock,outside = writer.get_extra_info("socket"),_outside(cfg)
        try:
            dest,port = _target(cfg,sock)
        except (OSError,ValueError):
            return  # Someone connects to the port itself, without a redirect rule.
        server = (cfg["socks5-server"],cfg["socks5-port"]) if outside else ("127.0.0.1",self.config["port"])
        if (dest,port)==server:
            raise ValueError("A redirect rule takes the connections to the SOCKS5 server itself")
        methods = (0,2) if outside and cfg.get("socks5-user") else (0,) if outside else (2,)
        clients = self.status["clients"]
        ref = cfg[".id"]
        clients[ref] = clients.get(ref,0)+1
        upstream = None
        try:
            async with _deadline(cfg["connection-timeout"]):
                upstream = await asyncio.open_connection(*server,limit=16384)
                for end in (sock,upstream[1].get_extra_info("socket")):
                    end.setsockopt(socket.SOL_SOCKET,socket.SO_KEEPALIVE,1)
                await _ask(upstream,cfg,dest,port,methods)
            self.status["faults"].pop(ref,None)
            await _transfer((reader,writer),upstream,{"tx":0,"rx":0,"last":time.monotonic()})
        finally:
            clients[ref] -= 1
            if upstream:
                upstream[1].close()

    def accept(self,cfg,reader,writer):
        mapped = "socks5-server" in cfg
        kind = mapped and ("outside" if _outside(cfg) else "mapped")
        if sum(v==kind for v in self.tasks.values())>=(OUTSIDE if kind=="outside" else self.maximum):
            self.status["denied"] += 1
            writer.close()
            return

        async def session():
            try:
                if mapped:
                    await self.mapped(reader,writer,cfg)
                else:
                    await self.serve(reader,writer)
            except asyncio.CancelledError:
                if self.running and mapped:
                    self.status["faults"][cfg[".id"]] = "The SOCKS5 server did not answer in time"
            except (ValueError,OSError,asyncio.IncompleteReadError,RuntimeError) as exc:
                if not mapped:
                    self.status["denied"] += 1
                else:
                    self.status["faults"][cfg[".id"]] = (str(exc) if isinstance(exc,ValueError) else
                        "The SOCKS5 server closed the connection" if isinstance(exc,asyncio.IncompleteReadError) else
                        "No connection to the SOCKS5 server. " + (os.strerror(exc.errno) if getattr(exc,"errno",None) else "It failed"))
            finally:
                writer.close()
                self.tasks.pop(asyncio.current_task(),None)
        self.tasks[asyncio.create_task(session())] = kind

    async def open(self,cfg):
        sock = _bind(cfg)
        try:
            listener = await asyncio.start_server(lambda r,w,c=cfg: self.accept(c,r,w),
                                                  sock=sock,limit=16384,backlog=self.maximum)
        except BaseException:
            sock.close()
            raise
        self.listeners.append(listener)

    async def start(self):
        self.missing = list(_config(self.t))
        await self.follow()

    async def follow(self):
        """Open what is not open yet. An item with another server waits for its port and stops nothing else."""
        for cfg in self.missing[:]:
            try:
                await self.open(cfg)
            except OSError as exc:
                if "socks5-server" not in cfg or not _outside(cfg):
                    raise
                self.status["faults"][cfg[".id"]] = f"Port {cfg['port']} cannot be used. {exc.strerror}"
            else:
                self.missing.remove(cfg)
                self.status["faults"].pop(cfg.get(".id"),None)

    def publish(self,status,approved):
        now = time.monotonic()
        links = []
        for ref,(link,task) in self.links.items():
            stop = RUN/("stop-"+ref[1:])
            if (now-link["last"]>=self.expiry or stop.exists()
                    or link["managed"] and (link["dst-address"],link["dst-port"]) not in approved):
                stop.unlink(missing_ok=True)
                task.cancel()
                continue
            item = {k:v for k,v in link.items() if k not in ("last","started","managed")}
            item["uptime"] = str(int(now-link["started"]))+"s"
            links.append(item)
        ports = [sock.getsockname()[1] for listener in self.listeners for sock in listener.sockets]
        storage._write(STATUS,json.dumps({**self.status,"links":links,"ports":ports,"stamp":now,"status":status}).encode())

    async def close(self):
        self.running = False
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
            if not any(_config(t)):
                STATUS.unlink(missing_ok=True)
                await asyncio.sleep(1)
                continue
            service = Service(t)
            await service.start()
            while (now := DB.load())==service.t or service.renew(now):
                approved = await asyncio.to_thread(_endpoints)
                await service.follow()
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
    # Each connection has two ends.
    resource.setrlimit(resource.RLIMIT_NOFILE,(4096,4096))
    asyncio.run(_supervise())
