# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Direct WireGuard home access, explicitly shared files and RFC 2136 DDNS."""
import base64
import hashlib
import hmac
import html
import ipaddress as ip
import json
import os
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import quote, parse_qs

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519

import openros_files as files
import openros_network as net
import openros_provider as provider
import openros_storage as storage
from openros_firewall import _nft

CLOUD = "ip/cloud"
USER, FILE = CLOUD + "/back-to-home-user", CLOUD + "/back-to-home-file"
DEV, PORT = "ros-home", 8099
SINGLE = {CLOUD}
SCHEMAS = {
    CLOUD: ("set force-update", "?ddns-enabled #ddns-update-interval server zone record-name key-name key-value "
            "interface ddns-records ?use-local-address ?back-to-home-vpn endpoint #listen-port network lan "
            "!public-address !public-ipv6-address !dns-name !ddns-status !ddns-last-attempt !ddns-next-in !ddns-failures "
            "!vpn-status !vpn-public-key !vpn-interface !vpn-port !vpn-dns-name !vpn-peers"),
    USER: (provider.EDIT, "*name *public-key client-address ?allow-lan expires file-access-mode ?disabled comment "
           "!active !last-handshake !rx-bytes !tx-bytes !client-config !status !expires-in !shares"),
    FILE: (provider.EDIT+" get-contents accept-upload discard-upload", "*path *user expires ?allow-uploads ?disabled comment !old-path !file-share-url "
                          "!upload-pending !upload-size !upload-sha256 !uploaded-at "
                          "!file-direct-url !downloads !transferred-bytes !last-download !size !status !expires-in expected-sha256"),
}
SECRET_FIELDS = {CLOUD: {"key-value", "server-private-key"}}
HINTS = {
    CLOUD: "Direct IPv4 WireGuard. Supply WAN interface, endpoint DNS name or IP, optional private LAN and unused /24. "
           "No relay or inbound firewall exceptions. DDNS requires an RFC 2136 server and base64 HMAC-SHA256 key. "
           "DDNS Records accepts A, AAAA or A,AAAA. Disable before changing the VPN subnet or endpoint.",
    USER: "Generate the private key on the client. Supply its public key and optionally one unique /32. "
          "Leaving the address blank on creation allocates a free VPN address. "
          "Expiry is UTC YYYY-MM-DDTHH:MM:SSZ or never. Access to a selected LAN must be granted separately.",
    FILE: "One private text file for one VPN peer. Uploads require read-write on that peer and explicit permission "
          "on the share. Accept saves the pending text as a separate new file. Supply the displayed upload SHA256 "
          "as expected-sha256 to accept or discard. Pending uploads expire in one hour.",
}
INTERNAL = {**SCHEMAS, CLOUD: ("set", SCHEMAS[CLOUD][1] + " server-private-key"),
            FILE: (provider.EDIT, SCHEMAS[FILE][1].replace("!old-path", "old-path").removesuffix(" expected-sha256"))}
DEFAULTS = {CLOUD: {"ddns-enabled": False, "ddns-update-interval": 3600, "server": "", "zone": "",
                    "record-name": "", "key-name": "", "key-value": "", "interface": "", "use-local-address": False,
                    "back-to-home-vpn": False, "endpoint": "", "listen-port": 51821, "network": "192.168.216.0/24",
                    "lan": "", "server-private-key": ""},
            USER: {"allow-lan": False, "disabled": True, "expires": "never", "file-access-mode": "none"},
            FILE: {"disabled": True, "expires": "never"}}
PRIVATE = tuple(ip.IPv4Network(s) for s in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
SYS = Path("/sys/class/net") / DEV
OWNER = Path("/run/openros-home-owner")
STATUS = Path("/run/openros-home-status")
DNS = Path("/run/openros-home-dns")
TABLE = "inet openros_home"


def _public(secret):
    k = x25519.X25519PrivateKey.from_private_bytes(base64.b64decode(secret, validate=True))
    return base64.b64encode(k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def _domain(s):
    if not s or len(s) > 253 or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
                                   for part in s.split(".")):
        raise ValueError("Expected a complete ASCII host name without a trailing dot")
    return s.lower() + "."


def _deadline(r):
    if r["expires"] == "never":
        return None
    dt = datetime.strptime(r["expires"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def _active(row):
    expires = _deadline(row)
    return not row["disabled"] and (expires is None or expires > time.time())


def _remaining(row):
    deadline = _deadline(row)
    return max(0, int(deadline - time.time())) if deadline is not None else "never"


def _validate(t):
    cfg = t[CLOUD][0]
    if cfg["interface"] and net.name(cfg["interface"]) in ("lo", DEV, "all", "default"):
        raise ValueError("Choose an external interface")
    net.number(cfg["listen-port"], 1024, 65535)
    net.number(cfg["ddns-update-interval"], 300, 86400)
    if cfg.get("ddns-records", "A") not in ("A", "AAAA", "A,AAAA"):
        raise ValueError("Choose A, AAAA or A,AAAA for dynamic DNS")
    if cfg["ddns-enabled"]:
        zone, record = _domain(cfg["zone"]), _domain(cfg["record-name"])
        _domain(cfg["key-name"])
        if not record.endswith("." + zone) or not 16 <= len(base64.b64decode(cfg["key-value"], validate=True)) <= 64:
            raise ValueError("Choose one host inside the zone and a 16–64 byte TSIG key")
        server = ip.ip_address(cfg["server"])
        if ("%" in cfg["server"] or server.is_unspecified or server.is_loopback or server.is_multicast
                or server.is_reserved or server.is_link_local or server.version == 6 and server.ipv4_mapped):
            raise ValueError("A unicast DNS update server is required")
    net4 = ip.IPv4Network(cfg["network"])
    if net4.prefixlen != 24 or not any(net4.subnet_of(n) for n in PRIVATE):
        raise ValueError("Choose an unused private /24")
    if cfg["lan"]:
        lan = ip.IPv4Network(cfg["lan"])
        if lan.overlaps(net4) or not any(lan.subnet_of(n) for n in PRIVATE):
            raise ValueError("Choose one separate private LAN network")
    if cfg["endpoint"]:
        _domain(cfg["endpoint"])
    if cfg["back-to-home-vpn"] or cfg["ddns-enabled"]:
        net.name(cfg["interface"])
    if cfg["back-to-home-vpn"] and (not cfg["endpoint"] or not cfg["server-private-key"]):
        raise ValueError("Specify a direct public VPN endpoint")
    keys = set()
    if cfg["server-private-key"]:
        keys.add(_public(cfg["server-private-key"]))
    addresses, users = set(), set()
    if len(t[USER]) > 64 or len(t[FILE]) > 128:
        raise ValueError("Home access limit exceeded")
    for r in t[USER]:
        if not r.get("client-address"):
            raise ValueError("A stored VPN client needs a dedicated address")
        interface = ip.IPv4Interface(r["client-address"])
        if (interface.network.prefixlen != 32 or interface.ip not in net4 or interface.ip in (net4[0], net4[1], net4[-1])
                or interface.ip in addresses or r["public-key"] in keys):
            raise ValueError("Select a unique client /32 and public key")
        raw = base64.b64decode(r["public-key"], validate=True)
        if len(raw) != 32 or not any(raw) or base64.b64encode(raw).decode() != r["public-key"]:
            raise ValueError("A WireGuard public key is required")
        keys.add(r["public-key"])
        addresses.add(interface.ip)
        users.add(r["name"])
        if r["allow-lan"] and not cfg["lan"] or r["file-access-mode"] not in ("none", "read","read-write"):
            raise ValueError("Configure a LAN before granting access and select none, read or read-write")
        _deadline(r)
    for r in t[FILE]:
        if r.get("old-path"):
            files._name(r["old-path"])
        if r["user"] not in users or files._report(files._name(r["path"])):
            raise ValueError("Choose a home user and ordinary managed text file")
        _deadline(r)


DB = provider.Database("home", INTERNAL, DEFAULTS, SINGLE, _validate, secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def _wan(cfg):
    data = json.loads(net.command("ip", "-j", "-4", "addr", "show", "dev", cfg["interface"]))
    addrs = [a["local"] for link in data if "UP" in link["flags"] for a in link["addr_info"] if a["scope"] == "global"]
    if len(addrs) != 1:
        raise ValueError("Choose an active WAN with one IPv4 address")
    return ip.IPv4Address(addrs[0])


def _wan6(cfg):
    data = json.loads(net.command("ip", "-j", "-6", "addr", "show", "dev", cfg["interface"]))
    addresses = set()
    for link in data:
        if "UP" not in link.get("flags", []):
            continue
        for row in link.get("addr_info", []):
            if row.get("scope") != "global" or any(row.get(flag) for flag in (
                    "temporary", "tentative", "deprecated", "dadfailed", "secondary")):
                continue
            addr = ip.IPv6Address(row["local"])
            if not (addr.is_multicast or addr.is_reserved or addr.ipv4_mapped or addr.is_link_local):
                addresses.add(addr)
    if len(addresses) != 1:
        raise ValueError("Choose an active WAN with a single stable IPv6 address")
    return addresses.pop()


def _dns_revision(cfg):
    fields = ("server", "zone", "record-name", "key-name", "key-value", "interface", "ddns-records", "use-local-address")
    return hashlib.sha256(json.dumps([cfg.get(k) for k in fields]).encode()).hexdigest()


def _records(cfg):
    return {kind:str(_wan(cfg) if kind=="A" else _wan6(cfg)) for kind in cfg.get("ddns-records","A").split(",")}


def _dns_update(cfg,records):
    import dns.query
    import dns.rcode
    import dns.tsigkeyring
    import dns.update
    if not cfg["ddns-enabled"]:
        raise ValueError("Enable DNS updates first")
    addresses = {kind:ip.ip_address(value) for kind,value in records.items()}
    for addr in addresses.values():
        if not addr.is_global and not cfg["use-local-address"]:
            raise ValueError("A selected WAN address is private. Use Local Address requires explicit approval")
    key = _domain(cfg["key-name"])
    ring = dns.tsigkeyring.from_text({key: cfg["key-value"]})
    msg = dns.update.Update(_domain(cfg["zone"]), keyring=ring, keyname=key, keyalgorithm="hmac-sha256")
    for kind, addr in addresses.items():
        msg.replace(_domain(cfg["record-name"]), 300, kind, str(addr))
    answer = dns.query.tcp(msg, cfg["server"], timeout=5)
    if not answer.had_tsig or answer.rcode() != dns.rcode.NOERROR:
        raise ValueError("The DNS server did not authenticate and accept the update")
    return "updated " + ", ".join(map(str, addresses.values()))


def _json(file):
    try:
        return json.loads(storage._read(file, 65536))
    except (ValueError, OSError):
        return {}


def _update(cfg):
    if not cfg["ddns-enabled"]:
        raise ValueError("Enable DNS updates first")
    previous = _json(DNS)
    revision = _dns_revision(cfg)
    failures = 0
    records = {}
    try:
        records = _records(cfg)
        status = _dns_update(cfg,records)
    except Exception:
        failures = min(12,1+(previous.get("failures",0) if previous.get("revision")==revision else 0))
        status = "update failed, check WAN, server, clock and key"
    storage._write(DNS, json.dumps({"status": status, "time": time.monotonic(), "revision":revision,
                                    "failures":failures,"records":records,
                                    "stamp": datetime.now(timezone.utc).isoformat(timespec="seconds")}).encode())
    if status.startswith("update failed"):
        raise ValueError(status)
    return {"status": status}


def _delay(cfg,previous):
    if previous.get("revision")!=_dns_revision(cfg):
        return 0
    elapsed = time.monotonic()-previous["time"]
    wait = cfg["ddns-update-interval"]
    if previous.get("failures"):
        wait = min(wait,30*2**min(previous["failures"]-1,6))
    elif elapsed>=30:
        try:
            if previous.get("records")!=_records(cfg):
                return 0
        except (ValueError,OSError,subprocess.SubprocessError):
            pass
    return max(0,wait-elapsed)


def _guard(t, renew=False):
    cfg = t[CLOUD][0]
    wan = cfg["interface"]
    addr = ip.IPv4Network(cfg["network"])[1]
    rules = [f"destroy table {TABLE}", f"add table {TABLE}"]
    for chain, hook in (("local_rx", "input"), ("traffic", "forward"), ("local_tx", "output")):
        rules.append(f"add chain {TABLE} {chain} {{ type filter hook {hook} priority -35; policy accept; }}")
    rules.append(f"add chain {TABLE} outgoing {{ type nat hook postrouting priority 101; policy accept; }}")
    updates = []
    for group in ("users", "lan", "files"):
        rules.append(f"add set {TABLE} {group} {{ type ipv4_addr; flags timeout; }}")
        updates.append(f"flush set {TABLE} {group}")
        members = []
        for r in t[USER]:
            if (not _active(r) or group == "lan" and not r["allow-lan"]
                    or group == "files" and r["file-access-mode"] not in ("read","read-write")):
                continue
            limit = _deadline(r)
            sec = min(30, int(limit - time.time())) if limit else 30
            if sec > 0:
                members.append(f'{ip.IPv4Interface(r["client-address"]).ip} timeout {sec}s')
        if members:
            rules.append(f'add element {TABLE} {group} {{ {", ".join(members)} }}')
            updates.append(rules[-1])
    if renew:
        try:
            _nft("-f", "-", data="\n".join(updates) + "\n")
            return
        except ValueError:
            # Re-establish the entire policy if the private table was lost.
            pass
    rules += [f'add rule {TABLE} local_rx iifname "{DEV}" ip saddr @files ip daddr {addr} tcp dport {PORT} return',
              f'add rule {TABLE} local_rx iifname "{DEV}" drop',
              f'add rule {TABLE} local_tx oifname "{DEV}" ip daddr @files ip saddr {addr} tcp sport {PORT} return',
              f'add rule {TABLE} local_tx oifname "{DEV}" drop',
              f'add rule {TABLE} traffic oifname "{DEV}" ip daddr @users ct state established,related return',
              f'add rule {TABLE} traffic oifname "{DEV}" drop']
    if cfg["lan"]:
        rules.append(f'add rule {TABLE} traffic iifname "{DEV}" ip saddr @lan ip daddr {cfg["lan"]} return')
    denied = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3"
    rules += [f'add rule {TABLE} traffic iifname "{DEV}" ip daddr {{ {denied} }} drop',
              f'add rule {TABLE} traffic iifname "{DEV}" ip saddr @users oifname "{wan}" return',
              f'add rule {TABLE} traffic iifname "{DEV}" drop',
              f'add rule {TABLE} outgoing iifname "{DEV}" oifname "{wan}" ip saddr @users masquerade']
    _nft("-f", "-", data="\n".join(rules) + "\n")


def _owned():
    if not SYS.exists():
        return False
    info = _json(OWNER)
    if (not info or info.get("ifindex") != (SYS / "ifindex").read_text().strip()
            or info["key"] != net.command("wg", "show", DEV, "public-key")):
        raise ValueError("Refusing to take over an existing interface")
    return True


def _stop():
    if _owned():
        net.command("ip", "link", "del", "dev", DEV)
    OWNER.unlink(missing_ok=True)
    _nft("-f", "-", data="destroy table " + TABLE + "\n")


def _sync(t, force=False):
    c = t[CLOUD][0]
    private = c["server-private-key"]
    subnet = ip.IPv4Network(c["network"])
    peers = [r for r in t[USER] if _active(r)]
    digest = hashlib.sha256(json.dumps([c["listen-port"], peers], sort_keys=True).encode()).hexdigest()
    create = not _owned()
    if create:
        _wan(c)
        links = json.loads(net.command("ip", "-j", "-4", "address", "show"))
        if (DEV in net.load()["links"] or any(subnet.overlaps(ip.IPv4Network((a["local"], a["prefixlen"]), strict=False))
              for link in links for a in link.get("addr_info", []))):
            raise ValueError("VPN network overlaps an existing interface")
    if not create and not force and _json(OWNER).get("digest") == digest:
        _guard(t, renew=True)
        return
    config = ["[Interface]", "PrivateKey = " + private, f'ListenPort = {c["listen-port"]}']
    for r in peers:
        config += ["[Peer]", "PublicKey = " + r["public-key"], "AllowedIPs = " + r["client-address"]]
    if create:
        net.command("ip", "link", "add", "dev", DEV, "type", "wireguard")
    guarded = False
    try:
        _guard(t)
        guarded = True
        # Do not include the private key in argv or subprocess diagnostics.
        cp = subprocess.run(["wg", "syncconf", DEV, "/dev/stdin"], input=("\n".join(config) + "\n").encode(),
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        if cp.returncode:
            raise ValueError("WireGuard configuration was rejected")
        if create:
            net.command("ip", "address", "add", f"{subnet[1]}/24", "dev", DEV)
            net.command("ip", "link", "set", DEV, "up")
        storage._write(OWNER, json.dumps({"key": _public(private), "ifindex": (SYS / "ifindex").read_text().strip(),
                                         "digest": digest}).encode())
    except Exception:
        if create:
            net.command("ip", "link", "del", "dev", DEV)
            if guarded:
                _nft("-f", "-", data="destroy table " + TABLE + "\n")
        raise


def _apply(t, previous):
    new, old = t[CLOUD][0], previous[CLOUD][0]
    if new["back-to-home-vpn"] and old["back-to-home-vpn"] and any(
            new[k] != old[k] for k in ("network", "endpoint", "interface", "listen-port")):
        raise ValueError("Disable home VPN before changing its network, interface, port or endpoint")
    try:
        if new["back-to-home-vpn"]:
            _sync(t, True)
        elif old["back-to-home-vpn"]:
            _stop()
        if new["back-to-home-vpn"] or new["ddns-enabled"]:
            provider.worker(__file__, DB.name)
        # Invalidate revoked grants synchronously, even if the same grant
        # is restored before the next worker cycle.
        _prune(t)
    except Exception:
        if old["back-to-home-vpn"]:
            _sync(previous, True)
        elif OWNER.exists():
            _stop()
        raise


def _share(row, size_only=False):
    # Read a single named managed file, never accept a filesystem path from a client.
    with files._directory() as directory:
        if directory is None:
            raise ValueError("File unavailable")
        with files._open(directory, row["path"]) as (fd, info):
            if size_only:
                return info.st_size
            data = os.read(fd, files.MAX_FILE + 1)
            if len(data) != info.st_size:
                raise ValueError("File changed during download")
            return data


def _available(t, row):
    return _active(row) and any(r["name"] == row["user"] and _active(r) and r["file-access-mode"] in ("read","read-write")
                                for r in t[USER])


INBOX = Path("/run/openros-home-inbox")
FORM_KEY = secrets.token_bytes(32)


def _grant(row,user):
    return hashlib.sha256(json.dumps([row,user],sort_keys=True).encode()).hexdigest()


def _inbox(row):
    return INBOX/row[".id"][1:]


def _pending(row,user):
    try:
        obj = json.loads(storage._read(_inbox(row),64<<10))
        if obj["grant"]==_grant(row,user) and 0<=time.monotonic()-obj["at"]<3600:
            return obj
    except FileNotFoundError:
        pass
    return None


def _prune(t):
    if not INBOX.is_dir():
        return
    users = {r["name"]:r for r in t[USER]}
    keep = {_inbox(r) for r in t[FILE] if t[CLOUD][0]["back-to-home-vpn"] and _available(t,r)
            and _pending(r,users[r["user"]])}
    for path in INBOX.iterdir():
        if re.fullmatch("[A-F0-9]{1,8}",path.name) and path not in keep:
            path.unlink(missing_ok=True)


def _review(verb,attrs):
    if set(attrs)!={".id","expected-sha256"}:
        raise ValueError("Select one share and supply its pending upload SHA256")
    with provider.locked(DB.name):
        t = DB.load()
        row = next((r for r in t[FILE] if r[".id"]==attrs[".id"]),None)
        if row is None:
            raise ValueError("Unknown share")
        user = next(u for u in t[USER] if u["name"]==row["user"])
        pending = _pending(row,user)
        if not pending:
            raise ValueError("No current upload")
        if attrs["expected-sha256"].lower()!=pending["digest"]:
            raise ValueError("Upload changed. Review the current digest and try again")
        out = {".id":row[".id"],"sha256":pending["digest"]}
        if verb in ("accept-upload","get-contents"):
            if not t[CLOUD][0]["back-to-home-vpn"] or not _available(t,row):
                raise ValueError("The share is no longer available")
            raw = base64.b64decode(pending["data"],validate=True)
            if hashlib.sha256(raw).hexdigest()!=pending["digest"]:
                raise ValueError("The pending data changed")
            if verb=="get-contents":
                return {**out,"contents":raw.decode()}
            name = "received-"+secrets.token_hex(10)+".txt"
            with files._directory(write=True) as directory:
                files._files(directory,"add",{"name":name,"contents":raw.decode()})
            out["name"] = name
        _inbox(row).unlink(missing_ok=True)
        return out


class Download(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self._serve(False)

    def do_HEAD(self):
        self._serve(True)

    def _authorize(self,prefix):
        t = DB.load()
        cfg = t[CLOUD][0]
        host = f'{ip.IPv4Network(cfg["network"])[1]}:{PORT}'
        if (not cfg["back-to-home-vpn"] or not _owned() or self.headers.get_all("Host")!=[host]):
            raise ValueError
        row = next(r for r in t[FILE] if self.path==prefix+r[".id"][1:] and _available(t,r))
        user = next(u for u in t[USER] if u["name"]==row["user"])
        addr = self.client_address[0]
        if str(ip.IPv4Interface(user["client-address"]).ip)!=addr:
            raise ValueError
        allowed = net.command("wg","show",DEV,"allowed-ips").splitlines()
        if not any(line.split()==[user["public-key"],addr+"/32"] for line in allowed):
            raise ValueError
        return row,user

    def _token(self,row,user,period):
        data = _grant(row,user)+"/"+str(period)
        return hmac.digest(FORM_KEY,data.encode(),"sha256").hex()

    def do_POST(self):
        try:
            lengths = self.headers.get_all("Content-Length",[])
            if (len(lengths)!=1 or self.headers.get("Transfer-Encoding") is not None
                    or self.headers.get_content_type()!="application/x-www-form-urlencoded"
                    or self.headers.get_all("Origin")!=["http://"+self.headers.get("Host","")]):
                raise ValueError
            length = net.number(lengths[0],1,files.MAX_FILE*3+128)
            raw = self.rfile.read(length)
            if len(raw)!=length:
                raise ValueError
            form = parse_qs(raw.decode("ascii"),strict_parsing=True,max_num_fields=2,errors="strict")
            if set(form)!={"token","contents"}:
                raise ValueError
            data = files._contents(form["contents"][0])
            with provider.locked(DB.name):
                row,user = self._authorize("/upload/")
                window = int(time.monotonic()/300)
                if (not row.get("allow-uploads",False) or user["file-access-mode"]!="read-write" or _pending(row,user)
                        or not any(hmac.compare_digest(form["token"][0].encode(),self._token(row,user,w).encode())
                                   for w in (window,window-1))):
                    raise ValueError
                _share(row,size_only=True)
                INBOX.mkdir(mode=0o700,exist_ok=True)
                metadata = {"grant":_grant(row,user),"at":time.monotonic(),"stamp":int(time.time()),
                            "digest":hashlib.sha256(data).hexdigest(),"size":len(data),"data":base64.b64encode(data).decode()}
                storage._write(_inbox(row),json.dumps(metadata).encode())
            self.send_response(303)
            self.send_header("Location","/files/"+row[".id"][1:])
            self.send_header("Cache-Control","no-store")
            self.send_header("Content-Length","0")
            self.end_headers()
        except (ValueError,OSError,StopIteration,subprocess.SubprocessError):
            self.send_error(403,"Upload unavailable")

    def _serve(self, head):
        try:
            index = self.path.startswith("/files/")
            prefix = "/files/" if index else "/share/"
            with provider.locked(DB.name):
                row,user = self._authorize(prefix)
                form = ""
                if index and row.get("allow-uploads",False) and user["file-access-mode"]=="read-write":
                    token = self._token(row,user,int(time.monotonic()/300))
                    form = ("<p>Upload awaiting review.</p>" if _pending(row,user) else
                            f'<form action="/upload/{row[".id"][1:]}" method="post">'
                            f'<input type="hidden" name="token" value="{token}">'
                            '<label>Return a separate text file, up to 32 KiB<br>'
                            '<textarea name="contents" rows="10" cols="55" maxlength="32768" required></textarea></label>'
                            '<p><button>Submit for review</button></p></form>')
                data = _share(row)
            self.send_response(200)
            if index:
                data = (f'<!doctype html><html lang="en"><meta charset="utf-8"><title>OpenROS file</title>'
                        f'<h1>{html.escape(row["path"])}</h1><p>{len(data)} bytes</p>'
                        f'<p>Expires {html.escape(row["expires"])}</p>'
                        f'<p><a href="/share/{row[".id"][1:]}">Download</a></p>{form}</html>').encode()
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
                # Keep Origin on the return form's same-origin POST.
                self.send_header("Referrer-Policy", "same-origin")
            else:
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", "attachment; filename*=UTF-8''" + quote(row["path"], safe=""))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if head:
                return
            self.wfile.write(data)
            if index:
                return
            with provider.locked("home-download"):
                counter = Path("/run/openros-home-download-" + row[".id"][1:])
                old = _json(counter)
                storage._write(counter, json.dumps({"count": old.get("count", 0)+1,
                              "bytes": old.get("bytes", 0)+len(data),
                              "time": datetime.now(timezone.utc).isoformat(timespec="seconds")}).encode())
        except (ValueError, OSError, StopIteration, subprocess.SubprocessError):
            self.send_error(404)


class Service(HTTPServer):
    slots = threading.BoundedSemaphore(4)

    def process_request(self,sock,address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(sock)
            return
        def expire():
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        def handle():
            timer = threading.Timer(6,expire)
            try:
                timer.start()
                self.finish_request(sock,address)
            except (OSError,ValueError):
                pass
            finally:
                timer.cancel()
                self.shutdown_request(sock)
                self.slots.release()
        try:
            threading.Thread(target=handle,daemon=True).start()
        except RuntimeError:
            self.slots.release()
            self.shutdown_request(sock)

    def server_bind(self):
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, DEV.encode() + b"\0")
        super().server_bind()

    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(2)
        return sock, address

    def handle_error(self, *args):
        pass


def _worker():
    server, renewal, endpoint = None, 0, None
    while True:
        try:
            if time.monotonic() >= renewal:
                with provider.locked("network"), provider.locked(DB.name):
                    t = DB.load()
                    c = t[CLOUD][0]
                    _prune(t)
                    enabled = c["back-to-home-vpn"]
                    if enabled:
                        _sync(t)
                    target = (str(ip.IPv4Network(c["network"])[1]), _json(OWNER).get("ifindex")) if (
                        enabled and any(_available(t, r) for r in t[FILE])) else None
                    if server and target != endpoint:
                        server.server_close()
                        server = None
                    if target and not server:
                        server = Service((target[0], PORT), Download)
                        server.timeout = 1
                        endpoint = target
                    storage._write(STATUS, json.dumps({"updated": time.monotonic(), "files": bool(server)}).encode())
                previous = _json(DNS)
                if c["ddns-enabled"] and not _delay(c,previous):
                    with provider.locked(DB.name):
                        if DB.load()[CLOUD][0] == c:
                            _update(c)
                renewal = time.monotonic() + 8
            if server:
                server.handle_request()
            else:
                time.sleep(1)
        except Exception:
            time.sleep(3)


def boot():
    with provider.locked(DB.name):
        c = DB.load()[CLOUD][0]
        if c["ddns-enabled"] or c["back-to-home-vpn"]:
            provider.worker(__file__, DB.name)


def check_detach(devices):
    if DB.path.exists():
        c = DB.load()[CLOUD][0]
        if (c["ddns-enabled"] or c["back-to-home-vpn"]) and c["interface"] in devices:
            raise ValueError("Disable home access and DDNS before detaching their WAN")


def change(path, verb, attrs):
    if path==FILE and verb in ("get-contents","accept-upload","discard-upload"):
        return _review(verb,attrs)
    if path == CLOUD and verb == "force-update":
        if attrs.keys() - {".id"}:
            raise ValueError("Force Update accepts no settings")
        with provider.locked(DB.name):
            return _update(DB.load()[CLOUD][0])
    if "server-private-key" in attrs or "old-path" in attrs or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported home access operation")
    with provider.locked("network"):
        def prepare(p, values):
            if p == CLOUD and "ddns-records" in values:
                values["ddns-records"] = ",".join(v.strip().upper() for v in values["ddns-records"].split(","))
            if p == CLOUD and values.get("back-to-home-vpn") and not DB.load()[CLOUD][0]["server-private-key"]:
                key = x25519.X25519PrivateKey.generate()
                raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
                values["server-private-key"] = base64.b64encode(raw).decode()
            if p == USER and verb == "add" and not values.get("client-address"):
                tables = DB.load()
                network = ip.IPv4Network(tables[CLOUD][0]["network"])
                used = {ip.IPv4Interface(user["client-address"]).ip for user in tables[USER]}
                address = next((a for a in network.hosts() if a != network[1] and a not in used), None)
                if not address:
                    raise ValueError("No free VPN client address")
                values["client-address"] = str(address) + "/32"
            if p == USER and "client-address" in values:
                values["client-address"] = str(ip.IPv4Interface(values["client-address"]))
            if p == FILE and "path" in values:
                _share(values, size_only=True)
                if verb == "set":
                    old = next(row for row in DB.load()[FILE] if row[".id"] == attrs[".id"])
                    if old["path"] != values["path"]:
                        values["old-path"] = old["path"]
        def rename(t,old,item):
            if path==USER and verb=="set" and "name" in attrs:
                former = next(u["name"] for u in old[USER] if u[".id"]==item[".id"])
                for f in t[FILE]:
                    if f["user"]==former:
                        f["user"]=item["name"]
        return DB.change(path, verb, attrs, apply=_apply, prepare=prepare,linked=rename)


def read(path):
    with provider.locked(DB.name):
        t = DB.load()
        c = t[CLOUD][0]
        status = _json(STATUS)
        fresh = time.monotonic() - status.get("updated", -60) < 25
        running = c["back-to-home-vpn"] and fresh and _owned()
        public = _public(c["server-private-key"]) if c["server-private-key"] else ""
        if path == CLOUD:
            try:
                addr = _wan(c) if c["interface"] else None
            except (ValueError, OSError, subprocess.SubprocessError):
                addr = None
            try:
                ipv6 = _wan6(c) if c["interface"] else None
            except (ValueError, OSError, subprocess.SubprocessError):
                ipv6 = None
            last = _json(DNS)
            if not c["ddns-enabled"] or last.get("revision") != _dns_revision(c):
                last = {}
            return [{"ddns-records": "A", **DB.public(path, c), "public-address": str(addr) if addr and addr.is_global else "",
                     "public-ipv6-address": str(ipv6) if ipv6 and ipv6.is_global else "",
                     "dns-name": c["record-name"], "ddns-status": last.get("status", "pending") if c["ddns-enabled"] else "disabled",
                     "ddns-last-attempt": last.get("stamp", ""), "ddns-next-in":int(_delay(c,last)) if last else "",
                     "ddns-failures":last.get("failures",0),
                     "vpn-peers": sum(_active(user) for user in t[USER]) if running else 0,
                     "vpn-status": "running" if running else "waiting for WAN or VPN" if c["back-to-home-vpn"] else "disabled",
                     "vpn-public-key": public, "vpn-interface": DEV if running else "", "vpn-port": c["listen-port"],
                     "vpn-dns-name": c["endpoint"]}]
        peers = {}
        if running and path == USER:
            for field in ("latest-handshakes", "transfer"):
                for line in net.command("wg", "show", DEV, field).splitlines():
                    pk, *values = line.split()
                    peers.setdefault(pk, {}).update(dict(zip(("last-handshake",) if field == "latest-handshakes"
                                                             else ("rx-bytes", "tx-bytes"), values)))
        rows = []
        for row in t[path]:
            if path == USER:
                stats = peers.get(row["public-key"], {})
                snippet = (f'[Interface]\nAddress = {row["client-address"]}\n# Set PrivateKey locally\n\n[Peer]\n'
                           f'PublicKey = {public}\nEndpoint = {c["endpoint"]}:{c["listen-port"]}\n'
                           'AllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n') if public and c["endpoint"] else ""
                handshake = int(stats.get("last-handshake") or 0)
                connected = _active(row) and handshake > 0 and 0 <= time.time() - handshake <= 180
                state = ("disabled" if row["disabled"] else "expired" if not _active(row)
                         else "VPN inactive" if not running else "recent handshake" if connected else "waiting")
                rows.append({**row, **stats, "active": connected, "expires-in": _remaining(row),
                             "shares": sum(f["user"] == row["name"] and _available(t, f) for f in t[FILE]),
                             "status": state, "client-config": snippet})
            else:
                counter = Path("/run/openros-home-download-" + row[".id"][1:])
                usage = _json(counter)
                state = ("disabled" if row["disabled"] else "expired" if not _active(row)
                         else "user unavailable" if not _available(t, row) else "VPN inactive" if not running
                         else "waiting" if not status.get("files") else "available")
                size = ""
                if state == "available":
                    try:
                        size = _share(row, size_only=True)
                    except (ValueError, OSError):
                        state = "file unavailable"
                base = f'http://{ip.IPv4Network(c["network"])[1]}:{PORT}'
                tag = row[".id"][1:]
                member = next(u for u in t[USER] if u["name"]==row["user"])
                pending = _pending(row,member) or {}
                rows.append({"allow-uploads":False,**row,"upload-pending":bool(pending),"upload-size":pending.get("size",""),
                             "upload-sha256":pending.get("digest",""),"uploaded-at":pending.get("stamp",""),
                             "file-direct-url": base + "/share/" + tag if state == "available" else "",
                             "file-share-url": base + "/files/" + tag if state == "available" else "",
                             "downloads": usage.get("count", 0), "transferred-bytes": usage.get("bytes", 0),
                             "last-download": usage.get("time", ""), "size": size, "expires-in": _remaining(row),
                             "status": state})
        return rows
