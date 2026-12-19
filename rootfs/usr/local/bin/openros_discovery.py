# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Opt-in, link-scoped MNDP announcements and expiring local neighbor reports."""
import argparse
import hashlib
import ipaddress as ip
import json
from pathlib import Path
import re
import select
import socket
import struct
import subprocess
import sys
import time

import openros_network as net
import openros_provider as provider

PORT = 5678
SETTINGS = "ip/neighbor/discovery-settings"
SINGLE = {SETTINGS}
SCHEMAS = {SETTINGS: ("set", "discovery-interface-list discover-interval protocol mode !active-interfaces !neighbors")}
HINTS = {SETTINGS:"Use none to turn discovery off, management for the configured management address or a named static interface list. MNDP announcements are unauthenticated and restricted to selected local IPv4 networks."}
CACHE = Path("/run/openros-neighbors.json")
DEFAULT = {"discovery-interface-list":"none", "discover-interval":"30s", "mode":"tx-and-rx", "protocol":"mndp"}


def _interval(row):
    m = re.fullmatch(r"([0-9]{1,4})(s|m)?",row["discover-interval"])
    if not m:
        raise ValueError("Specify a discovery interval in seconds or minutes")
    return net.number(int(m[1]) * (60 if m[2] == "m" else 1),5,3600)


def _validate(t):
    row = t[SETTINGS][0]
    provider.label(row["discovery-interface-list"])
    _interval(row)
    if row["protocol"] != "mndp" or row["mode"] not in ("tx-and-rx","tx-only","rx-only"):
        raise ValueError("Choose MNDP with tx-and-rx, tx-only or rx-only")


DB = provider.Database("discovery",SCHEMAS,{SETTINGS:DEFAULT},SINGLE,_validate)
validate_settings = DB.validate_settings


def _settings():
    from openros_management import management_config
    row = DB.load()[SETTINGS][0]
    if not DB.path.exists() and management_config().get("OPENROS_MNDP") == "1":
        row["discovery-interface-list"] = "management"
    return row


def _members(name):
    from openros_sections import _load
    tables = _load()["tables"]
    if not any(row["name"] == name for row in tables.get("interface/list",[])):
        raise ValueError("Select management, none or an existing interface list")
    return {x["interface"] for x in tables.get("interface/list/member",[]) if x["list"] == name}


def _links(row, listen=None):
    from openros_management import management_config
    group = row["discovery-interface-list"]
    if group == "none":
        return {}
    query = group == "management"
    allowed = set() if query else _members(group)
    address = listen or management_config().get("OPENROS_LISTEN","127.0.0.1")
    result = {}
    for dev in json.loads(net.command("ip","-j","-4","addr","show","up")):
        name = dev["ifname"]
        if (not query and name not in allowed) or "BROADCAST" not in dev["flags"]:
            continue
        if not re.fullmatch(r"(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}", dev.get("address","")):
            continue
        for cfg in dev.get("addr_info",[]):
            if cfg["prefixlen"] >= 31 or query and cfg["local"] != str(address):
                continue
            interface = ip.IPv4Interface((cfg["local"],cfg["prefixlen"]))
            if interface.ip.is_loopback or interface.ip.is_unspecified:
                continue
            result[net.name(name)] = (interface,bytes.fromhex(dev["address"].replace(":","")))
            break
    if len(result)>64:
        raise ValueError("Discovery is limited to 64 interfaces")
    return result


def tlv(tag, data):
    return struct.pack(">HH",tag,len(data))+data


def build_packet(ifname, mac, address, seq=0):
    version = Path("/etc/openros/version").read_text().strip().encode()[:128]
    fields = ((1,mac),(5,socket.gethostname().encode()[:128]),(7,version),(8,b"OpenROS"),
              (10,struct.pack("<I",int(time.monotonic()) & 0xffffffff)),(12,b"OpenROS x86-64"),
              (14,b"\x01"),(16,ifname.encode()),(17,address.packed))
    return struct.pack("!HH",0,seq & 65535)+b"".join(tlv(k,v) for k,v in fields)


def _parse(data, sender, interface, mac):
    if not 14 <= len(data) <= 1500:
        return None
    pos, parts = 4, {}
    while pos < len(data):
        if pos+4 > len(data):
            return None
        tag,size = struct.unpack_from("!HH",data,pos)
        pos += 4
        if pos+size > len(data):
            return None
        parts.setdefault(tag,data[pos:pos+size])
        pos += size
    hardware = parts.get(1,b"")
    if len(hardware)!=6 or hardware in (mac,bytes(6)) or hardware[0]&1:
        return None
    item = {"address":str(sender),"ip-address":str(sender),"interface":interface,
            "mac-address":hardware.hex(":").upper(),"discovered-by":"mndp"}
    for key,field in ((5,"identity"),(7,"version"),(8,"platform"),(11,"software-id"),(12,"board-name"),(16,"interface-name")):
        value = parts.get(key,b"")[:128].decode("utf-8",errors="replace")
        item[field] = "".join(c for c in value if c.isprintable())
    if len(parts.get(10,b""))==4:
        item["uptime"] = int.from_bytes(parts[10],"little")
    if len(parts.get(14,b"")) == 1:
        item["unpacking"] = "none" if parts[14] == b"\x01" else str(parts[14][0])
    if len(parts.get(15,b""))==16:
        item["ipv6-address"] = str(ip.IPv6Address(parts[15]))
    return item


def _cache():
    try:
        data = json.loads(CACHE.read_text())
        if time.monotonic() - data["updated"] < 8:
            return data
    except (OSError,ValueError,KeyError):
        pass
    return {"links":[], "rows":[]}


def neighbors(*, independent=False):
    """Retain independent link observations for Dude, including conflicting bindings."""
    with provider.locked("discovery"):
        config = _settings()
        data = _cache()
    rows = {}
    if config["mode"] != "tx-only" and config["discovery-interface-list"] != "none":
        for entry in data["rows"]:
            row = entry["row"].copy()
            row["age"] = max(0,int(time.monotonic()-entry["last"]))
            if row["age"] < 3*_interval(config):
                key = row["interface"], row["address"]
                if independent:
                    key += ("mndp", row["mac-address"])
                    row["age-source"] = "announcement"
                rows[key] = row
    flags = ("-s", "-j") if independent else ("-j",)
    for item in json.loads(net.command("ip",*flags,"neigh","show")):
        if not item.get("dst") or not item.get("dev") or not item.get("lladdr"):
            continue
        target = ip.ip_address(item["dst"])
        mac = item["lladdr"].upper()
        kind = "arp" if target.version == 4 else "ndp"
        key = item["dev"], str(target)
        row = {"address":str(target), "interface":item["dev"], "mac-address":mac, "discovered-by":kind}
        if independent:
            if (target.is_unspecified or target.is_multicast or target.is_loopback
                    or not re.fullmatch(r"(?:[A-F0-9]{2}:){5}[A-F0-9]{2}", mac)
                    or int(mac[:2],16) & 1 or mac == "00:00:00:00:00:00"):
                continue
            key += (kind, mac)
            states = item.get("state", [])
            if states:
                row["state"] = (",".join(states) if isinstance(states, list) else str(states)).lower()
            for field, dest in (("updated", "age"), ("used", "last-used"), ("confirmed", "last-confirmed")):
                if type(item.get(field)) is int and item[field] >= 0:
                    row[dest] = item[field]
            if "age" in row:
                row["age-source"] = "kernel-update"
        rows.setdefault(key,row)
    for k,row in rows.items():
        row[".id"] = "*"+hashlib.sha256(repr(k).encode()).hexdigest()[:8].upper()
    return list(rows.values())


def read(path):
    with provider.locked("discovery"):
        row, data = _settings(), _cache()
    return [{**row,"active-interfaces":",".join(data["links"]),"neighbors":len(data["rows"])}]


def change(path,verb,attrs):
    def apply(t,old):
        group = t[SETTINGS][0]["discovery-interface-list"]
        if group not in ("none","management"):
            _members(group)
        CACHE.unlink(missing_ok=True)
        if group != "none":
            provider.worker(__file__,"discovery")
    def prepare(_,values):
        if not DB.path.exists():
            values.setdefault("discovery-interface-list",_settings()["discovery-interface-list"])
    return DB.change(path,verb,attrs,apply=apply,prepare=prepare)


def _listen(ifname):
    sock = socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,ifname.encode()+b"\0")
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1)
        sock.setsockopt(socket.IPPROTO_IP,socket.IP_TTL,1)
        sock.setblocking(False)
        sock.bind(("",PORT))
        return sock
    except BaseException:
        sock.close()
        raise


def serve(force=False,listen=None):
    channels, seen, announced = {}, {}, {}
    generation, refresh, save, seq = None,0,0,0
    while True:
        now = time.monotonic()
        if now >= refresh:
            try:
                with provider.locked("discovery"):
                    row = _settings()
                    if force and not DB.path.exists():
                        row["discovery-interface-list"] = "management"
                    links = _links(row,listen)
            except (ValueError,OSError,subprocess.SubprocessError):
                row,links = DEFAULT,{}
            if generation != (row,links):
                for s in channels:
                    s.close()
                channels, seen, announced = {}, {}, {}
                generation = (row,links)
            for link in links:
                if link not in channels.values():
                    try:
                        channels[_listen(link)] = link
                    except OSError:
                        continue
            refresh = now+2
        interval = _interval(row)
        send = row["mode"] != "rx-only"
        for s, name in channels.items():
            if send and now >= announced.get(name,0):
                address,mac = links[name]
                seq += 1
                try:
                    s.sendto(build_packet(name,mac,address.ip,seq),(str(address.network.broadcast_address),PORT))
                except OSError:
                    pass
                announced[name] = now+interval
        if now >= save:
            seen = {k:v for k,v in seen.items() if now-v["last"]<interval*3}
            if channels or CACHE.exists():
                net.atomic(CACHE,json.dumps({"updated":now,"links":sorted(channels.values()),"rows":list(seen.values())}))
            save = now+2
        for s in select.select(list(channels),[],[],.5)[0]:
            try:
                data,(source,sport) = s.recvfrom(1501)
            except OSError:
                continue
            name = channels[s]
            address,mac = links[name]
            sender = ip.IPv4Address(source)
            if (sender not in address.network or sender in
                    (address.ip,address.network.network_address,address.network.broadcast_address)):
                continue
            if data == bytes(4):
                if send and now >= announced.get(name,0)-interval+2:
                    announced[name] = 0
                continue
            if sport != PORT or row["mode"] == "tx-only":
                continue
            peer = _parse(data,sender,name,mac)
            if peer:
                key = name,source
                if key in seen or len(seen)<512:
                    seen[key] = {"row":peer,"last":now}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--enable",action="store_true")
    parser.add_argument("--listen",type=ip.IPv4Address)
    args = parser.parse_args()
    try:
        with provider.locked("discovery-worker",wait=False):
            if args.enable or _settings()["discovery-interface-list"] != "none":
                serve(args.enable,args.listen)
    except BlockingIOError:
        pass


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    serve()
