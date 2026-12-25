# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Neighbors that tell of themselves by MNDP, LLDP and CDP, and the announcements of this router. Off until chosen."""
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
from typing import NamedTuple

import openros_discovery_frames as frames
import openros_dns_static as names
import openros_network as net
import openros_provider as provider

PORT = 5678
SETTINGS = "ip/neighbor/discovery-settings"
SINGLE = {SETTINGS}
SCHEMAS = {SETTINGS: ("set", "discovery-interface-list discover-interval protocol mode ?lldp-med lldp-med-net-policy-vlan ?lldp-mac-phy-config"
                      " ?lldp-max-frame-size ?lldp-vlan-info ?add-dns-entries add-dns-entries-suffix !active-interfaces !neighbors")}
HINTS = {SETTINGS:"Use none to turn discovery off, management for the configured management address, or an interface list, with ! in front for every other interface. all, dynamic and static are built in. At most 64 interfaces take part. Nobody signs what neighbors tell of themselves. MNDP needs an IPv4 address on the interface, LLDP and CDP do not."}
CACHE = Path("/run/openros-neighbors.json")
BUILT_IN = {"all","dynamic","static","none"}
PROTOCOLS = ("cdp","lldp","mndp")
DEFAULT = {"discovery-interface-list":"none", "discover-interval":"30s", "mode":"tx-and-rx", "protocol":",".join(PROTOCOLS)}
# What a saved configuration names only when it differs.
MORE = {"lldp-med":True, "lldp-med-net-policy-vlan":"disabled", "lldp-mac-phy-config":False, "lldp-max-frame-size":False,
        "lldp-vlan-info":False, "add-dns-entries":False, "add-dns-entries-suffix":"lan"}
# So many neighbors are kept, of one interface and of all.
LINK_ROOM, ROOM = 128, 512


def _interval(row):
    from openros_script import ScriptError, seconds
    try:
        found = seconds(row["discover-interval"])
    except ScriptError:
        raise ValueError("discover-interval is not a time") from None
    if not 5 <= found <= 32767:
        raise ValueError("discover-interval can be 5s to 9h6m7s")
    return int(found)


def _spoken(row):
    return {word for word in re.split(r"[,\s]+",row["protocol"]) if word}


def _validate(t):
    row = t[SETTINGS][0]
    provider.label(row["discovery-interface-list"].removeprefix("!"))
    if row["discovery-interface-list"] == "!management":
        raise ValueError("management is an address, not a list. Choose an interface list to leave out")
    _interval(row)
    if _spoken(row) - set(PROTOCOLS) or row["mode"] not in ("tx-and-rx","tx-only","rx-only"):
        raise ValueError("Choose among cdp, lldp and mndp, with tx-and-rx, tx-only or rx-only")
    vlan = row.get("lldp-med-net-policy-vlan","disabled")
    if vlan != "disabled" and not (re.fullmatch(r"[0-9]{1,4}",vlan) and int(vlan) <= 4094):
        raise ValueError("lldp-med-net-policy-vlan is disabled or a VLAN from 0 to 4094")
    suffix = row.get("add-dns-entries-suffix","lan")
    if len(suffix) > 64:
        raise ValueError("add-dns-entries-suffix can have 64 characters")
    names.host(suffix,"add-dns-entries-suffix")


DB = provider.Database("discovery",SCHEMAS,{SETTINGS:DEFAULT},SINGLE,_validate)
validate_settings = DB.validate_settings


def _settings():
    from openros_management import management_config
    row = {**MORE,**DB.load()[SETTINGS][0]}
    if not DB.path.exists() and management_config().get("OPENROS_MNDP") == "1":
        row.update({"discovery-interface-list":"management","protocol":"mndp"})
    return row


def _members(name):
    """The interfaces of a list with the lists it includes, or with ! in front every other one."""
    from openros_firewall_rules import members
    from openros_sections import _load
    plain = name.removeprefix("!")
    if plain not in BUILT_IN and not any(row["name"] == plain for row in _load()["tables"].get("interface/list",[])):
        raise ValueError("Select management, none or an existing interface list")
    found = members({plain,"all"})
    return found[plain] if plain == name else found["all"]-found[plain]


class Link(NamedTuple):
    """What an interface tells of itself. v4 is its address with the network, and None where it has none."""
    name: str
    mac: bytes
    v4: object = None
    v6: object = None
    index: int = 0
    mtu: int = 1500
    master: str = ""
    kind: str = ""
    pvid: int = 0
    vlans: tuple = ()
    speed: tuple = ()


def _speed(name):
    """The speed of a cable, whether it is full duplex and whether both ends agree on it, or nothing."""
    from openros_hardware import _ethtool
    try:
        speed = int(Path("/sys/class/net",name,"speed").read_text())
        full = Path("/sys/class/net",name,"duplex").read_text().strip() == "full"
        return (speed,full,_ethtool(name).get("Auto-negotiation") == "on") if speed > 0 else ()
    except (OSError,ValueError):
        return ()


def _vlans(name):
    """The VLAN that untagged frames of a bridge port belong to."""
    for row in json.loads(net.command("bridge","-j","vlan","show","dev",name) or "[]"):
        for item in row.get("vlans",[]):
            if "PVID" in item.get("flags",[]):
                return item["vlan"]
    return 0


def _links(row, listen=None):
    from openros_management import management_config
    group = row["discovery-interface-list"]
    if group == "none":
        return {}
    query = group == "management"
    allowed = set() if query else _members(group)
    address = listen or management_config().get("OPENROS_LISTEN","127.0.0.1")
    # An interface that is left out can be there as an empty entry.
    result, found = {}, [dev for dev in json.loads(net.command("ip","-j","-d","addr","show","up")) if dev.get("ifname")]
    for dev in found:
        name = dev["ifname"]
        if (not query and name not in allowed) or "BROADCAST" not in dev["flags"]:
            continue
        if not re.fullmatch(r"(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}", dev.get("address","")):
            continue
        four = six = None
        for cfg in dev.get("addr_info",[]):
            own = ip.ip_interface((cfg["local"],cfg["prefixlen"]))
            if own.ip.is_loopback or own.ip.is_unspecified:
                continue
            if own.version == 6:
                six = own.ip if six is None or six.is_link_local else six
            elif four is None and cfg["prefixlen"] < 31 and (not query or cfg["local"] == str(address)):
                four = own
        if query and four is None or name in ("lo",):
            continue
        kind = dev.get("linkinfo",{}).get("info_kind","")
        if kind in ("dummy","vrf"):
            continue
        vlans = tuple((other["linkinfo"]["info_data"]["id"],other["ifname"]) for other in found
                      if other.get("link") == name and other.get("linkinfo",{}).get("info_kind") == "vlan") if row.get("lldp-vlan-info") else ()
        slave = dev.get("linkinfo",{}).get("info_slave_kind","")
        result[net.name(name)] = Link(name,bytes.fromhex(dev["address"].replace(":","")),four,six,dev.get("ifindex",0),dev.get("mtu",1500),
                                      dev.get("master","") if slave != "vrf" else "",kind,
                                      _vlans(name) if row.get("lldp-vlan-info") and slave == "bridge" else 0,vlans,
                                      _speed(name) if row.get("lldp-mac-phy-config") else ())
        if len(result) == 64:
            # The list all can hold more.
            break
    return result


def tlv(tag, data):
    return struct.pack(">HH",tag,len(data))+data


def _wired(links):
    """The interfaces that send and hear frames themselves. A bridge or a bond leaves that to its ports."""
    held = {link.master for link in links.values()}
    return {name for name in links if name not in held}


def _router(row):
    """What the router tells of itself on every interface."""
    version = Path("/etc/openros/version").read_text().strip()
    forwards = Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() == "1"
    bridges = any((folder / "bridge").exists() for folder in Path("/sys/class/net").iterdir())
    macs = sorted(folder.joinpath("address").read_text().strip() for folder in Path("/sys/class/net").iterdir()
                  if folder.joinpath("device").exists() and folder.joinpath("address").exists())
    return {"identity":socket.gethostname(), "version":version, "platform":"OpenROS", "description":f"OpenROS {version}",
            "interval":_interval(row), "enabled":forwards << 4 | bridges << 2, "chassis":bytes.fromhex(macs[0].replace(":","")) if macs else bytes(6)}


def build_packet(ifname, mac, address, seq=0, address6=None):
    version = Path("/etc/openros/version").read_text().strip().encode()[:128]
    fields = ((1,mac),(5,socket.gethostname().encode()[:128]),(7,version),(8,b"OpenROS"),
              (10,struct.pack("<I",int(time.monotonic()) & 0xffffffff)),(12,b"OpenROS x86-64"),
              (14,b"\x01"),(16,ifname.encode()),(17,address.packed),
              *(((15,address6.packed),) if address6 else ()))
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


def _known(config, data):
    """The neighbors by interface and hardware address, each with what all the protocols told. What MNDP says goes first."""
    now, found = time.monotonic(), {}
    if config["mode"] == "tx-only" or config["discovery-interface-list"] == "none":
        return found
    for entry in sorted(data["rows"],key=lambda entry: PROTOCOLS.index(entry["row"]["discovered-by"]),reverse=True):
        row, age = entry["row"], max(0,int(now-entry["last"]))
        if age >= entry["hold"] or row["discovered-by"] not in _spoken(config):
            continue
        # A bridge hears by MNDP the neighbor that its port hears by the others.
        key = row.get("ports","").rpartition(",")[2] or row["interface"], row["mac-address"]
        if key in found:
            old = found[key]
            old["discovered-by"] = ",".join(sorted((*old["discovered-by"].split(","),row["discovered-by"])))
            old["age"], old["hold"] = min(age,old["age"]), max(entry["hold"]-age,old["hold"])
            for name, value in row.items():
                if name == "ports" or old.get(name) in ("",None):
                    old[name] = value
        else:
            found[key] = {**row,"age":age,"hold":entry["hold"]-age}
    place = {name: at for at, name in enumerate(data["links"])}
    return dict(sorted(found.items(),key=lambda item: place.get(item[1].get("ports","").partition(",")[0] or item[1]["interface"],len(place))))


def named(config=None, data=None):
    """The names of the neighbors for the DNS service: (address, name, interface). A name is one word and gets the suffix."""
    config, data = config or _settings(), data or _cache()
    if not config["add-dns-entries"]:
        return []
    result = {}
    for row in _known(config,data).values():
        word, suffix = row.get("identity","").lower(), config["add-dns-entries-suffix"].lower()
        if names.LABEL.fullmatch(word):
            for key in ("ip-address","ipv6-address"):
                if row.get(key) and not ip.ip_address(row[key]).is_link_local:
                    result.setdefault((row[key],f"{word}.{suffix}"),row["interface"])
    return [(address,name,link) for (address,name),link in result.items()]


def neighbors(*, independent=False):
    """Retain independent link observations for Dude, including conflicting bindings."""
    with provider.locked("discovery"):
        config = _settings()
        data = _cache()
    rows = {}
    if independent:
        for entry in data["rows"]:
            for (_, mac), row in _known(config,{**data,"rows":[entry]}).items():
                if row.get("address"):
                    del row["hold"]
                    rows[row["interface"],row["address"],row["discovered-by"],mac] = {**row,"age-source":"announcement"}
    else:
        for (_, mac), row in _known(config,data).items():
            del row["hold"]
            rows[row["interface"],row.get("address") or mac] = row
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
        if not t[SETTINGS][0].get("add-dns-entries") or group == "none":
            names.NEIGHBORS.unlink(missing_ok=True)
        if group != "none":
            provider.worker(__file__,"discovery")
    def prepare(_,values):
        if "protocol" in values:
            spoken = _spoken(values)
            values["protocol"] = ",".join([*(word for word in PROTOCOLS if word in spoken),*sorted(spoken-set(PROTOCOLS))])
        if not DB.path.exists():
            now = _settings()
            for key in ("discovery-interface-list","protocol"):
                values.setdefault(key,now[key])
    return DB.change(path,verb,attrs,apply=apply,prepare=prepare)


def _listen(ifname):
    """A socket for MNDP on one interface."""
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


def _tell_names(row, data):
    """Give the DNS service the names of the neighbors, or none."""
    hold = 3*_interval(row)
    text = "".join(f"{address} {name} {hold} {link}\n" for address,name,link in named(row,data))
    if (names.NEIGHBORS.read_text() if names.NEIGHBORS.exists() else "") != text:
        net.atomic(names.NEIGHBORS,text)
        names.NEIGHBORS.chmod(0o644)


def _speak(sock, link, frame):
    try:
        sock.send(frame)
    except OSError:
        # The interface is down, or its cable is out.
        pass


def _hear(sock, name, links, seen, row):
    """Take what waits on a socket for frames, as much as one turn allows."""
    own = {link.mac for link in links.values()}
    for _ in range(32):
        try:
            data,(_,_,way,*_) = sock.recvfrom(frames.LARGEST)
        except OSError:
            return
        if way == frames.OUTGOING or data[6:12] in own or row["mode"] == "tx-only":
            continue
        found = frames.read(data)
        if not found:
            continue
        peer, hold = found
        key = name,peer["mac-address"],peer["discovered-by"]
        if not hold:
            seen.pop(key,None)
            continue
        peer.update({"interface":name,"address":peer.get("ip-address") or peer.get("ipv6-address",""),
                     **({"ports":f"{name},{links[name].master}"} if links[name].master else {})})
        if key in seen or len(seen) < ROOM and sum(other[0] == name for other in seen) < LINK_ROOM:
            seen[key] = {"row":peer,"last":time.monotonic(),"hold":hold}


def serve(force=False,listen=None):
    channels, seen, announced, doors, told = {}, {}, {}, {}, {}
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
                row,links = {**MORE,**DEFAULT},{}
            spoken = _spoken(row)
            if generation != (row,links):
                for s in (*channels,*doors):
                    s.close()
                # What was heard stays as long as its interface and its protocol take part.
                seen = {key:entry for key,entry in seen.items() if key[0] in links and entry["row"]["discovered-by"] in spoken}
                channels, announced, doors, told = {}, {}, {}, {}
                generation = (row,links)
            try:
                me = _router(row)
            except OSError:
                me = None
            for link in links:
                if "mndp" in spoken and links[link].v4 and link not in channels.values():
                    try:
                        channels[_listen(link)] = link
                    except OSError:
                        continue
            for link in _wired(links) - set(doors.values()) if spoken & {"cdp","lldp"} else ():
                try:
                    doors[frames.door(link)] = link
                except OSError:
                    continue
            refresh = now+2
        interval = _interval(row)
        send = row["mode"] != "rx-only"
        for s, name in doors.items():
            if send and me and now >= told.get(name,0):
                if "lldp" in spoken and links[name].kind != "vlan":
                    _speak(s,name,frames.lldp(links[name],me,row))
                if "cdp" in spoken:
                    _speak(s,name,frames.cdp(links[name],me))
                told[name] = now+interval
        for s, name in channels.items():
            if send and now >= announced.get(name,0):
                mac, address = links[name].mac, links[name].v4
                seq += 1
                try:
                    s.sendto(build_packet(name,mac,address.ip,seq,links[name].v6),(str(address.network.broadcast_address),PORT))
                except OSError:
                    pass
                announced[name] = now+interval
        if now >= save:
            seen = {k:v for k,v in seen.items() if now-v["last"]<v["hold"]}
            data = {"updated":now,"links":[name for name in links if name in {*channels.values(),*doors.values()}],"rows":list(seen.values())}
            if data["links"] or CACHE.exists():
                net.atomic(CACHE,json.dumps(data))
            _tell_names(row,data)
            save = now+2
        for s in select.select([*channels,*doors],[],[],.5)[0]:
            if s in doors:
                _hear(s,doors[s],links,seen,row)
                continue
            try:
                data,(source,sport) = s.recvfrom(1501)
            except OSError:
                continue
            name = channels[s]
            mac, address = links[name].mac, links[name].v4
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
                key = name,source,"mndp"
                if key in seen or len(seen) < ROOM and sum(other[0] == name for other in seen) < LINK_ROOM:
                    seen[key] = {"row":peer,"last":now,"hold":3*interval}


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
