# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bounded packet-header reporting for administrator-supplied PCAP files, and the settings of the live sniffer."""
import base64
from collections import Counter, defaultdict, deque
import hashlib
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import secrets
import socket
import struct
import subprocess
import sys
import time

import openros_files as files
import openros_provider as provider
import openros_storage as storage

TOOL = "tool/sniffer"
PACKET, CONNECTION, HOST, PROTO, QUICK = [TOOL + "/" + p for p in ("packet","connection","host","protocol","quick")]
RADIO = "interface/wireless/wireless-sniffer-settings"
WIFI = "interface/wifi/sniffer"
LEGACY = "interface/wireless/wireless-sniffed-packets"
SINGLE = {TOOL, RADIO}
SUMMARY = ("file-name capture-interface #file-limit #memory-limit ?memory-scroll !only-headers !streaming-enabled "
           "!status !format !records !retained !malformed !source-digest !elapsed-ms !error")
FRAME = ("!num !time !interface !direction !src-mac-address !dst-mac-address !vlan !src-address !src-port "
         "!dst-address !dst-port !protocol !ip-protocol !size !ip-packet-size !ip-header-size !dscp "
         "!ecn !fragment-offset !ttl !identification !tcp-flags !capture-interface")
FILTERS = ("mac-address src-mac-address dst-mac-address mac-protocol ip-address src-ip-address dst-ip-address "
           "ipv6-address src-ipv6-address dst-ipv6-address ip-protocol src-port dst-port vlan").split()
LIVE = (" source ?only-headers ?streaming-enabled streaming-server #streaming-port ?filter-stream filter-interface port cpu size "
        "#max-packet-size #quick-rows ?quick-show-frame !?running")
SCHEMAS = {
    TOOL: ("set start stop clear", SUMMARY.replace("!only-headers !streaming-enabled ", "")
           + " interface direction filter-operation " + " ".join(FILTERS) + LIVE),
    PACKET: ("", FRAME),
    CONNECTION: ("", "!src-address !src-port !dst-address !dst-port !ip-protocol !bytes !packets !resends !mss !capture-interface"),
    HOST: ("", "!address !rate !peak-rate !total !packets !sent !received !capture-interface"),
    PROTO: ("", "!protocol !ip-protocol !port !packets !bytes !share !capture-interface"),
    QUICK: ("", FRAME+" !src-mac !dst-mac"),
    RADIO: ("set start stop clear", SUMMARY+" interface ?multiple-channels ?receive-errors channel-time"),
    WIFI: ("", "!num !addr1 !addr2 !addr3 !size !type !ssid !time !interface !channel !signal-strength !rate !capture-interface !direction"),
    LEGACY: ("", "!time !interface !channel !signal-strength !rate !dst !src !type !size !error !interval !capture-interface !direction"),
}
DEFAULTS = {
    TOOL: {"file-name": "", "file-limit": 1000, "memory-limit": 100, "memory-scroll": True,
           "direction": "any", "filter-operation": "or", "interface": "trace"},
    RADIO: {"file-name": "", "file-limit": 4096, "memory-limit": 512, "memory-scroll": True,
            "interface": "trace", "multiple-channels": True, "receive-errors": False, "channel-time": "1s"},
}
HINTS = {k: "Offline header analysis only. Use .pcap or .pcapng in private diagnostics, or append .b64 for Files. "
         "For PCAPNG choose a zero-based section/interface such as 0/1, or all. Limits are KiB. Stop cancels analysis. Payloads are never returned."
         for k in SCHEMAS}
HINTS[RADIO] += " Use raw 802.11 or radiotap captures. Channel time groups records into intervals."
HINTS[TOOL] = ("Source interface captures live traffic. Filter Interface limits it to some interfaces and File Name also writes a "
               "PCAP file to private diagnostics. Source file analyzes a trace instead. " + HINTS[TOOL]
               + " Ethernet and Linux cooked captures. Direction requires cooked or Enhanced Packet metadata. Interface labels the input.")
HINTS[CONNECTION] += " A repeated TCP sequence with identical payload length is counted as a possible resend."
HINTS[HOST] += " Rates are bit/s over the retained sample. Peak rate uses one-second buckets."
RUN = Path("/run/openros-traces")
DLTS = {1, 113, 276}
PROTOCOL = {"icmp":1, "tcp":6, "udp":17, "gre":47, "esp":50, "icmpv6":58}
MACPROTO = {"ip":0x800, "ipv4":0x800, "arp":0x806, "ipv6":0x86dd}


def _number(s, maximum):
    if not s.isdecimal() or int(s)>maximum:
        raise ValueError("Filter number out of range")
    return int(s)


def _filter(row):
    rules = []
    for name in FILTERS:
        if not row.get(name):
            continue
        left = name.startswith("src-")
        right = name.startswith("dst-")
        tag = name[4:] if left or right else name
        targets = [("src-" if left else "dst-")+tag] if left or right else ["src-"+tag, "dst-"+tag]
        options = []
        for part in row[name].lower().split(","):
            value = part.strip()
            if tag == "mac-address":
                if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", value):
                    raise ValueError("Use colon-separated MAC addresses")
                options.append(value)
            elif tag in ("ip-address","ipv6-address"):
                n = ip.ip_network(value, strict=False)
                if n.version != (6 if tag.startswith("ipv6") else 4):
                    raise ValueError("Filter address family mismatch")
                targets = ["src-address"] if left else ["dst-address"] if right else ["src-address","dst-address"]
                options.append(n)
            elif tag in ("mac-protocol","ip-protocol"):
                targets = ["protocol" if tag=="mac-protocol" else tag]
                table = MACPROTO if tag=="mac-protocol" else PROTOCOL
                options.append(table[value] if value in table else _number(value,65535 if tag=="mac-protocol" else 255))
            else:
                if tag=="vlan":
                    targets = ["vlan"]
                m = 4095 if tag=="vlan" else 65535
                first, _, last = value.partition("-")
                a,b = _number(first,m), _number(last or first,m)
                if a>b:
                    raise ValueError("Reversed filter range")
                options.append(range(a,b+1))
        if len(options)>16:
            raise ValueError("Use at most 16 alternatives per filter")
        rules.append((targets,options))

    def matches(packet):
        if row["direction"]!="any" and row["direction"]!=packet.get("direction"):
            return False
        def rule(targets, options):
            for target in targets:
                if target not in packet:
                    continue
                v = packet[target]
                for candidate in options:
                    if isinstance(candidate, range):
                        if v in candidate:
                            return True
                    elif isinstance(candidate, (ip.IPv4Network,ip.IPv6Network)):
                        if ip.ip_address(v) in candidate:
                            return True
                    elif v==candidate:
                        return True
            return False
        return not rules or (all if row["filter-operation"]=="and" else any)(rule(*r) for r in rules)
    return matches


def _live(row):
    """Whether the sniffer listens to interfaces. Settings saved before it could name a file to analyze."""
    return (row.get("source") or ("file" if row["file-name"] else "interface")) == "interface"


def _validate(tables):
    for path, rows in tables.items():
        row = rows[0]
        if row.get("source", "") not in ("", "interface", "file"):
            raise ValueError("Choose interface or file as the source")
        if path==TOOL and _live(row):
            import openros_tools_sniffer as sniffer
            sniffer.validate(row)
            continue
        if row["file-name"] and not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,60}\.pcap(?:ng)?(?:\.b64)?", row["file-name"]):
            raise ValueError("Choose a simple PCAP or PCAPNG filename, optionally ending in .b64")
        provider.label(row["interface"])
        selected = row.get("capture-interface","all")
        if selected not in ("","all") and (not re.fullmatch(r"(?:0|[1-9]\d{0,5})/(?:0|[1-9]\d{0,2})",selected)
                or int(selected.split("/")[1])>255):
            raise ValueError("Choose all or a PCAPNG section/interface number, for example 0/1")
        if not 1<=row["file-limit"]<=4096 or not 1<=row["memory-limit"]<=2048:
            raise ValueError("Use 1–4096 KiB of input and 1–2048 KiB of header memory")
        if path==TOOL:
            if row["direction"] not in ("rx","tx","any") or row["filter-operation"] not in ("and","or"):
                raise ValueError("Choose rx, tx or any, and combine filters with and or or")
            _filter(row)
        elif not re.fullmatch(r"[1-9]\d{0,3}(?:ms|s)", row["channel-time"]):
            raise ValueError("Use a channel interval in milliseconds or seconds")


DB = provider.Database("traces", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _source(row):
    name = row["file-name"]
    limit = 1024*row["file-limit"]
    if name.endswith(".b64"):
        with files._directory() as directory:
            if directory is None:
                raise ValueError("Files unavailable")
            with files._open(directory, name) as (fd, st):
                data = base64.b64decode(b"".join(os.read(fd, st.st_size).split()), validate=True)
    else:
        parent = Path("/rw/diagnostics")
        st = parent.lstat()
        if st.st_uid or st.st_mode & 0o077 or parent.is_symlink() or not parent.is_dir():
            raise ValueError("Use a root-only diagnostics directory")
        file = parent/name
        st = file.lstat()
        if st.st_uid or st.st_mode & 0o077 or st.st_nlink!=1:
            raise ValueError("Choose a private trace file")
        data = storage._read(file,limit)
    if len(data)>limit:
        raise ValueError("Trace exceeds file limit")
    return data


NG = b"\x0a\x0d\x0d\x0a"


def _options(order, buf, sizes):
    # Keep only numeric metadata. Never carry packet comments, names or
    # optional decryption data into diagnostics, logs or command output.
    pos, result = 0, {}
    while pos < len(buf):
        kind, length = struct.unpack_from(order+"HH",buf,pos)
        pos += 4
        end = pos + ((length+3) & ~3)
        if end > len(buf) or kind==0 and (length or end!=len(buf)):
            raise ValueError("Invalid PCAPNG option")
        if kind in sizes:
            if kind in result or length!=sizes[kind]:
                raise ValueError("Invalid PCAPNG metadata")
            result[kind] = buf[pos:pos+length]
        pos = end
    return result


def _ng_records(data, radio):
    view = memoryview(data)
    pos, section, order, declared = 0,-1,None,None
    interfaces = []
    while pos<len(data):
        header = data[pos:pos+4]==NG
        if declared is not None and (pos>declared or (pos==declared)!=header):
            raise ValueError("Invalid PCAPNG section boundary")
        if header:
            order = {b"\x4d\x3c\x2b\x1a":"<", b"\x1a\x2b\x3c\x4d":">"}[data[pos+8:pos+12]]
        kind,length = struct.unpack_from(order+"II",view,pos)
        end = pos+length
        if length<12 or length%4 or end>len(data) or struct.unpack_from(order+"I",view,end-4)[0]!=length:
            raise ValueError("Invalid PCAPNG block length")
        body = view[pos+8:end-4]
        pos = end
        if header:
            major,minor,size = struct.unpack_from(order+"HHq",body,4)
            if major!=1 or minor not in (0,2) or size < -1 or size>=0 and (size%4 or end+size>len(data)):
                raise ValueError("Unsupported PCAPNG section")
            _options(order,body[16:],{})
            declared = None if size==-1 else end+size
            interfaces.clear()
            section += 1
        elif kind==1:
            link,_,snap = struct.unpack_from(order+"HHI",body)
            if len(interfaces)>=256:
                raise ValueError("Too many interfaces in PCAPNG section")
            opts = _options(order,body[8:],{9:1,14:8})
            power = opts.get(9,b"\x06")[0]
            scale = (2 if power&128 else 10)**(power&127)
            offset = struct.unpack(order+"q",opts[14])[0] if 14 in opts else 0
            interfaces.append((link,snap or 262144,scale,offset))
        elif kind==6:
            index,hi,lo,cap,size = struct.unpack_from(order+"IIIII",body)
            link,snap,scale,offset = interfaces[index]
            tail = 20+((cap+3)&~3)
            if cap>min(snap,size,262144) or size>1048576 or tail>len(body):
                raise ValueError("Malformed PCAPNG packet")
            opts = _options(order,body[tail:],{2:4})
            flags = struct.unpack(order+"I",opts[2])[0] if 2 in opts else 0
            direction = {1:"rx",2:"tx"}.get(flags&3)
            if link not in ({105,127} if radio else DLTS):
                continue
            stamp = offset + ((hi<<32)|lo)/scale
            yield stamp,size,link,body[20:20+cap],f"{section}/{index}",direction
        elif kind in (2,3):
            raise ValueError("Use enhanced packet blocks with timestamps")
    if declared is not None and declared!=pos:
        raise ValueError("Short PCAPNG section")


def _records(data, radio):
    if data.startswith(NG):
        yield from _ng_records(data,radio)
        return
    formats = {bytes.fromhex(magic):(endian,scale) for magic,endian,scale in (
        ("d4c3b2a1","<",1000000),("a1b2c3d4",">",1000000),("4d3cb2a1","<",1000000000),("a1b23c4d",">",1000000000))}
    order, scale = formats[data[:4]]
    major,minor,_,_,snap,link = struct.unpack_from(order+"HHIIII",data,4)
    link &= 0xffff
    if (major,minor)!=(2,4) or link not in ({105,127} if radio else DLTS):
        raise ValueError("Incompatible PCAP data link")
    pos = 24
    while pos<len(data):
        sec,frac,cap,size = struct.unpack_from(order+"IIII",data,pos)
        pos += 16
        if cap>min(snap,size,262144) or size>1048576 or pos+cap>len(data) or frac>=scale:
            raise ValueError("Malformed PCAP record")
        yield sec + frac/scale, size, link, memoryview(data)[pos:pos+cap],None,None
        pos += cap


def _word(buf, offset):
    return struct.unpack_from("!H",buf,offset)[0]


def _wired(buf, link):
    row = {}
    if link==1:
        row.update({"dst-mac-address":buf[:6].hex(":"), "src-mac-address":buf[6:12].hex(":")})
        proto,pos = _word(buf,12),14
    elif link==113:
        proto,pos = _word(buf,14),16
        row["direction"] = "tx" if _word(buf,0)==4 else "rx"
        if _word(buf,4)==6:
            row["src-mac-address"] = buf[6:12].hex(":")
    else:
        proto,pos = _word(buf,0),20
        row["direction"] = "tx" if buf[10]==4 else "rx"
        if buf[11]==6:
            row["src-mac-address"] = buf[12:18].hex(":")
    for _ in range(2):
        if proto not in (0x8100,0x88a8):
            break
        row["vlan"] = _word(buf,pos)&4095
        proto,pos = _word(buf,pos+2),pos+4
    row["protocol"] = proto
    b = buf[pos:]
    frag = 0
    if proto==0x800:
        header,size = (b[0]&15)*4,_word(b,2)
        if b[0]>>4!=4 or header<20 or size<header or len(b)<header:
            raise ValueError
        src,dst = bytes(b[12:16]),bytes(b[16:20])
        tc,ttl,protocol = b[1],b[8],b[9]
        frag = _word(b,6)&8191
        row["identification"] = _word(b,4)
    elif proto==0x86dd:
        if len(b)<40 or b[0]>>4!=6:
            raise ValueError
        header,size = 40,40+_word(b,4)
        src,dst = bytes(b[8:24]),bytes(b[24:40])
        tc,ttl,protocol = (_word(b,0)>>4)&255,b[7],b[6]
        for _ in range(8):
            if protocol not in (0,43,44,51,60) or frag:
                break
            if protocol==44:
                frag = _word(b,header+2)>>3
                row["identification"] = struct.unpack_from("!I",b,header+4)[0]
                ext = 8
            else:
                ext = (b[header+1]+2)*4 if protocol==51 else (b[header+1]+1)*8
            protocol,header = b[header],header+ext
            if header>min(size,len(b)):
                raise ValueError
    else:
        return row
    row.update({"src-address":str(ip.ip_address(src)), "dst-address":str(ip.ip_address(dst)),
                "dscp":tc>>2, "ecn":tc&3, "ttl":ttl, "fragment-offset":frag,
                "ip-header-size":header, "ip-packet-size":size, "ip-protocol":protocol})
    b = b[header:size]
    if not frag and protocol in (6,17) and len(b)>=4:
        row["src-port"],row["dst-port"] = _word(b,0),_word(b,2)
        if protocol==6 and len(b)>=20:
            offset = (b[12]>>4)*4
            if not 20<=offset<=size-header:
                raise ValueError
            row["tcp-flags"] = b[13]
            if size-header>offset:
                row["_seq"] = (struct.unpack_from("!I",b,4)[0],size-header-offset)
            i = 20
            while i<min(len(b),offset):
                if b[i]==0:
                    break
                if b[i]==1:
                    i+=1
                    continue
                if i+2>min(len(b),offset) or b[i+1]<2 or i+b[i+1]>min(len(b),offset):
                    break
                if b[i]==2 and b[i+1]==4:
                    row["_mss"] = _word(b,i+2)
                i+=b[i+1]
    return row

def _wireless(buf, link):
    r = {}
    if link==127:
        version,_,length,bits = struct.unpack_from("<BBHI",buf)
        if version or not 8<=length<=len(buf):
            raise ValueError
        pos,extended = 8,bits
        while extended & 0x80000000:
            extended = struct.unpack_from("<I",buf,pos)[0]
            pos+=4
            if pos>min(128,length):
                raise ValueError
        for idx,(align,n) in enumerate(((8,8),(1,1),(1,1),(2,4),(2,2),(1,1))):
            if not bits & (1<<idx):
                continue
            pos = (pos+align-1)//align*align
            if pos+n>length:
                raise ValueError
            if idx==1:
                r["error"] = bool(buf[pos]&64)
            if idx==2:
                r["rate"] = buf[pos]/2
            if idx==3:
                r["channel"] = struct.unpack_from("<H",buf,pos)[0]
            if idx==5:
                r["signal-strength"] = struct.unpack_from("b",buf,pos)[0]
            pos+=n
        buf = buf[length:]
    if len(buf)<10 or buf[0]&3:
        raise ValueError
    kind, subtype, ds = (buf[0]>>2)&3,buf[0]>>4,buf[1]&3
    r["type"] = {0:{0:"association",4:"probe request",5:"probe response",8:"beacon",10:"disassociation",
                       11:"authentication",12:"deauthentication"}.get(subtype,"management"),
                 1:"control",2:"data",3:"extension"}[kind]
    r["addr1"] = buf[4:10].hex(":")
    if kind==1:
        r["dst"] = r["addr1"]
        if subtype not in (12,13) and len(buf)>=16:
            r["addr2"] = r["src"] = buf[10:16].hex(":")
        return r
    if len(buf)<24 or ds==3 and len(buf)<30:
        raise ValueError
    r["addr2"],r["addr3"] = buf[10:16].hex(":"),buf[16:22].hex(":")
    r["dst"] = r["addr3"] if ds&1 else r["addr1"]
    r["src"] = buf[24:30].hex(":") if ds==3 else r["addr3"] if ds==2 else r["addr2"]
    if kind==0 and subtype in (5,8) and not buf[1]&64:
        pos = 36
        while pos+2<=len(buf):
            code,n = buf[pos],buf[pos+1]
            pos+=2
            if pos+n>len(buf):
                break
            if code==0 and n<=32:
                ssid = bytes(buf[pos:pos+n]).decode("utf-8","replace")
                if ssid.isprintable():
                    r["ssid"] = ssid
                break
            pos+=n
    return r


def _run(path, row, ticket):
    started = time.monotonic()
    data = _source(row)
    radio = path==RADIO
    if not radio:
        predicate = _filter(row)
    else:
        interval = row["channel-time"]
        seconds = int(interval[:-2])/1000 if interval.endswith("ms") else int(interval[:-1])
    count, malformed, used, selected = 0,0,0,0
    requested = row.get("capture-interface") or "all"
    if requested!="all" and not data.startswith(NG):
        raise ValueError("Capture interface selection needs PCAPNG")
    retain = deque()
    first,base = {},{}
    for count, (stamp,size,link,buf,source,direction) in enumerate(_records(data,radio),1):
        if count>100000 or time.monotonic()-started>20:
            raise ValueError("Trace processing limit")
        if count%64==0 and _status(path).get("ticket")!=ticket:
            return None
        if requested!="all" and requested!=source:
            continue
        selected += 1
        try:
            r = _wireless(buf,link) if radio else _wired(buf,link)
        except (ValueError,IndexError,struct.error):
            malformed+=1
            continue
        if source is not None:
            r["capture-interface"] = source
        if direction:
            r.setdefault("direction",direction)
        if radio:
            if r.get("error") and not row["receive-errors"]:
                continue
            if r.get("channel") is not None:
                first.setdefault(source,r["channel"])
            if not row["multiple-channels"] and r.get("channel")!=first.get(source):
                continue
            r["interval"] = int((stamp-base.setdefault(source,stamp))/seconds)
        elif not predicate(r):
            continue
        r.update({".id":"*%X"%count,"num":count,"size":size,"time":"%.6f"%stamp,"interface":row["interface"]})
        n = len(json.dumps(r).encode()) + 2
        if not row["memory-scroll"] and (used+n>row["memory-limit"]*1024 or len(retain)>=2048):
            break
        retain.append((n,r))
        used+=n
        while used>row["memory-limit"]*1024 or len(retain)>2048:
            used-=retain.popleft()[0]
    if data.startswith(NG) and not selected:
        raise ValueError("No supported Enhanced Packets")
    return {"status":"complete", "format":"pcapng" if data.startswith(NG) else "pcap",
            "source-digest":hashlib.sha256(data).hexdigest(), "records":count,
            "retained":len(retain), "malformed":malformed,"elapsed-ms":round(1000*(time.monotonic()-started)),
            "headers":[r for _,r in retain]}


def _view(path, headers):
    if path in (WIFI,LEGACY,PACKET,QUICK):
        keys = {s.lstrip("!") for s in SCHEMAS[path][1].split()} | {".id"}
        if path==QUICK:
            for r in headers:
                for k in ("src","dst"):
                    if k+"-mac-address" in r:
                        r[k+"-mac"] = r[k+"-mac-address"]
        return [{k:v for k,v in r.items() if k in keys} for r in headers]
    if any("capture-interface" in item for item in headers):
        # Separate interfaces can have unrelated clocks and duplicate traffic.
        groups = defaultdict(list)
        for item in headers:
            record = item.copy()
            groups[record.pop("capture-interface","")].append(record)
        result = []
        for source, group in groups.items():
            for record in _view(path,group):
                record["capture-interface"] = source
                record[".id"] = files._id(path,source+"/"+record[".id"])
                result.append(record)
        return result
    rows, sequences, buckets = {},set(),defaultdict(Counter)
    times = [float(r["time"]) for r in headers]
    duration = max(1,max(times)-min(times)) if times else 1
    total = sum(r["size"] for r in headers)
    for r in headers:
        size = r["size"]
        if path==HOST:
            for key,field in (("src-address","sent"),("dst-address","received")):
                if key not in r:
                    continue
                addr = r[key]
                item = rows.setdefault(addr,{"address":addr,"packets":0,"total":0,"sent":0,"received":0})
                item[field]+=size
                item["packets"]+=1
                item["total"]+=size
                buckets[addr][int(float(r["time"]))]+=size
        elif path==CONNECTION:
            if "src-address" not in r:
                continue
            fields = ("src-address","src-port","dst-address","dst-port","ip-protocol")
            key = tuple(r.get(k) for k in fields)
            item = rows.setdefault(key,{"packets":0,"bytes":0,**{k:r[k] for k in fields if k in r}})
            item["bytes"]+=size
            item["packets"]+=1
            if "_mss" in r:
                item["mss"] = r["_mss"]
            if "_seq" in r:
                token = key,tuple(r["_seq"])
                item["resends"] = item.get("resends",0)+int(token in sequences)
                sequences.add(token)
        else:
            key = (r["protocol"],r.get("ip-protocol",""),r.get("dst-port",""))
            item = rows.setdefault(key,{"protocol":key[0],"ip-protocol":key[1],"port":key[2],"packets":0,"bytes":0})
            item["packets"]+=1
            item["bytes"]+=size
    for key,r in rows.items():
        r[".id"] = files._id(path,str(key))
        if path==HOST:
            r.update({"rate":round(8*r["total"]/duration),"peak-rate":max(buckets[key].values())*8})
        if path==PROTO:
            r["share"] = "%.2f%%"%(100*r["bytes"]/max(total,1))
    return list(rows.values())


def _file(path):
    return RUN/("wireless" if path==RADIO else "wired")


def _save(path, state):
    RUN.mkdir(mode=0o700,exist_ok=True)
    storage._write(_file(path),json.dumps(state).encode())


def _status(path):
    try:
        return json.loads(storage._read(_file(path)))
    except FileNotFoundError:
        return {"status":"idle"}


def _worker(path, ticket):
    with provider.locked(DB.name):
        job = _status(path)
        if job["status"]!="queued" or job.get("ticket")!=ticket:
            return
        row = DB.load()[path][0]
        _save(path,{**job,"status":"analyzing"})
    try:
        result = _run(path,row,ticket)
    except (ValueError,KeyError,IndexError,OSError,struct.error):
        result = {"status":"failed","error":"Check the private trace, capture interface, format and size limits"}
    if result is not None:
        with provider.locked(DB.name):
            if _status(path).get("ticket")==ticket:
                _save(path,result)


def boot():
    DB.load()


def read(path):
    group = RADIO if path in (WIFI,RADIO,LEGACY) else TOOL
    with provider.locked(DB.name):
        if group==TOOL:
            row = DB.load()[TOOL][0]
            if _live(row):
                import openros_tools_sniffer as sniffer
                running = sniffer.status()["running"]
                if path==TOOL:
                    return [{**row, "source":"interface", "running":running, "status":"running" if running else "stopped"}]
                headers = [{k:v for k,v in item.items() if k!="raw"} for item in sniffer.packets()]
                names = dict(socket.if_nameindex())
                for item in headers:
                    item.update({".id":"*%X"%item["num"], "time":"%.6f"%item["time"],
                                 "interface":names.get(item["interface"],"")})
                return _view(path,headers)
        state = _status(group)
        headers = state.pop("headers",[])
        if path in SINGLE:
            state.pop("ticket",None)
            since = state.pop("since",None)
            if since and time.monotonic()-since>30:
                state.update(status="interrupted")
            return [{"capture-interface":"all",**DB.load()[group][0], **state,"only-headers":True,"streaming-enabled":False}]
    return _view(path,headers)


def change(path,verb,attrs):
    if path not in SINGLE:
        raise ValueError("Select trace settings")
    if verb=="set":
        def apply(tables, previous):
            if tables[path]!=previous[path]:
                _save(path,{"status":"idle"})
        return DB.change(path,verb,attrs,apply=apply)
    given = {k:v for k,v in attrs.items() if k!=".id"} if path==TOOL and verb=="start" else {}
    if {k:v for k,v in attrs.items() if k not in given} not in ({},{".id":"*1"}) or verb not in ("clear","start","stop"):
        raise ValueError("Select a trace operation")
    if path==TOOL:
        with provider.locked(DB.name):
            row = DB.load()[TOOL][0]
        if given.keys() - {"filter-interface","direction","filter-operation","port","cpu","size",*FILTERS} or given and not _live(row):
            raise ValueError("Start takes only filters")
        row = {**row,**given}
        if _live(row):
            import openros_tools_sniffer as sniffer
            {"start":lambda: sniffer.start(row), "stop":sniffer.stop, "clear":sniffer.clear}[verb]()
            return {".id":"*1","accepted":True}
    with provider.locked(DB.name):
        previous = _status(path)
        if verb=="clear":
            _save(path,{"status":"idle"})
        elif verb=="stop":
            if "ticket" in previous:
                _save(path,{"status":"stopped"})
        else:
            if "ticket" in previous and time.monotonic()-previous["since"]<30:
                raise ValueError("Already processing a trace")
            if not DB.load()[path][0]["file-name"]:
                raise ValueError("Select a private trace file")
            ticket = secrets.token_hex(8)
            _save(path,{"ticket":ticket,"since":time.monotonic(),"status":"queued"})
            try:
                subprocess.Popen([sys.executable, "-B", str(Path(__file__).resolve()), "--worker", path, ticket],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 env={"PATH":"/usr/local/bin:/usr/bin:/bin","LC_ALL":"C"}, start_new_session=True)
            except Exception:
                _save(path,{"status":"interrupted"})
                raise
    return {".id":"*1","accepted":True}


if __name__ == "__main__" and len(sys.argv) == 4 and sys.argv[1] == "--worker" and sys.argv[2] in SINGLE:
    _worker(sys.argv[2], sys.argv[3])
