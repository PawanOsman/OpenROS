# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Switch menu for OpenROS bridges and their attached Linux switchdev ports."""
import hashlib
import ipaddress as ip
import json
from pathlib import Path
import re

import openros_network as net
import openros_provider as provider
import openros_qos as qos
import openros_redundancy as bridge
import openros_storage as storage
import openros_switching as switching
import openros_switch_asic as asic

BASE = "interface/ethernet/switch"
PORT, ISOLATION, ACL, RULE, HOST, VLAN = (BASE+"/"+k for k in ("port","port-isolation","acl","rule","host","vlan"))
FDB, MDB = BASE+"/fdb/unicast-fdb", BASE+"/fdb/multicast-fdb"
POLICE, SHAPE, STATS = (BASE+"/qos/"+k for k in ("ingress-port-policer","shaper","qos-monitor"))
SWSET = BASE+"/settings"
PORT_ISO = PORT+"/port-isolation"
TABLE = "openros_switch"
SYS = Path("/sys/class/net")
SCHEMAS = {
    BASE: ("", "!name !type !ports !switch-id !vlan-filtering !stp !igmp-snooping !running"),
    SWSET: switching.SCHEMAS[switching.SETTINGS],
    PORT: ("set reset", "!name !switch !switch-id !port-id !default-vlan-id ?learning ?flood ?multicast-flood ?hairpin ?isolated !state !configured"),
    ISOLATION: ("set reset", "!name !switch ?forwarding-override forward-to !configured"),
    PORT_ISO: ("set reset", "!name !switch ?forwarding-override forward-to !configured"),
    ACL: (provider.EDIT+" move", "*switch src-ports dst-ports src-mac-address dst-mac-address mac-protocol #lookup-vid "
          "ip-src ip-dst ip6-src ip6-dst ip-protocol #src-port #dst-port *action ?disabled comment !bytes !packets " + asic.EXTRA),
    RULE: (provider.EDIT+" move", "*switch *ports src-mac-address dst-mac-address mac-protocol #vlan-id #vlan-priority src-address dst-address "
           "src-address6 dst-address6 protocol src-port dst-port #dscp *action ?disabled comment !bytes !packets"),
    HOST: ("add remove", "*switch *ports *mac-address #vlan-id comment !state !managed !active"),
    FDB: ("add remove", "*switch *port *mac-address #vlan-id comment !state !managed !active"),
    MDB: ("add remove", "*switch *port *address #vlan-id comment !state !managed !active"),
    VLAN: (provider.EDIT, "*+switch *+#vlan-id tagged untagged ?disabled comment !ports !dynamic !current-tagged !current-untagged"),
    POLICE: (provider.EDIT, "*port *#rate #burst !meter-unit ?disabled comment !packets !bytes"),
    SHAPE: ("add set remove enable disable", "*+port *rate ?disabled comment !name !state !packets !bytes !dropped"),
    STATS: ("", "!port !switch !rx-bytes !tx-bytes !rx-packets !tx-packets !rx-dropped !tx-dropped"),
}
HINTS = {
    BASE:"Linux bridges and physical switch IDs. Only a driver can offload forwarding to a switch ASIC.",
    SWSET:switching.HINTS[switching.SETTINGS],
    PORT:"Manage bridge learning, unknown unicast and multicast flooding, hairpin mode and isolation. Reset restores Linux bridge defaults.",
    ISOLATION:"When forwarding override is on, only the listed bridge ports can receive frames from this source. An empty list denies all forwarded traffic from this port.",
    ACL:"Bridge ACLs accept or drop forwarded frames. For physical ingress use hw-offload=yes with one source port, "
        "its switch-id and port-id, and a priority 1–4095. Hardware ACLs also support trap and police "
        "(hw-rate in kbit/s and hw-burst in KiB). On supported devices use MAC masks, port ranges, "
        "ICMP type/code and goto with hw-goto pointing to a higher hw-chain. Install the target first. "
        "Hardware ACLs cover local traffic too. No software fallback.",
    RULE:"Use drop or accept for comma-separated source ports on one managed bridge. Rules run after ACLs. "
         "A MAC address can have a mask, such as 02:00:00:00:00:00/FF:00:00:00:00:00, and a port can be a range.",
    POLICE:"Ingress rate and burst in KiB per second and KiB. Counters measure excess frames discarded by the bridge prerouting chain.",
    SHAPE:"Port egress rates use a shared queue tree root, for example 10M. This tab manages only switch shapers. Use the queue tree for child classes.",
    VLAN:"Shares the bridge VLAN database. Supply tagged and untagged port lists. Ingress PVID remains unchanged.",
}
HINTS[PORT_ISO] = HINTS[ISOLATION]
DEFAULTS = {ACL:{"disabled":True}, RULE:{"disabled":True}, POLICE:{"disabled":True,"burst":64}}
FLAGS = {"learning":"learning","flood":"flood","multicast-flood":"mcast_flood","hairpin":"hairpin","isolated":"isolated"}
LINUX_DEFAULT = {"learning":True,"flood":True,"multicast-flood":True,"hairpin":False,"isolated":False}
PORTS = (PORT,ISOLATION)
CLEARS = {ACL,RULE}
# RouterOS names the same matches differently in its two rule menus.
MATCHES = {"src-address":"ip-src","dst-address":"ip-dst","src-address6":"ip6-src","dst-address6":"ip6-dst",
           "protocol":"ip-protocol","vlan-id":"lookup-vid"}
ALIASES = {HOST:bridge.HOST, FDB:bridge.HOST, MDB:bridge.MDB, VLAN:switching.VLANS, SWSET:switching.SETTINGS}
MAP = {"switch":"bridge","vlan-id":"vid","port":"interface","address":"group"}


def _ports(value):
    if not value:
        return []
    result = [net.name(n) for n in value.split(",")]
    if len(set(result)) != len(result) or len(result)>128:
        raise ValueError("Specify each port once")
    return result


def _names(value):
    return "{ "+", ".join('"'+n+'"' for n in _ports(value))+" }"


def _mac(value):
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[a-fA-F0-9]{2}",value):
        raise ValueError("Use a six-byte MAC address")
    return value


def _mac_match(token, value):
    address, _, mask = value.partition("/")
    return f"{token} & {_mac(mask)} == {_mac(address)}" if mask else f"{token} {_mac(address)}"


def _port_match(value):
    first, _, last = str(value).partition("-")
    low, high = net.number(first,1,65535), net.number(last or first,1,65535)
    if low > high:
        raise ValueError("A port range needs increasing endpoints")
    return str(low) if low == high else f"{low}-{high}"


def _expr(row):
    row = {MATCHES.get(key,key):value for key,value in row.items()}
    result = ['meta ibrname "'+net.name(row["switch"])+'"']
    for field,token in (("ports","iifname"),("src-ports","iifname"),("dst-ports","oifname")):
        if row.get(field):
            result.append(token+" "+_names(row[field]))
    for key,token in (("src-mac-address","ether saddr"),("dst-mac-address","ether daddr")):
        if row.get(key):
            result.append(_mac_match(token,row[key]))
    family = row.get("mac-protocol","")
    if family not in ("","ip","ipv6","arp"):
        raise ValueError("Supported MAC protocols are ip, ipv6 and arp")
    if "lookup-vid" in row or "vlan-priority" in row:
        if "lookup-vid" in row:
            result.append("vlan id "+str(net.number(row["lookup-vid"],1,4094)))
        if "vlan-priority" in row:
            result.append("vlan pcp "+str(net.number(row["vlan-priority"],0,7)))
        if family or "dscp" in row or any(row.get(k) for k in ("ip-src","ip-dst","ip6-src","ip6-dst","ip-protocol")):
            raise ValueError("Specify a separate untagged rule for network-layer matches")
    if family:
        result.append("ether type "+family)
    for k,token in (("ip-src","ip saddr"),("ip-dst","ip daddr"),("ip6-src","ip6 saddr"),("ip6-dst","ip6 daddr")):
        if not row.get(k):
            continue
        prefix = ip.ip_network(row[k],strict=False)
        expected = "ipv6" if k.startswith("ip6") else "ip"
        if "%" in row[k] or (prefix.version==6)!=(expected=="ipv6") or family not in ("",expected):
            raise ValueError("Address family mismatch")
        family = expected
        result.append(token+" "+str(prefix))
    proto = row.get("ip-protocol","")
    if proto:
        if not re.fullmatch("tcp|udp|icmp|ipv6-icmp|[0-9]{1,3}",proto) or proto.isdecimal() and int(proto) > 255 or family=="arp":
            raise ValueError("Unsupported IP protocol")
        result.append("meta l4proto "+proto)
    for k,match in (("src-port","sport"),("dst-port","dport")):
        if k in row:
            if proto not in ("tcp","udp"):
                raise ValueError("Select TCP or UDP for a port match")
            result.append(f"{proto} {match} {_port_match(row[k])}")
    if "dscp" in row:
        if family not in ("ip","ipv6"):
            raise ValueError("Choose ip or ipv6 as the MAC protocol to match a DSCP value")
        result.append(f"{'ip6' if family=='ipv6' else 'ip'} dscp {net.number(row['dscp'],0,63)}")
    if row["action"] not in ("accept","drop"):
        raise ValueError("Use accept or drop")
    return " ".join(result)


def _validate(tables):
    asic.validate(tables[ACL])
    for path in (ACL,RULE):
        for row in tables[path]:
            if not row.get("hw-offload"):
                _expr(row)
    seen = set()
    for row in tables[POLICE]:
        if net.name(row["port"]) in seen:
            raise ValueError("One ingress policer per port")
        seen.add(row["port"])
        net.number(row["rate"],1,100000000)
        net.number(row["burst"],1,1048576)


# Settings are keyed by an existing bridge/port pair, never by a physical
# path supplied by the caller. Inventory rows use the same stable IDs.
DB_SCHEMAS = SCHEMAS.copy()
for key in PORTS:
    DEFAULTS[key] = {}
    DB_SCHEMAS[key] = (SCHEMAS[key][0], SCHEMAS[key][1].replace("!name !switch","*+name *+switch"))
DB = provider.Database("switch-chip",DB_SCHEMAS,DEFAULTS,set(),_validate)


def validate_settings(data):
    DB.validate_settings(data)
    for path in PORTS:
        for row in data["tables"][path]:
            net.name(row["name"])
            net.name(row["switch"])
            if path == ISOLATION:
                _ports(row.get("forward-to",""))


def _references(row):
    result = {row[k] for k in ("name","switch","port") if row.get(k)}
    for key in ("src-ports","dst-ports","ports","forward-to"):
        result.update(_ports(row.get(key,"")))
    return result


def check_detach(devices):
    import openros_switch_dcb as dcb
    import openros_switch_mirror as mirror
    dcb.check_detach(devices)
    mirror.check_detach(devices)
    if DB.path.exists() and any(_references(r) & set(devices) for group in DB.load().values() for r in group):
        raise ValueError("Remove dependent switch settings or rules before detaching ports")


def unset(tables, previous, row):
    """Forget what a change left empty. A number has no other way to say that it is not used."""
    for key in [key for key, value in row.items() if value == ""]:
        del row[key]


def flush():
    """Forget every learned address on the managed bridges. Static entries stay."""
    for name, item in net.load()["links"].items():
        if item["kind"] == "bridge":
            net.command("ip","link","set","dev",name,"type","bridge","fdb_flush")


def _bindings(tables):
    cfg = net.load()
    for path,group in tables.items():
        for row in group:
            sw = row.get("switch") or cfg["ports"].get(row.get("port"))
            if cfg["links"].get(sw,{}).get("kind") != "bridge":
                raise ValueError("Select a managed bridge")
            ports = _references({k:v for k,v in row.items() if k != "switch"})
            if any(cfg["ports"].get(n) != sw for n in ports):
                raise ValueError("Select ports belonging to this bridge")
            if path == ISOLATION and row["name"] in _ports(row.get("forward-to","")):
                raise ValueError("Exclude the source port from the destination list")
    return cfg


def _snapshot():
    tables = json.loads(net.command("nft","-j","list","tables","bridge"))["nftables"]
    if not any(x.get("table",{}).get("name")==TABLE for x in tables):
        return None,{}
    objects = json.loads(net.command("nft","-j","list","table","bridge",TABLE))["nftables"]
    if not any(x.get("chain",{}).get("name")=="openros_switch_v1" for x in objects):
        raise ValueError("The switch table belongs to another service")
    counters = {}
    for item in objects:
        rule = item.get("rule",{})
        for expr in rule.get("expr",[]):
            if "counter" in expr:
                counters[rule.get("comment")] = expr["counter"]
    return net.number(next(x["table"]["handle"] for x in objects if "table" in x),1,2**64-1),counters


def _commands(tables, exemptions):
    handle, counters = _snapshot()
    rows = []
    for row in tables[POLICE]:
        if not row["disabled"]:
            rows.append(("prerouting",row,f'iifname "{net.name(row["port"])}" limit rate over {row["rate"]} kbytes/second burst {row["burst"]} kbytes',"drop"))
    for row in tables[ISOLATION]:
        if row.get("forwarding-override"):
            match = f'iifname "{net.name(row["name"])}"'
            if row.get("forward-to"):
                match += " oifname != "+_names(row["forward-to"])
            rows.append(("forward",row,match,"drop"))
    for path in (ACL,RULE):
        rows += [("forward",r,_expr(r),r["action"]) for r in tables[path]
                 if not r["disabled"] and not r.get("hw-offload")]
    commands = [f"delete table bridge handle {handle}"] if handle else []
    if rows:
        commands += [f"create table bridge {TABLE}",f"add chain bridge {TABLE} openros_switch_v1"]
        for chain in ("prerouting","forward"):
            commands.append(f"add chain bridge {TABLE} {chain} {{ type filter hook {chain} priority -60; policy accept; }}")
        # This chain is exclusively for software ingress port policing.
        # Never return from the isolation/ACL chain or another table.
        for switch, ports, address in exemptions:
            commands.append(f'add rule bridge {TABLE} prerouting meta ibrname "{net.name(switch)}" '
                            f'iifname {_names(ports)} ether daddr {_mac(address)} return')
        for chain,row,match,action in rows:
            tag = "sw-"+row[".id"][1:]
            count = counters.get(tag,{})
            counter = "counter packets %d bytes %d"%(count.get("packets",0),count.get("bytes",0))
            commands.append(f'add rule bridge {TABLE} {chain} {match} {counter} {action} comment "{tag}"')
    return commands


def _compile(tables):
    import openros_switch_rules as rules
    exemptions = rules.ingress_exemptions(rules.DB.load()) if rules.DB.path.exists() else ()
    commands = _commands(tables, exemptions)
    if commands:
        net.command("nft","-f","-",stdin="\n".join(commands)+"\n")


def _set_port(row):
    if (SYS/row["name"]/"master").resolve().name != row["switch"]:
        raise ValueError("Bridge port attachment changed")
    values = [value for key,flag in FLAGS.items() if key in row for value in (flag,"on" if row[key] else "off")]
    if values:
        net.command("bridge","link","set","dev",row["name"],*values)


def port_id(bridge, name):
    return "*" + hashlib.sha256((bridge+"/"+name).encode()).hexdigest()[:8].upper()


def _live_ports():
    ports = net.load()["ports"]
    live = json.loads(net.command("bridge","-j","-d","link","show") or "[]")
    pvid = {entry["ifname"]:vlan["vlan"] for entry in json.loads(net.command("bridge","-j","vlan","show") or "[]")
            for vlan in entry["vlans"] if "PVID" in vlan.get("flags",[])}
    for current in live:
        name = current["ifname"]
        if name not in ports or ports[name] != current.get("master"):
            continue
        dev = SYS/name
        row = {".id":port_id(ports[name],name),"name":name,"switch":ports[name],"state":current.get("state",""),
               "switch-id":switching._value(name,"phys_switch_id"), "port-id":switching._value(name,"phys_port_name"),
               "default-vlan-id":pvid.get(name,0)}
        for key,flag in FLAGS.items():
            field = {"mcast_flood":"multicast_flood","hairpin":"hairpin_mode","flood":"unicast_flood"}.get(flag,flag)
            raw = switching._value(name,"brport/"+field)
            row[key] = raw=="1" if raw else current.get(flag) in (True, "on",1)
        yield row


def _fixed(path,verb,attrs):
    with provider.locked("switch-chip"):
        attrs = attrs.copy()
        ref = attrs.pop(".id",None)
        current = next((r for r in _live_ports() if r[".id"] == ref),None)
        if not current or "name" in attrs or "switch" in attrs or (verb=="reset")!= (not attrs):
            raise ValueError("Select an existing switch port")
        tables = DB.load()
        group = tables[path]
        item = next((r for r in group if r[".id"]==ref),None)
        if item:
            group.remove(item)
        base = {k:current[k] for k in (".id","name","switch")}
        row = {**(item or base), **attrs}
        if verb=="set":
            group.append(row)
        elif verb!="reset" or not item:
            raise ValueError("Choose one configured port")
        data = {"schema":1,"tables":tables}
        validate_settings(data)
        _bindings(tables)
        if path==PORT:
            _set_port(row if verb=="set" else {**base,**LINUX_DEFAULT})
        else:
            _compile(tables)
        try:
            net.atomic(DB.path,json.dumps(data,sort_keys=True))
        except OSError:
            if path==PORT:
                _set_port(current)
            else:
                _compile(DB.load())
            raise
        return {".id":ref,"configured":verb=="set"}


def _convert(path,row,reverse=False):
    mapping = MAP if path!=SWSET else {}
    if path==VLAN:
        mapping = {"switch":"bridge","vlan-id":"vlan-ids"}
    if path==HOST:
        mapping = {"switch":"bridge","ports":"interface","vlan-id":"vid"}
    if reverse:
        mapping = {v:k for k,v in mapping.items()}
    return {mapping.get(k,k):v for k,v in row.items()}


def _shapers():
    return [{**r,"port":r["parent"],"rate":r["max-limit"]} for r in qos.read(qos.TREE)
            if r.get("parent")==r.get("interface") and r["name"]=="switch-"+r["interface"]]


def read(path):
    if path in ALIASES:
        from openros_sections import read as get
        rows = [_convert(path,r,True) for r in get(ALIASES[path])]
        if path==VLAN:
            for row in rows:
                kind = "current-" if row.get("dynamic") else ""
                names = ",".join((row.get(kind+"tagged",""),row.get(kind+"untagged",""))).split(",")
                row["ports"] = ",".join(n for n in names if n and n!=row["switch"])
        return rows
    if path==BASE:
        from openros_files import _id
        cfg = net.load()
        result = []
        for name,item in cfg["links"].items():
            if item["kind"]!="bridge":
                continue
            ports = [k for k,v in cfg["ports"].items() if v==name]
            ids = {switching._value(k,"phys_switch_id") for k in ports} - {""}
            result.append({".id":_id("switch",name),"name":name,"type":"Linux bridge","ports":",".join(ports),
                           "switch-id":",".join(sorted(ids)),"running":(SYS/name/"bridge").exists(),
                           **{k:switching._value(name,"bridge/"+f) in ("1","2") for k,f in
                              (("stp","stp_state"),("igmp-snooping","multicast_snooping"),("vlan-filtering","vlan_filtering"))}})
        return result
    if path==SHAPE:
        return _shapers()
    if path==STATS:
        return [{**{"port":r["name"],"switch":r["switch"],".id":r[".id"]}, **{
            k:switching._value(r["name"],"statistics/"+k.replace("-","_")) for k in
            ("rx-bytes","tx-bytes","rx-packets","tx-packets","rx-dropped","tx-dropped")}} for r in _live_ports()]
    if path==PORT_ISO:
        path = ISOLATION
    saved = DB.read(path)
    if path in PORTS:
        records = {r[".id"]:r for r in saved}
        result = []
        for row in _live_ports():
            if path==ISOLATION:
                row = {**{k:row[k] for k in (".id","switch","name")},"forwarding-override":False,
                       "forward-to":"",**records.get(row[".id"],{})}
            result.append(dict(row,configured=row[".id"] in records))
        return result
    counts = _snapshot()[1] if any(not r["disabled"] and not r.get("hw-offload") for r in saved) else {}
    for row in saved:
        row.update(counts.get("sw-"+row[".id"][1:],{"packets":0,"bytes":0}))
        if path==POLICE:
            row["meter-unit"] = "KiB/s"
    if path==ACL:
        asic.annotate(saved)
    return saved


def _move(path,attrs,apply):
    """Place one rule before another. The first rule that matches a frame decides."""
    with provider.locked(DB.name):
        previous = DB.load()
        tables = {**previous,path:previous[path].copy()}
        rows = {r[".id"]:r for r in tables[path]}
        row, target = rows.get(attrs.get(".id")), attrs.get("destination","end")
        if not row or target != "end" and target not in rows:
            raise ValueError("Select a rule and a destination or end")
        if target != row[".id"]:
            tables[path].remove(row)
            tables[path].insert(len(tables[path]) if target=="end" else tables[path].index(rows[target]),row)
        apply(tables,previous)
        try:
            storage._write(DB.path,(json.dumps({"schema":1,"tables":tables},sort_keys=True)+"\n").encode())
        except OSError:
            apply(previous,tables)
            raise
        return {".id":row[".id"]}


def change(path,verb,attrs):
    if path in ALIASES:
        from openros_sections import _change
        return _convert(path,_change(ALIASES[path],verb,_convert(path,attrs)),True)
    if path==SHAPE:
        attrs = attrs.copy()
        if verb=="add":
            port = net.name(attrs.pop("port"))
            if port not in net.load()["ports"]:
                raise ValueError("Choose a managed switch port")
            attrs.update(name="switch-"+port,parent=port)
        elif not any(r[".id"]==attrs.get(".id") for r in _shapers()) or "port" in attrs:
            raise ValueError("Choose a switch shaper")
        if "rate" in attrs:
            attrs["max-limit"] = attrs.pop("rate")
        return qos.change(qos.TREE,verb,attrs)
    with provider.locked("network"):
        if path==PORT_ISO:
            path = ISOLATION
        if path in PORTS:
            return _fixed(path,verb,attrs)
        def apply(tables,previous):
            _bindings(tables)
            asic.apply(previous[ACL],tables[ACL],lambda: _compile(tables))
        if verb=="move":
            return _move(path,attrs,apply)
        return DB.change(path,verb,attrs,apply=apply,linked=unset)


def protect():
    if DB.path.exists():
        tables = DB.load()
        _bindings(tables)
        asic.apply([],tables[ACL],lambda: _compile(tables))


def boot():
    if DB.path.exists():
        for row in DB.load()[PORT]:
            _set_port(row)
