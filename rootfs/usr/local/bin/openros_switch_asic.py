# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Hardware-only switch ACLs using tc flower and the switchdev driver.

The physical switch ID and port name are part of the policy. A kernel
refusal is an error. No software filter is substituted for an ASIC ACL.
https://docs.kernel.org/networking/switchdev.html
https://man7.org/linux/man-pages/man8/tc-flower.8.html
https://man7.org/linux/man-pages/man8/tc-actions.8.html
https://github.com/torvalds/linux/blob/v6.12/drivers/net/ethernet/marvell/prestera/prestera_flower.c
"""
import hashlib
import ipaddress
import json
import re
import subprocess

import openros_network as net
import openros_switching as switching

EXTRA = ("?hw-offload #hw-priority hw-switch-id hw-port-id #hw-rate #hw-burst !hw-state "
         "#hw-chain #hw-goto #hw-icmp-type #hw-icmp-code hw-src-port-range hw-dst-port-range "
         "hw-src-mac-mask hw-dst-mac-mask")
FIELDS = tuple(key.lstrip("#") for key in EXTRA.split() if key.startswith(("#hw-", "hw-")))
MAC = re.compile(r"(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}")
ERRORS = (OSError,ValueError,subprocess.SubprocessError)


def l3_status():
    row = {".id":"*0","board":"local","source":"Linux main table","editable":False}
    failed = trapped = 0
    for family in ("4","6"):
        try:
            data = json.loads(net.command("ip","-"+family,"-j","-details","route","show","table","main"))
        except ERRORS:
            row["ipv"+family+"-offloaded"] = "unavailable"
            continue
        offloaded = 0
        for entry in data:
            flags = set(entry.get("flags",[]))
            for hop in entry.get("nexthops",[]):
                flags.update(hop.get("flags",[]))
            failed += int("offload_failed" in flags)
            trapped += int("trap" in flags)
            offloaded += int("offload" in flags and "offload_failed" not in flags)
        row["ipv"+family+"-offloaded"] = offloaded
    row.update({"offload-failed":failed,"trapped":trapped})
    return row


def _device(row):
    return net.name(row.get("src-ports",""))


def _binding(row):
    dev = _device(row)
    return (switching._value(dev,"phys_switch_id").lower() == row["hw-switch-id"].lower()
            and switching._value(dev,"phys_port_name") == row["hw-port-id"])


def _pref(row):
    return 16000 + net.number(row.get("hw-priority"),1,4095)


def _chain(row):
    return net.number(row.get("hw-chain", 0), 0, 2)


def _target(row):
    return net.number(row.get("hw-goto"), _chain(row) + 1, 2)


def _stage(row):
    return _device(row), row["hw-switch-id"].lower(), row["hw-port-id"], _chain(row)


def _port_range(value):
    pair = re.fullmatch(r"([0-9]{1,5})-([0-9]{1,5})", str(value))
    if not pair:
        raise ValueError("Expected a hardware port range such as 2000-2999")
    low, high = (net.number(part, 1, 65535) for part in pair.groups())
    if low >= high:
        raise ValueError("A port range needs two increasing endpoints")
    return f"{low}-{high}"


def _cookie(row):
    identity = {k:v for k,v in row.items() if k not in ("disabled","comment")}
    raw = json.dumps(identity,sort_keys=True,separators=(",",":")).encode()
    return hashlib.sha256(b"OpenROS switch ACL v1\0"+raw).hexdigest()[:32]


def _handle(row):
    return int(_cookie(row)[:7],16) or 1


def _rule(row):
    if not re.fullmatch("[a-fA-F0-9]{2,128}", row.get("hw-switch-id","")) or not re.fullmatch(
            r"[a-zA-Z0-9_.:-]{1,64}",row.get("hw-port-id","")):
        raise ValueError("Copy switch-id and port-id from the physical switch port")
    if not row.get("src-ports") or "," in row["src-ports"] or row.get("dst-ports"):
        raise ValueError("Select exactly one ingress port for an ASIC rule")
    _device(row)
    _pref(row)
    _chain(row)
    match = []
    family = row.get("mac-protocol") or ""
    if family not in ("","ip","ipv6","arp"):
        raise ValueError("Select ip, ipv6 or arp")
    for key,token in (("src-mac-address","src_mac"),("dst-mac-address","dst_mac")):
        mask = "hw-" + key[:3] + "-mac-mask"
        if mask in row and not row.get(key):
            raise ValueError("A hardware MAC mask needs its corresponding MAC address")
        if row.get(key):
            if not MAC.fullmatch(row[key]):
                raise ValueError("Invalid hardware MAC match")
            value = row[key]
            if mask in row:
                bits = row[mask]
                if not MAC.fullmatch(bits) or bits == "00:00:00:00:00:00":
                    raise ValueError("Specify a nonzero six-byte hardware MAC mask")
                if int(value.replace(":", ""), 16) & ~int(bits.replace(":", ""), 16):
                    raise ValueError("Clear the unmatched bits in the hardware MAC address")
                value += "/" + bits
            match.extend((token,value))
    for key,proto,token in (("ip-src","ip","src_ip"),("ip-dst","ip","dst_ip"),
                            ("ip6-src","ipv6","src_ip"),("ip6-dst","ipv6","dst_ip")):
        if row.get(key):
            prefix = ipaddress.ip_network(row[key], strict=False)
            if "%" in row[key] or family not in ("",proto) or (prefix.version==6) != (proto=="ipv6"):
                raise ValueError("Conflicting IP families in ASIC rule")
            family = proto
            match.extend((token,str(prefix)))
    protocol = row.get("ip-protocol")
    if protocol:
        allowed = {"ip":("udp","tcp","icmp"),"ipv6":("udp","tcp","ipv6-icmp")}
        if protocol not in allowed.get(family,()):
            raise ValueError("Select a compatible IPv4 or IPv6 protocol")
        match.extend(("ip_proto","icmpv6" if protocol=="ipv6-icmp" else protocol))
    for key,token in (("src-port","src_port"),("dst-port","dst_port")):
        span = "hw-" + key + "-range"
        if span in row and key in row:
            raise ValueError("Select either an exact port or a range in each direction")
        if key in row or span in row:
            if protocol not in ("tcp","udp"):
                raise ValueError("TCP or UDP required for a port match")
            match.extend((token,_port_range(row[span]) if span in row else str(net.number(row[key],1,65535))))
    if "hw-icmp-code" in row and "hw-icmp-type" not in row:
        raise ValueError("An ICMP code requires its message type")
    for field, token in (("hw-icmp-type","type"), ("hw-icmp-code","code")):
        if field in row:
            if protocol not in ("icmp", "ipv6-icmp"):
                raise ValueError("Select ICMP or IPv6 ICMP to match its type or code")
            match.extend((token, str(net.number(row[field], 0, 255))))
    if "lookup-vid" in row:
        match.extend(("vlan_id",str(net.number(row["lookup-vid"],1,4094))))
        if family:
            match.extend(("vlan_ethtype",family))
        family = "802.1Q"
    if not match and not family:
        raise ValueError("Specify at least one hardware match")
    action = row["action"]
    if action != "goto" and "hw-goto" in row:
        raise ValueError("hw-goto requires action=goto")
    if action != "police" and any(f in row for f in ("hw-rate", "hw-burst")):
        raise ValueError("Hardware rate and burst require action=police")
    if action == "goto":
        if _chain(row) == 2:
            raise ValueError("The last hardware chain requires a terminal action")
        operation = ["gact", "goto", "chain", str(_target(row))]
    elif action == "police":
        rate = net.number(row.get("hw-rate"),1,4000000000)
        burst = net.number(row.get("hw-burst"),1,1048576)
        operation = ["police","rate",str(rate)+"kbit","burst",str(burst)+"k","conform-exceed","drop/ok"]
    elif action in ("accept","drop","trap"):
        operation = ["gact","pass" if action=="accept" else action]
    else:
        raise ValueError("Select accept, drop, trap, goto with hw-goto, or police with hw-rate and hw-burst")
    return family or "all", ["flower","skip_sw",*match,"action",*operation,"cookie",_cookie(row)]


def validate(rows):
    reserved = set()
    active, targets = set(), set()
    for row in rows:
        if not row.get("hw-offload"):
            if any(f in row for f in FIELDS):
                raise ValueError("Hardware ACL properties require hw-offload=yes")
            continue
        _rule(row)
        slot = _device(row), _chain(row), _pref(row)
        if slot in reserved:
            raise ValueError("Use a unique ASIC priority in this port and chain")
        reserved.add(slot)
        if not row["disabled"]:
            active.add(_stage(row))
            if row["action"] == "goto":
                targets.add((*_stage(row)[:-1], _target(row)))
    if targets - active:
        raise ValueError("Enable the destination chain on the same physical port first")


def _show(dev):
    result = json.loads(net.command("tc","-j","-s","-d","filter","show","dev",dev,"ingress") or "[]")
    if not isinstance(result,list):
        raise ValueError("Invalid tc inventory")
    return result


def _classify(row,items):
    """Distinguish tc's protocol summary row from an actual owned filter."""
    found = None
    for entry in items:
        if int(entry.get("pref",0)) != _pref(row) or int(entry.get("chain",0)) != _chain(row):
            continue
        opts = entry.get("options") or {}
        if not opts:
            continue
        actions = opts.get("actions",[])
        if (entry.get("kind") != "flower" or len(actions) != 1 or
                str(actions[0].get("cookie","")).lower().removeprefix("0x") != _cookie(row) or
                int(str(opts.get("handle",0)),0) != _handle(row) or found):
            return "conflict",{}
        found = opts
    if not found:
        return "absent",{}
    action = found["actions"][0]
    stats = action.get("stats",action)
    hw = (found.get("skip_sw") is True and not found.get("not_in_hw") and not found.get("skip_hw")
          and (found.get("in_hw") is True or int(found.get("in_hw_count",0)) > 0))
    return ("offloaded" if hw else "offload unavailable"),stats


def _verify_chain(row, rows, items, chain, *, complete):
    """Do not link to someone else's rules or an incompletely restored table."""
    stage = (*_stage(row)[:-1], chain)
    owned = {_pref(r): r for r in rows if _stage(r) == stage}
    for entry in items:
        if int(entry.get("chain", 0)) != chain:
            continue
        if entry.get("kind") != "flower" or int(entry.get("pref", 0)) not in owned:
            raise ValueError("A foreign filter occupies this hardware chain")
    if not owned:
        raise ValueError("Missing hardware chain")
    for candidate in owned.values():
        state, _ = _classify(candidate, items)
        if not complete and state == "absent":
            continue
        if state != "offloaded" or not _address_supported(candidate):
            raise ValueError("Hardware chain has a missing, conflicting or unconfirmed rule")
        if complete and candidate["action"] == "goto":
            _verify_chain(candidate, rows, items, _target(candidate), complete=True)


def _address_supported(row):
    # Linux v6.12 Prestera admits FLOW_DISSECTOR_KEY_IPV6_ADDRS but
    # prestera_flower_parse() programs only IPv4 address match fields.
    # An in_hw bit alone cannot prove a prefix was compiled into TCAM.
    if not (row.get("ip6-src") or row.get("ip6-dst")):
        return True
    try:
        driver = (switching.SYS / _device(row) / "device" / "driver").resolve(strict=True).name
    except OSError:
        return False
    return bool(driver) and "prestera" not in driver.lower()


def annotate(rows):
    by_port = {}
    active = [r for r in rows if r.get("hw-offload") and not r["disabled"]]
    for row in rows:
        if not row.get("hw-offload"):
            continue
        state,stats = "disabled",{}
        if not row["disabled"]:
            try:
                if not _binding(row):
                    state = "device mismatch"
                else:
                    dev = _device(row)
                    if dev not in by_port:
                        by_port[dev] = _show(dev)
                    state,stats = _classify(row,by_port[dev])
                    if state == "offloaded" and not _address_supported(row):
                        state = "IPv6 address offload unverified"
                    if state == "offloaded" and row["action"] == "goto":
                        try:
                            _verify_chain(row,active,by_port[dev],_target(row),complete=True)
                        except ERRORS:
                            state = "destination chain not verified"
            except ERRORS:
                state = "unavailable"
        row.update({"hw-state":state,"packets":stats.get("packets",""),"bytes":stats.get("bytes","")})


def _remove(row):
    dev = _device(row)
    if not _binding(row):
        for candidate in switching.SYS.iterdir():
            if _binding({**row,"src-ports":candidate.name}):
                raise ValueError("The switch port has moved. Restore its original name before changing the ACL")
        return  # A replacement device cannot own the original port's classifier.
    state,_ = _classify(row,_show(dev))
    if state == "absent":
        return
    if state == "conflict":
        raise ValueError("A different filter occupies this priority")
    proto,_ = _rule(row)
    net.command("tc","filter","del","dev",dev,"ingress","protocol",proto,
                "chain",_chain(row),"pref",_pref(row),"handle",hex(_handle(row)),"flower")
    return True


def _install(row, rows):
    dev = _device(row)
    if not _binding(row):
        raise ValueError("Select a port with the exact physical switch and port identifiers")
    if not _address_supported(row):
        raise ValueError("IPv6 prefix offload cannot be trusted on Prestera or an unidentified driver")
    proto,rule = _rule(row)
    qdisc = json.loads(net.command("tc","-j","qdisc","show","dev",dev) or "[]")
    if any(q.get("ingress_block") or (q.get("options") or {}).get("ingress_block")
           for q in qdisc if q.get("kind") in ("clsact", "ingress")):
        raise ValueError("Use a dedicated ingress classifier for this switch port")
    if not any(q.get("kind") in ("clsact","ingress") for q in qdisc):
        net.command("tc","qdisc","add","dev",dev,"clsact")
    items = _show(dev)
    if _chain(row) or row["action"] == "goto":
        # A foreign, already-active jump could start sending other traffic
        # through a new target before the administrator enables our jump.
        seen = {int(entry.get("chain", 0)) for entry in items}
        if seen - {0, 1, 2}:
            raise ValueError("A separate classifier already uses this ingress port")
        for stage in seen:
            _verify_chain(row, rows, items, stage, complete=False)
    if row["action"] == "goto":
        _verify_chain(row, rows, items, _target(row), complete=True)
    state,_ = _classify(row,items)
    if state == "offloaded":
        return False
    if state != "absent":
        raise ValueError("Hardware ACL priority is occupied or no longer offloaded")
    net.command("tc","filter","add","dev",dev,"ingress","protocol",proto,
                "chain",_chain(row),"pref",_pref(row),"handle",hex(_handle(row)),*rule)
    try:
        if _classify(row,_show(dev))[0] != "offloaded":
            raise ValueError("Driver has not confirmed ASIC offload")
    except Exception:
        _remove(row)
        raise
    return True


def apply(previous,current,software):
    """Apply an ACL change under the network lock. Never flush a qdisc."""
    def live(rows):
        return {r[".id"]:r for r in rows if r.get("hw-offload") and not r["disabled"]}
    before,after = live(previous),live(current)
    changed = {_stage((before if key in before else after)[key]) for key in before.keys() ^ after.keys()}
    for key in before.keys() & after.keys():
        if _cookie(before[key]) != _cookie(after[key]):
            raise ValueError("Disable a hardware ACL before changing its match or action")
        rule = after[key]
        if rule["action"] == "goto" and (*_stage(rule)[:-1], _target(rule)) in changed:
            raise ValueError("Disable inbound hardware jumps before changing a destination chain")
    undo = []
    try:
        # Drop links before their targets, and restore targets first.
        for key in sorted(before.keys()-after.keys(), key=lambda k: _chain(before[k])):
            if _remove(before[key]):
                undo.append((_install, before[key], before.values()))
        for key in sorted(after.keys()-before.keys(),key=lambda k:(-_chain(after[k]),_pref(after[k]))):
            if _install(after[key], after.values()):
                undo.append((_remove, after[key]))
        software()
    except Exception as exc:
        failed = False
        for fn,*args in reversed(undo):
            try:
                fn(*args)
            except Exception:
                failed = True
        if failed:
            raise ValueError("Switch rollback incomplete. Inspect physical port ACL state") from exc
        raise
