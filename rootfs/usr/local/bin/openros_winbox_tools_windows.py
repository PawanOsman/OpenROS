# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox windows of the Tools menu."""
import ipaddress
import socket
import time

import openros_tools_live as live
import openros_tools_sniffer as sniffer
import openros_tools_speed as speed
from openros_winbox_forms import (
    ABOUT, AUTOMATIC, BROKEN, ENABLE, F, LINE, NONE, Names, REMARK, T, W, apply, bounds, command, default, dynamic, negated, optional, pair,
    request_attrs, seconds, slug, static, tab, uptime,
)

# These commands measure and change nothing, so an account without the write policy may run them.
MEASURES = {"_needs": ("read", "test")}
LINKS, PROCESSORS = dynamic(20, 0), dynamic(24, 2)


def numbered(names):
    """A list of choices from {name: number}."""
    return static(**{f"n{number}": name for name, number in names.items()})


def able(mask):
    """Interfaces with a capability: 2 for ARP, 0x200 for an Ethernet address."""
    return dynamic(20, 0, pred={"type": "slot", "pred": {"type": "bitmap", "mask": mask, "value": mask}, "slot": "caps"})


def when(name, on, pred, **attrs):
    """A condition other fields refer to with on=."""
    return {"name": name, "type": "cond", **attrs, "c": [{"on": on, "pred": pred}]}


def one_of(*values):
    return {"type": "number", "value": list(values)}


def gridcell(name):
    return {"name": name, "type": "gridcell"}


def statusbar(*fields):
    return {"type": "statusbar", "c": list(fields)}


def plain(key):
    """A "decimal" is a plain number in these windows, where the encoder counts in tenths by default."""
    return lambda row: None if row.get(key) is None else row[key] / 10


def hexadecimal(key):
    return lambda row: None if row.get(key) is None else hex(row[key])


def number(attrs, key, fallback, low=0, high=NONE - 1):
    """A number of the request. An empty field, or one that says "none", gives the fallback."""
    value = int(attrs.get(key) or fallback)
    if value == NONE:
        return fallback
    if value != fallback and not low <= value <= high:
        raise ValueError(f"Use {low} to {high} for {key.replace('-', ' ')}")
    return value


def button(title, path, cmd, act, fields, **attrs):
    """A form with one button that hands its values to act(attrs)."""
    def press(msg, reply, row):
        apply(page, "run", request_attrs(page, msg, Names()), None)
    page = T(title, "doit", path, None, fields, cmd=cmd, run={cmd: press}, change=lambda verb, values, row: act(values), **attrs)
    return page


def console(path, attrs):
    from openros_management import execute
    rows, value = execute(path, attrs, encrypted=True)
    return value if value is not None else rows


def multiline(menu, **preset):
    """Changes of a menu that takes scripts of several lines, which the command parser refuses. New rows get the preset."""
    def change(verb, attrs, row):
        from openros_sections import change as act
        if verb == "add":
            attrs = {**preset, **attrs}
        elif row is not None:
            attrs = {".id": row[".id"], **attrs}
        return act(menu, verb, attrs)
    return change


def refuse(reason):
    def change(verb, attrs, row):
        raise ValueError(reason)
    return change


def shown(values, key):
    """read= for a property whose words differ from the choices of the field: {console word: choice}."""
    return lambda row: values.get(str(row.get(key)))


def stored(values, key):
    """write= for the same: the choice becomes the word the console uses."""
    words = {slug(choice): word for word, choice in values.items()}
    def write(value, attrs):
        if slug(value) not in words:
            raise ValueError(f"{value} is not available on OpenROS")
        attrs[key] = words[slug(value)]
    return write


def listed(key):
    """read= for a list that is sent when it is empty too. The encoder leaves out an empty text, but not a list without entries."""
    return lambda row: row.get(key) or ","


def worded(name, type, wire, key, words, **attrs):
    return F(name, type, wire, key, read=shown(words, key), write=stored(words, key), **attrs)


def interface(value):
    if not value:
        raise ValueError("Select an interface")
    return live.device(value)[0]


# ---- Ping ----
def _ping(task):
    """Send echo, ARP or neighbor requests until the client stops the command. Every request gets one row."""
    attrs, waiting, times, sent, lost = task.attrs, {}, [], 0, 0
    size, limit = number(attrs, "size", 56, 28, 65535), number(attrs, "count", 0, 1)
    pause = number(attrs, "interval", 1000, 10, 5000) / 1000
    address, link = live.target(attrs.get("address", ""), names=True)
    near = attrs.get("arp-ping") == "true" or attrs.get("nd-ping") == "true"
    if near:
        if (address.version == 4) != (attrs.get("arp-ping") == "true"):
            raise ValueError("ARP finds IPv4 addresses, neighbor discovery finds IPv6 addresses")
        probe = (live.Arp if address.version == 4 else live.Neighbor)(link or live.route(address))
    else:
        probe = live.Echo(address, link, attrs.get("src-address", ""), ttl=number(attrs, "ttl", 0, 1, 255),
                          dscp=number(attrs, "dscp", 0, 0, 63), whole=attrs.get("do-not-fragment") == "true")

    def answers(timeout):
        for found in probe.receive(timeout):
            if not near:
                yield found[0], {"host": str(found[1]), "size": found[2], "ttl": found[3], "status": found[4]}
            elif found[0] == address and waiting:
                yield next(iter(waiting)), {"host": str(address), "mac": found[1]}

    def report():
        done = len(times) + lost
        task.status = {"summary": f"{len(times)} of {sent} packets received", "loss": 100 * lost // done if done else 0}
        if times:
            task.status.update(min=min(times), avg=sum(times) / len(times), max=max(times))

    try:
        due = time.monotonic()
        while not task.stopped.is_set() and (waiting or not limit or sent < limit):
            now = time.monotonic()
            for seq in [seq for seq, start in waiting.items() if now - start > max(1, pause)]:
                del waiting[seq]
                lost += 1
                task.row({"seq": seq, "host": str(address), "time": "timeout", "status": "timeout"})
                report()
            if now >= due and (not limit or sent < limit):
                refused, seq = probe.ask(address) if near else probe.send(sent & 0xFFFF, size), sent & 0xFFFF
                sent, due = sent + 1, max(due + pause, now)
                if refused:
                    lost += 1
                    task.row({"seq": seq, "host": str(address), "status": refused})
                    report()
                else:
                    waiting[seq] = time.monotonic()
            for seq, row in answers(max(0.001, min(0.1, due - time.monotonic()))):
                if seq in waiting:
                    elapsed = (time.monotonic() - waiting.pop(seq)) * 1000
                    if row.get("status"):
                        lost += 1
                    else:
                        times.append(elapsed)
                    task.row({"seq": seq, "time": elapsed, **row})
                    report()
    finally:
        probe.close()


def either(name, four, six, key=None, **attrs):
    """An address of either family in two fields of the protocol."""
    return F(name, "union", None, key, [F("", "ipaddr", four), F("", "ip6addr", six)], **attrs)


def spent(name, wire, key, **attrs):
    return F(name, "fixedpoint", wire, key, **{"def": NONE}, opt=1, postfix="ms", **attrs)


PING = command("Ping", "query", (22,), _ping, autoscroll=1, autolimit=1000, **MEASURES, request=[
    tab("General"),
    F("Ping To", "addr", "m16", "address", allow="46v%Dm", req=1, values=dynamic(10, 1)),
    F("ARP Ping", "bool", "bb", "arp-ping"),
    F("ND Ping", "bool", "b17", "nd-ping"),
    F("Packet Count", "number", "u11", "count", opt=1),
    F("Interval", "number", "u2", "interval", **{"def": 1000}, min=10, max=5000, postfix="ms"),
    tab("Advanced"),
    either("Src. Address", "u9", "af", "src-address", opt=1),
    F("Packet Size", "number", "u3", "size", **{"def": 56}, min=28, max=65535),
    F("TTL", "number", "u5", "ttl", max=255, opt=1),
    F("DSCP", "number", "u12", "dscp", max=63, opt=1),
    F("Dont Fragment", "bool", "b4", "do-not-fragment"),
], status=[statusbar(
    F("", "string", "s68", "summary", cols=20),
    F("", "integer", "u67", "loss", **{"def": NONE}, opt=1, postfix="% packet loss"),
    spent("Min", "u64", "min", scale=1000), spent("Avg", "u65", "avg", scale=1000), spent("Max", "u66", "max", scale=1000),
)], c=[
    F("Seq #", "number", "uf", "seq", width=45),
    F("Host", "tuple", c=[either("", "u1", "ae", "host", opt=1), F("", "macaddr", "r8", "mac", opt=1)], sep="-", width=150),
    F("Time", "enm", "u7", "time", [F("", "fixedpoint", scale=1000)], **{"def": NONE}, postfix="ms",
      values=static(n4294967295="timeout"), width=50),
    F("Reply Size", "number", "u3", "size", opt=1, width=60),
    F("TTL", "number", "u5", "ttl", opt=1, width=35),
    F("Status", "string", "se", "status", width=100),
])


# ---- Traceroute ----
def _traceroute(task):
    attrs, names = task.attrs, {}
    # The list is short and every hop changes each second, so the client gets all of it every time.
    task.page = {key: value for key, value in task.page.items() if key != "autoscroll"}
    address, link = live.target(attrs.get("address", ""), names=True)
    udp, resolve = attrs.get("protocol") == "udp", attrs.get("use-dns") == "true"

    def label(host):
        if resolve:
            if host not in names:
                names[host] = live.reverse(host)
            if names[host]:
                return names[host]
        # IPv4 travels in the field for IPv6 addresses.
        return str(host) if host.version == 6 else "::ffff:" + str(host)

    for hops in live.trace(address, task.stopped, link, attrs.get("src-address", ""),
                           port=number(attrs, "port", 33434, 1, 65535) if udp else 0, size=number(attrs, "size", 56, 28, 1500),
                           timeout=number(attrs, "timeout", 1000, 20, 3000) / 1000, count=number(attrs, "count", 0, 1),
                           limit=number(attrs, "max-hops", 30, 1, 255), dscp=number(attrs, "dscp", 0, 0, 63)):
        rows = {}
        for ttl, hop in enumerate(hops, 1):
            done, top = hop.sent - len(hop.waiting), max(hop.times, default=0) or 1
            history = list(enumerate(hop.history))[-20:]
            rows[ttl] = {
                "host": ",".join(map(label, hop.hosts[:8])), "loss": 100 * (done - len(hop.times)) / done if done else 0,
                "sent": hop.sent, "last": hop.last if hop.last in (None, "timeout") else hop.last * 1000, "status": hop.status,
                "history": [part for index, value in history for part in (index, 101 if value is None else round(100 * value / top))],
                **hop.spread()}
        task.rows = rows


def _spread(name, wire, key, first=False):
    # Four columns share one "is known" bit. The first of them carries it.
    child = F("", "fixedpoint", wire, None if first else key, scale=10)
    return F(name, "opt", "b14", key if first else None, [child], width=50)


TRACEROUTE = command("Traceroute", "query", (26,), _traceroute, autoscroll=1, **MEASURES, request=[
    gridcell("Basic"),
    F("Traceroute To", "addr", "m13", "address", allow="46viD", req=1),
    F("Packet Size", "number", "u5", "size", **{"def": 56}, min=28, max=1500),
    F("Timeout", "number", "u3", "timeout", **{"def": 1000}, min=20, max=3000, postfix="ms"),
    F("Protocol", "enm", "u7", "protocol", **{"def": 0}, values=static("icmp", "udp")),
    F("Port", "number", "u4", "port", **{"def": 33434}, min=1, max=65535, on="udp"),
    F("Use DNS", "bool", "be", "use-dns"),
    gridcell("Advanced"),
    F("Count", "number", "uf", "count", **{"def": NONE}, min=1, max=NONE - 1, opt=1),
    F("Max Hops", "number", "u10", "max-hops", **{"def": NONE}, min=1, max=255, opt=1),
    LINE,
    either("Src. Address", "u8", "ab", "src-address", opt=1),
    F("DSCP", "number", "u6", "dscp", max=63, opt=1),
    when("udp", "Protocol", one_of(1)),
], status=[statusbar(F("", "string", "s17", "summary"))], c=[
    F("Hop", "number", "ufe0001", width=45),
    F("Host", "multi", "M1", "host", [F("", "union", c=[F("", "ip6addr", "a1", allowipv4=1), F("", "string", "s2")], single=1)],
      width=150),
    F("Loss", "fixedpoint", "ue", "loss", inlinepostfix=1, postfix="%", scale=10, width=45),
    F("Sent", "number", "uf", "sent", width=50),
    F("Last", "enm", "u3", "last", [F("", "fixedpoint", postfix="ms", scale=10)], ro=1,
      values=static(n4294967295="timeout"), width=50),
    _spread("Avg.", "u10", "avg", first=True), _spread("Best", "u11", "best"), _spread("Worst", "u12", "worst"),
    _spread("Std. Dev.", "u13", "deviation"),
    F("History", "graph", colors=[{"color": color, "level": level} for color, level in (
        ("#ff9800", 25), ("#89b66d", 50), ("#59d1cb", 75), ("#39b2e1", 100), ("#ff0000", 101))], curves=[], max=100,
      model=dict(F("", "multinumber", "U15", "history", [F("", "number")]), name=""), width=85),
    F("Status", "string", "sd", "status", width=140),
])


# ---- Torch ----
# What the filters of Torch hold when they let everything pass.
ANYTHING = {"", "all", "any", "0.0.0.0/0", "::/0"}
ETHERNET = numbered({"all": 3, "802.2": 4, "loop": 96, "ip": 2048, "arp": 2054, "rarp": 32821, "vlan": 33024, "ipx": 33079,
                     "ipv6": 34525, "pppoe discovery": 34915, "pppoe": 34916})
CARRIED = {"icmp": 1, "igmp": 2, "ggp": 3, "ip-encap": 4, "tcp": 6, "egp": 8, "pup": 12, "udp": 17, "ipsec": 50, "ospf": 89}
SERVICES = numbered(sniffer.SERVICES)


def _torch(task):
    attrs = {key: value for key, value in task.attrs.items() if value not in ANYTHING}
    link, keep = interface(attrs.pop("interface", "")), seconds(attrs.pop("timeout", "3s"))
    for rows in sniffer.torch(link, attrs, task.stopped, keep):
        task.status = {key: sum(row[key] for row in rows.values()) for key in ("tx", "rx", "tx-packets", "rx-packets")}
        task.rows = dict(rows)


def _filter(name, flag, child, invert=None):
    child = dict(child, name=name)
    key = child.pop("_key")
    return optional(name + " ", flag, negated(invert, child) if invert else child, key, **{"def": 1})


def _any(wire, key, everything, name, values=None, **attrs):
    everything = static(**{f"n{everything}": name})
    return F("", "enm", wire, key, [F("", "number", **attrs)], values=pair(values, everything) if values else everything,
             **{"def": int(next(iter(everything["map"])))})


def _end(name, four, six, wire, port, key):
    """One end of a flow: address and port in one column."""
    return F(name, "tuple", sep=":", width=160, c=[
        either(name + " Address", four, six, key + "-address", opt=1, single=1),
        F(name + " Port", "number", wire, key + "-port", opt=1, values=port)])


TORCH = command("Torch", "query", (45, 5), _torch, start=1, cancel=2, **MEASURES, request=[
    gridcell("Basic"),
    F("Interface", "enm", "u1", "interface", values=LINKS),
    F("Entry Timeout", "interval", "ufe0011", "timeout", **{"def": 3000}, min=1000, max=3600000, postfix="s", scale=1000),
    gridcell("Filters"),
    _filter("Src. Address", "b64", F("", "network", "u2", "src-ip-address", maskid="u3"), "bc8"),
    _filter("Dst. Address", "b65", F("", "network", "u5", "dst-ip-address", maskid="u6"), "bc9"),
    _filter("Src. Address6", "b69", F("", "network6", "a12", "src-ipv6-address", maskid="u13", deflen=0), "bca"),
    _filter("Dst. Address6", "b6a", F("", "network6", "a14", "dst-ipv6-address", maskid="u15", deflen=0), "bcb"),
    _filter("MAC Protocol", "b6b", F("", "enm", "u8", "mac-protocol", [F("", "number", radix=16)], values=ETHERNET, **{"def": 3})),
    _filter("Protocol", "b66", F("", "enm", "u9", "ip-protocol", [F("", "number", min=1, max=255)],
                                 values=numbered({**CARRIED, "any": 256}), **{"def": 256})),
    _filter("Port", "b67", _any("ua", "port", 0, "any", SERVICES, min=1, max=65535)),
    _filter("VLAN Id", "b68", _any("uc", "vlan", 65535, "any", max=4095)),
    _filter("DSCP", "b6c", _any("u16", "dscp", 255, "any", max=63)),
], status=[statusbar(
    F("Total Tx", "bitrate", "u18", "tx"), F("Total Rx", "bitrate", "u19", "rx"),
    F("Total Tx Packet", "decimal", "u1a", read=plain("tx-packets")),
    F("Total Rx Packet", "decimal", "u1b", read=plain("rx-packets")),
)], c=[
    F("Eth. Protocol", "number", "u8", read=hexadecimal("protocol"), opt=1, radix=16, values=ETHERNET, width=50),
    F("Protocol", "number", "u9", "ip-protocol", opt=1, values=numbered({**CARRIED, "any": 256}), width=55),
    _end("Src.", "u2", "a12", "ua", SERVICES, "src"), _end("Dst.", "u5", "a14", "ub", SERVICES, "dst"),
    F("VLAN Id", "number", "uc", "vlan", opt=1, width=45),
    F("DSCP", "number", "u16", "dscp", opt=1, width=45),
    F("Tx Rate", "bitrate", "ue", "tx", width=55), F("Rx Rate", "bitrate", "uf", "rx", width=55),
    F("Tx Packet Rate", "number", "u10", "tx-packets", width=55), F("Rx Packet Rate", "number", "u11", "rx-packets", width=55),
])


# ---- Profile ----
TOTAL, EACH = 0xFFFFFFFD, 0xFFFFFFFE


def _profile(task):
    chosen, numbers, profile = task.attrs.get("cpu", "total"), {}, live.Profile()
    while not task.wait(1):
        cpus = {int(cpu): used for cpu, used in profile.sample().items()}
        if chosen == "total":
            names = {name for used in cpus.values() for name in used}
            cpus, heads = {0: {name: sum(used.get(name, 0) for used in cpus.values()) / len(cpus) for name in names}}, {0: EACH}
        else:
            if chosen != "all":
                wanted = int(chosen.removeprefix("cpu"))
                if wanted not in cpus:
                    raise ValueError("There is no such processor")
                cpus = {wanted: cpus[wanted]}
            heads = {cpu: cpu for cpu in cpus}
        rows = {}
        for cpu, used in cpus.items():
            rows[heads[cpu]] = {"name": "total" if chosen == "total" else f"cpu{cpu}", "usage": 100 - used.get("idle", 0)}
            for name, share in sorted(used.items(), key=lambda item: -item[1]):
                if name != "idle":
                    # A program keeps its number, so that its row stays in place.
                    rows[numbers.setdefault(name, len(numbers) + 1) << 8 | cpu] = {"name": name, "cpu": cpu, "usage": share}
        task.rows = rows


PROFILE = command("Profile", "query", (49,), _profile, treeon="CPU", **MEASURES, request=[
    F("CPU", "enm", "u1", "cpu", [F("", "number")], **{"def": TOTAL},
      values=pair(static(n4294967293="total", n4294967294="all"), PROCESSORS)),
], c=[
    F("Name", "string", "s1", "name", width=200),
    F("CPU", "number", "u3", "cpu", **{"def": NONE}, opt=1, width=50),
    F("Usage", "fixedpoint", "u2", "usage", max=1000, scale=10, width=120),
])


# ---- IP Scan ----
def _leased():
    """Addresses the DHCP server of this router gave out."""
    try:
        import openros_dhcp
        import openros_network
        return {row.get("active-address") for row in openros_dhcp.lease_rows(openros_network.load()).values()}
    except (OSError, ValueError, KeyError):
        return set()


def _scan(task):
    link, wanted = task.attrs.get("interface"), task.attrs.get("address-range")
    if not wanted:
        own = live.addresses(interface(link))
        if not own:
            raise ValueError("Enter an address range, or select an interface that has an address")
        wanted = str(own[0].network)
    first, last = bounds(wanted)
    if "/" in wanted and int(last) - int(first) > 2:
        first, last = first + 1, last - 1
    link = interface(link or live.route(first))
    scan, leased, due = live.Scan(link, first, last), _leased(), 0
    try:
        for found in scan.run(task.stopped):
            if time.monotonic() > due:
                due = time.monotonic() + 0.5
                task.rows = {int(address): {**row, "dhcp": str(address) in leased or None} for address, row in list(found.items())}
    finally:
        scan.close()


SCAN = command("IP Scan", "query", (101, 1), _scan, start=1, cancel=2, **MEASURES, request=[
    F("Interface", "opt", c=[F("", "enm", "u1", "interface", values=able(2))]),
    F("Address Range", "opt", c=[F("", "network", "u2", "address-range", maskid="u3", range=1)]),
], c=[
    F("Address", "ipaddr", "u1", "address", width=90),
    F("MAC Address", "macaddr", "r2", "mac-address", opt=1, width=120),
    F("Time", "number", "u7", "time", postfix="ms", width=70),
    F("DNS", "string", "s4", "dns", width=80), F("SNMP", "string", "s5", "snmp", width=80),
    F("Netbios", "string", "s6", "netbios", width=80),
    F("DHCP", "flag", "b3", "dhcp", hint="D"),
])


# ---- Bandwidth Test ----
STATES = ("connecting", "could not start", "no answer", "the other side is busy", "refused by the other side", "running",
          "connection closed", "sign-in failed", "finished")
FAILED = {"busy": 3, "unreachable": 2, "refused": 4, "closed": 6, "other": 1}
SIGN_IN = "The iperf3 server on the other side must accept tests without a password"


def _size(attrs, key):
    """One packet size of a request. iperf3 sends packets of one size."""
    first, _, last = attrs.get(key, "").partition("-")
    if last and last != first:
        raise ValueError("Use one packet size instead of a range")
    return int(first or 0)


def _busy():
    with open("/proc/stat", encoding="ascii") as source:
        fields = [int(part) for part in source.readline().split()[1:9]]
    return sum(fields), fields[3] + fields[4]


def _bandwidth(task):
    attrs = task.attrs
    if attrs.get("password"):
        raise ValueError(SIGN_IN)
    task.answer = {"state": 0}
    address, link = live.target(attrs.get("address", ""), names=True)
    udp, direction = attrs.get("protocol", "udp") == "udp", attrs.get("direction", "receive")
    local, remote = (number(attrs, key, 0) for key in ("local-tx-speed", "remote-tx-speed"))
    sizes = [_size(attrs, key) if udp else 0 for key in ("local-udp-tx-size", "remote-udp-tx-size")]
    if direction == "both" and (local != remote or sizes[0] != sizes[1]):
        raise ValueError("A test in both directions uses one speed limit and one packet size")
    test = speed.Test(address, link, udp=udp, direction=direction, streams=number(attrs, "connection-count", 1 if udp else 20, 1, 255),
                      rate=remote if direction == "receive" else local, size=sizes[direction == "receive"],
                      random=attrs.get("random-data") == "true")
    task.on_stop, task.answer = test.stop, {"state": 0}
    mean, seen, lost, before = (speed.Average(), speed.Average()), 0, 0, _busy()
    for sample in test.samples():
        if "error" in sample:
            task.answer = {**task.answer, "state": FAILED[speed.failure(sample["error"])]}
            return
        if "state" in sample:
            task.answer = {"state": 5}
            continue
        now, seen, lost = _busy(), seen + 1, lost + sample["lost"]
        load, before = 100 - 100 * (now[1] - before[1]) // max(1, now[0] - before[0]), now
        answer = {"state": 5, "lost": lost, "cpu": load}
        for word, average, used in zip(("tx", "rx"), mean, (direction != "receive", direction != "send")):
            if used:
                average.add(sample[word])
                answer[word], answer[word + "-time"] = [sample[word]], [seen]
            answer[word + "-10"], answer[word + "-total"] = average.values()
        task.answer = answer
    task.answer = {**task.answer, "state": 6}


def _both(name, tx, rx, keys=(None, None)):
    return F(name, "tuple", c=[F("", "bigbitrate", tx, keys[0]), F("", "bigbitrate", rx, keys[1])])


def _account():
    return [F("User", "string", "s21", "user", **{"def": "admin"}, opt=1), F("Password", "opt", c=[F("", "secret", "s22", "password")])]


def _curve(name):
    return {"name": name, "time": name + " Time", "value": name}


BANDWIDTH = command("Bandwidth Test", "action", (29,), _bandwidth, start=2, poll=1, cancel=3, uptime="Uptime", **MEASURES, request=[
    F("Address", "addr", "m31", "address", allow="46iD", req=1),
    F("Protocol", "enm", "u1f", "protocol", compact=1, **{"def": 0}, radio=1, values=static("udp", "tcp")),
    F("Local UDP Tx Size", "opt", c=[F("", "numberrange", "u29", "local-udp-tx-size", defhigh=1500, deflow=1500, highid="u2a")], on="udp"),
    F("Remote UDP Tx Size", "opt", c=[F("", "numberrange", "u2b", "remote-udp-tx-size", defhigh=1500, deflow=1500, highid="u2c")], on="udp"),
    F("Direction", "enm", "u20", "direction", **{"def": 256}, values=static(n256="receive", n512="send", n768="both")),
    LINE,
    F("Connection Count", "number", "u2d", "connection-count", **{"def": 20}, min=1, max=255, opt=1),
    F("Local Tx Speed", "bigunit", "q24", "local-tx-speed", opt=1, postfix="bps"),
    F("Remote Tx Speed", "bigunit", "q25", "remote-tx-speed", opt=1, postfix="bps"),
    F("Random Data", "bool", "b28", "random-data"),
    LINE, *_account(), LINE,
    when("udp", "Protocol", one_of(0)), when("tcp", "Protocol", one_of(1)),
], c=[
    F("Tx", "multibignumber", "Q1", "tx", [F("", "bigbitrate")], nonpublic=1),
    F("Rx", "multibignumber", "Qb", "rx", [F("", "bigbitrate")], nonpublic=1),
    F("Lost Packets", "number", "u48", "lost"),
    F("Tx Time", "multinumber", "U4", "tx-time", [F("", "number")], nonpublic=1),
    F("Rx Time", "multinumber", "Ue", "rx-time", [F("", "number")], nonpublic=1),
    F("Uptime", "age", "uffffff", nonpublic=1),
    _both("Tx/Rx Current", "Q1", "Qb"),
    _both("Tx/Rx 10s Average", "q34", "q3e", ("tx-10", "rx-10")),
    _both("Tx/Rx Total Average", "q35", "q3f", ("tx-total", "rx-total")),
    F("Local CPU Load", "number", "u50", "cpu", postfix="%"), F("Remote CPU Load", "number", "u51", postfix="%"),
    {"type": "graphbox", "graphs": [{"name": "Graph", "type": "graph", "bigarray": 1, "curves": [_curve("Tx"), _curve("Rx")],
                                     "xoffset": "Uptime"}]},
    statusbar(F("", "opt", c=[F("", "enm", "u14", read=lambda row: STATES[row["state"]] if "state" in row else None,
                                values=static(*STATES))])),
])


# ---- BTest Server ----
def _server(verb, attrs, row):
    now = console("tool/bandwidth-server/print", {})[0]
    if attrs.pop("authenticate", None) not in (None, str(now["authenticate"]).lower()):
        raise ValueError("Tests run without a password. Name the networks that may start them instead")
    if attrs.get("port") == str(now.get("port", speed.PORT)):
        del attrs["port"]
    return console("tool/bandwidth-server/" + verb, attrs) if attrs else None


DIRECTIONS = static(n256="receive", n512="send", n768="both")
BTEST = [
    T("BTest Server Settings", "item", (29, 1), "tool/bandwidth-server", [
        F("Enabled", "bool", "b1", "enabled"),
        F("Authenticate", "bool", "b2", "authenticate"),
        F("Allocate UDP Ports From", "number", "u3", "port", min=1000, max=65535),
        F("Max Sessions", "number", "u5", "max-sessions", min=1, max=1000),
        F("IPv4 allowed networks", "multi", "M6", "ipv4-allowed-networks", [F("", "network", "u1", maskid="u2")],
          read=listed("ipv4-allowed-networks")),
        F("IPv6 allowed networks", "multi", "M7", "ipv6-allowed-networks", [F("", "network6", "a1", deflen=0, maskid="u2")],
          read=listed("ipv6-allowed-networks")),
    ], change=_server),
    T("Sessions", "map", (29, 1), "tool/bandwidth-server/session", [
        either("Address", "u1e", "a2e", "address", single=1, width=100),
        F("Protocol", "enm", "u1f", "protocol", values=static("udp", "tcp"), width=50),
        F("Direction", "enm", "u20", "direction", values=DIRECTIONS, width=60),
        F("User", "string", "s21", "user", width=80),
    ], fulltitle="BTest Sessions", nonaddable=1, removable=1),
]


# ---- Speed Test ----
def _rates(values):
    return f"{speed_text(min(values))} / {speed_text(sum(values) / len(values))} / {speed_text(max(values))}"


def speed_text(value):
    """A time in microseconds, with three digits from a millisecond on: 187us, 2.19ms, 74.5ms."""
    return f"{value:.0f}us" if value < 999.5 else digits(value / 1000) + "ms" if value < 999500 else digits(value / 10**6) + "s"


def digits(value):
    return f"{value:.{2 if value < 9.995 else 1 if value < 99.95 else 0}f}"


def bits(value):
    for unit, size in (("Gbps", 10**9), ("Mbps", 10**6), ("kbps", 1000)):
        if value >= size:
            return digits(value / size) + unit
    return f"{value}bps"


def _speed(task):
    """Measure the delay for a while, then the throughput of TCP and UDP in each direction."""
    attrs = task.attrs
    if attrs.get("password"):
        raise ValueError(SIGN_IN)
    address, link = live.target(attrs.get("address", ""), names=True)
    lasts = min(3600, max(5, round(seconds(attrs.get("test-duration") or "10s"))))
    # Every one of the five parts needs a moment to begin.
    streams, end = number(attrs, "connection-count", 20, 1, 128), time.monotonic() + 5 * (lasts + 1)
    answer = {"stage": "ping", "loss": "0% (0/0)"}

    def publish(**values):
        answer.update(values, remaining=f"{max(0, round(end - time.monotonic()))}s")
        task.answer = dict(answer)

    publish()
    echo, times, waiting, sent, lost, stage = live.Echo(address, link), [], {}, 0, 0, time.monotonic() + lasts
    try:
        while time.monotonic() < stage and not task.stopped.is_set():
            refused = echo.send(sent & 0xFFFF, 64)
            if not refused:
                waiting[sent & 0xFFFF] = time.monotonic()
            sent, lost = sent + 1, lost + bool(refused)
            for seq, _, _, _, status in echo.receive(0.05):
                if seq in waiting and not status:
                    times.append((time.monotonic() - waiting.pop(seq)) * 10**6)
            for seq in [seq for seq, start in waiting.items() if time.monotonic() - start > 1]:
                del waiting[seq]
                lost += 1
            if times:
                jitter = [abs(a - b) for a, b in zip(times, times[1:])] or [0]
                answer.update(ping=_rates(times), jitter=_rates(jitter))
            publish(loss=f"{100 * lost // sent}% ({lost}/{sent})")
    finally:
        echo.close()
    for key, title, udp, direction in (("tcp-download", "tcp download", False, "receive"), ("tcp-upload", "tcp upload", False, "send"),
                                       ("udp-download", "udp download", True, "receive"), ("udp-upload", "udp upload", True, "send")):
        if task.stopped.is_set():
            return
        publish(stage=title)
        test = speed.Test(address, link, udp=udp, direction=direction, streams=1 if udp else streams, duration=lasts)
        task.on_stop, mean = test.stop, speed.Average()
        for sample in test.samples():
            if "error" in sample:
                publish(stage=f"{title}: {STATES[FAILED[speed.failure(sample['error'])]]}")
                return
            if "tx" in sample:
                mean.add(sample["rx" if direction == "receive" else "tx"])
                publish(**{key: bits(mean.values()[1])})
    publish(stage="done", remaining="0s")


SPEED = command("Speed Test", "action", (29, 2), _speed, start=2, poll=1, cancel=3, **MEASURES, request=[
    F("Address", "addr", "m31", "address", allow="46iD", req=1),
    F("Connection Count", "number", "u2d", "connection-count", **{"def": 20}, min=1, max=255, opt=1),
    F("Test Duration", "interval", "u26", "test-duration", **{"def": 10}, min=5),
    LINE, *_account(),
], c=[
    LINE,
    F("Time Remaining", "interval", "u4e", "remaining"),
    F("Ping min/avg/max", "string", "s47", "ping"), F("Jitter min/avg/max", "string", "s48", "jitter"),
    F("Loss", "string", "s49", "loss"),
    F("TCP Download", "string", "s4a", "tcp-download"), F("TCP Upload", "string", "s4b", "tcp-upload"),
    F("UDP Download", "string", "s4c", "udp-download"), F("UDP Upload", "string", "s4d", "udp-upload"),
    statusbar(F("", "string", "s46", "stage")),
])


# ---- Ping Speed and Flood Ping ----
def _pingspeed(task):
    """Estimate the speed of a link from how much longer a big packet takes than a small one."""
    attrs, times, mean, seq = task.attrs, {}, speed.Average(), 0
    address, link = live.target(attrs.get("address", ""))
    small, big = number(attrs, "small", 32, 32, 4096), number(attrs, "big", 1500, 32, 4096)
    if big <= small:
        raise ValueError("The big packet must be larger than the small one")
    echo, pause = live.Echo(address, link), number(attrs, "interval", 100, 0, 1000) / 1000
    try:
        while not task.stopped.is_set():
            for size in (small, big):
                seq, start = seq + 1 & 0xFFFF, time.monotonic()
                refused = echo.send(seq, size)
                if refused:
                    raise ValueError(refused.capitalize())
                for found, _, _, _, status in echo.receive(1):
                    if found == seq:
                        if not status:
                            times.setdefault(size, []).append(time.monotonic() - start)
                        break
                if task.wait(pause):
                    return
            # The fastest of the last answers are the ones nothing else delayed.
            fast = [min(times.get(size, [0])[-10:]) for size in (small, big)]
            if all(fast) and fast[1] > fast[0]:
                rate = min(0xFFFFFFFF, round(16 * (big - small) / (fast[1] - fast[0])))
                mean.add(rate)
                task.answer = {"current": rate, "average": mean.values()[1]}
    finally:
        echo.close()


PING_SPEED = command("Ping Speed", "action", (77,), _pingspeed, start=2, poll=1, cancel=3, **MEASURES, request=[
    F("Ping To", "ipaddr", "u1", "address", zeroinvalid=1),
    F("Small Packet Size", "number", "u2", "small", **{"def": 32}, min=32, max=4096),
    F("Big Packet Size", "number", "u3", "big", **{"def": 1500}, min=32, max=4096),
    LINE,
    F("Interval", "number", "u4", "interval", max=1000, opt=1, postfix="ms"),
], c=[F("Current", "bitrate", "u1", "current"), F("Average", "bitrate", "u2", "average")])


def _flood(task):
    """Send echo requests as fast as they are answered, and at least a hundred a second."""
    attrs, times, waiting, sent, last = task.attrs, [0, 0.0, 0.0, 0.0], {}, 0, 0.0
    address, link = live.target(attrs.get("address", ""))
    count, size = number(attrs, "count", 1000, 1), number(attrs, "size", 1500, 28, 65535)
    wait, echo = number(attrs, "timeout", 1000, 10, 60000) / 1000, live.Echo(address, link)
    try:
        while not task.stopped.is_set() and (sent < count or waiting):
            now = time.monotonic()
            for seq in [seq for seq, start in waiting.items() if now - start > wait]:
                del waiting[seq]
            if sent < count and (not waiting or now - last >= 0.01):
                refused, last = echo.send(sent & 0xFFFF, size), now
                if refused:
                    raise ValueError(refused.capitalize())
                waiting[sent & 0xFFFF], sent = now, sent + 1
            for seq, _, _, _, status in echo.receive(0.01):
                if seq in waiting:
                    elapsed = 1000 * (time.monotonic() - waiting.pop(seq))
                    if not status:
                        done, total, low, high = times
                        times = [done + 1, total + elapsed, min(low, elapsed) if done else elapsed, max(high, elapsed)]
                break
            answer = {"sent": sent, "received": times[0]}
            if times[0]:
                answer.update(avg=times[1] / times[0], min=times[2], max=times[3])
            task.answer = answer
    finally:
        echo.close()


FLOOD = command("Flood Ping", "action", (38,), _flood, autorefresh=100, **MEASURES, request=[
    F("Src. Address", "union", None, "address", [F("", "ipaddr", "u1", zeroinvalid=1), F("", "ip6addr", "aa", zeroinvalid=1)], single=1),
    F("Packet Count", "number", "u2", "count", **{"def": 1000}),
    F("Packet Size", "number", "u3", "size", **{"def": 1500}),
    F("Timeout", "number", "u4", "timeout", **{"def": 1000}),
    LINE,
], c=[
    F("Packets Sent", "number", "u9", "sent"), F("Packets Received", "number", "u5", "received"),
    F("Minimum RTT", "fixedpoint", "u7", "min", scale=1000), F("Average RTT", "fixedpoint", "u6", "avg", scale=1000),
    F("Maximum RTT", "fixedpoint", "u8", "max", scale=1000),
])


# ---- WoL ----
WOL = button("Wake on LAN", (82,), 1, lambda attrs: console("tool/wol/wake-on-lan", {k: v for k, v in attrs.items() if v}), [
    F("MAC Address", "macaddr", "r1", "mac-address"),
    F("Interface", "enm", "u2", "interface", **{"def": NONE}, opt=1, values=able(0x200)),
])


# ---- Packet Sniffer ----
PROTOCOLS = numbered(sniffer.MAC_PROTOCOLS)
INNER = numbered(CARRIED)


def _several(name, wire, key, child, **attrs):
    return F(name, "multi", wire, key, [child], max=16, **attrs)


def _filters():
    """The filters the settings and the quick view share."""
    def macs(name, wire, key):
        return _several(name, wire, key, negated("b1", F("", "macnetwork", "r2", maskid="r3")))

    def nets(name, wire, key, six=False):
        child = F("", "network6", "a2", deflen=0, maskid="u3") if six else F("", "network", "u2", maskid="u3")
        return _several(name, wire, key, negated("b1", child))

    def numbers(name, wire, key, **attrs):
        return _several(name, wire, key, negated("b1", F("", "number", "u2", **attrs)))

    return [
        _several("Interfaces", "Md0", "filter-interface", F("", "enm", "u1", values=default(0, "all", LINKS))),
        macs("MAC Address", "Mc9", "mac-address"),
        macs("Src. MAC Address", "Md6", "src-mac-address"),
        macs("Dst. MAC Address", "Md7", "dst-mac-address"),
        numbers("MAC Protocol", "Mca", "mac-protocol", radix=16, values=PROTOCOLS),
        nets("IP Address", "Mcc", "ip-address"),
        nets("Src. IP Address", "Md8", "src-ip-address"),
        nets("Dst. IP Address", "Md9", "dst-ip-address"),
        nets("IPv6 Address", "Md4", "ipv6-address", six=True),
        nets("Src. IPv6 Address", "Mdc", "src-ipv6-address", six=True),
        nets("Dst. IPv6 Address", "Mdd", "dst-ipv6-address", six=True),
        numbers("IP Protocol", "Mcb", "ip-protocol", values=INNER),
        numbers("Port", "Mcd", "port", values=SERVICES),
        numbers("Src. Port", "Mda", "src-port", values=SERVICES),
        numbers("Dst. Port", "Mdb", "dst-port", values=SERVICES),
        numbers("VLAN", "Mde", "vlan", max=4095),
        _several("CPU", "Md3", "cpu", negated("b1", F("", "enm", "u2", values=PROCESSORS))),
        F("Direction", "enm", "ucf", "direction", values=static("any", "tx", "rx")),
        F("Filter Operation", "enm", "ud2", "filter-operation", values=static("or", "and")),
    ]


def _capture(verb, attrs, row):
    return console("tool/sniffer/" + verb, {**attrs, "source": "interface"} if verb == "set" else attrs)


def _settings():
    row = console("tool/sniffer/print", {})[0]
    return [{"only-headers": False, "streaming-enabled": False, "streaming-server": "0.0.0.0", "streaming-port": 37008,
             "filter-stream": False, **dict.fromkeys(("filter-interface", *sniffer.FILTERS), ","), **{key: value for key, value in row.items() if value != ""}, "file-name": row["file-name"]}]


def _numeric(row):
    """A packet with its protocols as numbers in the form the encoder takes."""
    return {**row, "protocol": hexadecimal("protocol")(row), "interface": _link(row["interface"])}


def _link(index):
    try:
        return socket.if_indextoname(index)
    except OSError:
        return None


def _packets():
    return [{".id": f"*{row['num']:X}", **_numeric(row)} for row in sniffer.packets()]


def _traffic(summary):
    return lambda: [{**row, "protocol": hexadecimal("protocol")(row)} for row in summary(sniffer.packets())]


def _quick(task):
    """Show the packets that pass the filters now, without storing them."""
    attrs, shown = dict(task.attrs), number(task.attrs, "rows", 30, 1, 100)
    sniffer.validate(attrs)
    passes, count, start = sniffer.matcher(attrs), 0, time.time()
    with sniffer.capture(sniffer._links(attrs)) as frames:
        while not task.stopped.is_set():
            for frame in frames(0.2):
                if not passes(sniffer.fields(frame)):
                    continue
                count += 1
                row = _numeric(sniffer.packet(count, frame, start))
                if attrs.get("show-frame") != "true":
                    del row["raw"]
                task.rows = {**dict(list(task.rows.items())[-shown + 1:] if shown > 1 else ()), count: row}


def _vlans():
    return F("VLAN", "multi", "M18", "vlan", [F("", "tuple", c=[
        F("ID", "number", "u1"), F("Priority", "number", "u2", opt=1)], sep=":")], width=60)


def _joined(first, second, sep):
    return {"type": "concat", "first": first, "second": second, "sep": sep}


def _halves(name, first, second, key, type="number", width=60):
    """Two numbers of one column: what one side sent and what the other sent."""
    return F(name, "tuple", c=[F("", type, wire, read=lambda row, at=at: row[key][at]) for at, wire in enumerate((first, second))],
             width=width)


def _peer(name, address, port, key):
    # The encoder has no pair of address and port, so the two parts are sent through fields of their own.
    return [F(name, "ipaddrandport", address, portid=port, width=100),
            F("", "ipaddr", address, read=lambda row: row[key].rpartition(":")[0], nonpublic=1),
            F("", "number", port, read=lambda row: row[key].rpartition(":")[2], nonpublic=1)]



SNIFFER = [
    T("Packet Sniffer Settings", "item", (45, 1), "tool/sniffer", [
        tab("General"),
        F("Memory Limit", "number", "u3", "memory-limit", min=10, postfix="KiB"),
        F("Only Headers", "bool", "b5", "only-headers"),
        F("Memory Scroll", "bool", "b14", "memory-scroll"),
        LINE,
        F("File Name", "string", "s2", "file-name", opt=1),
        F("File Limit", "number", "u4", "file-limit", min=10, postfix="kb"),
        tab("Streaming"),
        F("Streaming Enabled", "bool", "b7", "streaming-enabled"),
        F("Server", "ipaddr", "u8", "streaming-server"),
        F("Port", "number", "u9", "streaming-port", min=1, max=65535),
        F("Filter Stream", "bool", "b13", "filter-stream"),
        tab("Filter"),
        *_filters(),
        F("Start", "doit", cmd=1, **{"global": 1}), F("Stop", "doit", cmd=2, **{"global": 1}),
        statusbar(F("", "enm", "b6", "status", ro=1, values=static("stopped", "running"))),
        {"type": "buttonsep"},
    ], rows=_settings, change=_capture, run={1: "start", 2: "stop"}),
    T("Packets", "map", (45, 6), None, [
        tab("General"),
        F("Num", "number", "ufe0001", width=30),
        F("Time", "fixedpoint", "uf", "time", postfix="s", scale=1000, width=50),
        F("Interface", "enm", "u1", "interface", values=LINKS, width=80),
        F("Direction", "enm", "u13", "direction", values=static("rx", "tx"), width=50),
        F("Src. MAC Address", "macaddr", "r10", "src-mac-address", opt=1),
        F("Dst. MAC Address", "macaddr", "r11", "dst-mac-address", opt=1),
        _vlans(),
        F("Src. Address", "union", None, "src-address", [F("", "ip6addr", "af"), F("", "ipaddr", "ud")], single=1, width=110),
        F("Src. Port", "number", "u14", "src-port", opt=1, width=50),
        F("Dst. Address", "union", None, "dst-address", [F("", "ip6addr", "a10"), F("", "ipaddr", "ue")], single=1, width=110),
        F("Dst. Port", "number", "u15", "dst-port", opt=1, width=50),
        F("Protocol", "number", "u2", "protocol", opt=1, values=PROTOCOLS, width=35),
        F("IP Protocol", "number", "ub", "ip-protocol", opt=1, values=INNER, width=40),
        F("Size", "number", "u3", "size", width=50),
        F("CPU", "number", "u19", "cpu"),
        F("IP Packet Size", "number", "u7", "ip-packet-size"),
        tab("IP"),
        F("IP Header Size", "number", "u4", "ip-header-size"), F("DSCP", "number", "u6", "dscp"), F("ECN", "number", "u11", "ecn"),
        F("Fragment Offset", "number", "u9", "fragment-offset"), F("TTL", "number", "ua", "ttl"),
        F("Identification", "number", "u8", "identification"),
        tab("Packet"),
        F("Raw Data", "packet", "s28", read=lambda row: sniffer.dump(row["raw"])),
    ], name="Sniffer Packet", rows=_packets, fulltitle="Packet Sniffer Packets", nameval=_joined("Src. Address", "Dst. Address", "->"),
      refetchonopen=4, refreshfilter=2, ro=1),
    T("Connections", "map", (45, 4), None, [
        *_peer("Src. Address", "u1", "u2", "src-address"), *_peer("Dst. Address", "u3", "u4", "dst-address"),
        _halves("Bytes", "u5", "u8", "bytes"), _halves("Resends", "u6", "u9", "resends"), _halves("MSS", "u7", "ua", "mss"),
        F("active", "flag", "bb", "active", hint="A"),
    ], name="Sniffer Connection", rows=_traffic(sniffer.connections), fulltitle="Packet Sniffer Connections",
      nameval=_joined("Src. Address", "Dst. Address", "->"), refreshfilter=2, ro=1),
    T("Hosts", "map", (45, 3), None, [
        F("Address", "ipaddr", "u7", "address", width=100),
        _halves("Rate", "u1", "u4", "rate", "bitrate", 105), _halves("Peak Rate", "u2", "u5", "peak", "bitrate", 105),
        _halves("Total", "u3", "u6", "total", width=90),
    ], name="Sniffer Host", rows=_traffic(sniffer.hosts), fulltitle="Packet Sniffer Hosts", nameval="Address", refreshfilter=2, ro=1),
    T("Protocols", "map", (45, 2), None, [
        F("Protocol", "number", "u1", "protocol", opt=1, values=PROTOCOLS, width=60),
        F("IP Protocol", "number", "u2", "ip-protocol", opt=1, values=INNER, width=60),
        F("Port", "number", "u3", "port", opt=1, width=50),
        F("Packets", "number", "u4", "packets", width=60), F("Bytes", "number", "u5", "bytes", width=60),
        F("Share", "fixedpoint", "u6", "share", max=10000, postfix="%", scale=100, width=50),
    ], name="Sniffer Protocol", rows=_traffic(sniffer.protocols), fulltitle="Packet Sniffer Protocols",
      nameval=_joined("Protocol", _joined("IP Protocol", "Port", ","), ","), refreshfilter=2, ro=1),
    command("Quick", "query", (45, 1), _quick, start=1, cancel=2, **MEASURES, request=[
        *_filters(),
        F("Rows", "number", "u16", "rows", **{"def": 30}, min=1, max=100),
        F("Show Frame", "bool", "b15", "show-frame"),
    ], c=[
        F("Interface", "enm", "u1", "interface", values=LINKS, width=100),
        F("Time", "fixedpoint", "uf", "time", scale=100, width=80),
        F("Num", "number", "ufe0001", width=40),
        F("Direction", "enm", "u13", "direction", alias={"rx": "<-", "tx": "->"}, values=static("<-", "->"), width=40),
        F("Src. MAC", "macaddr", "r10", "src-mac-address", width=120), F("Dst. MAC", "macaddr", "r11", "dst-mac-address", width=120),
        _vlans(),
        F("Src. Address", "tuple", sep=":", width=150, c=[
            F("Address", "union", None, "src-address", [F("", "ipaddr", "ud"), F("", "ip6addr", "af"), F("", "string", "s29")], single=1),
            F("Port", "number", "u14", "src-port")]),
        F("Dst. Address", "tuple", sep=":", width=150, c=[
            either("Address", "ue", "a10", "dst-address", single=1), F("Port", "number", "u15", "dst-port")]),
        F("Protocol", "tuple", sep=":", width=50, c=[
            F("MAC Protocol", "number", "u2", "protocol", values=PROTOCOLS), F("Protocol", "number", "ub", "ip-protocol", values=INNER)]),
        F("Size", "number", "u3", "size", width=50), F("CPU", "number", "u19", "cpu", width=50),
        F("FP", "bool", "b1a", width=50),
        F("RAW", "raw", "r1b", read=lambda row: row["raw"].hex() if "raw" in row else None),
        F("DSCP", "number", "u6", "dscp"), F("ECN", "number", "u11", "ecn"),
        F("Fragment Offset", "number", "u9", "fragment-offset"), F("Identification", "number", "u8", "identification"),
        F("IP Header Size", "number", "u4", "ip-header-size"), F("IP Packet Size", "number", "u7", "ip-packet-size"),
        F("TCP Flags", "number", "u17", "tcp-flags", values=numbered({
            "fin": 1, "syn": 2, "rst": 4, "psh": 8, "ack": 16, "fin,ack": 17, "syn,ack": 18, "rst,ack": 20, "psh,ack": 24})),
        F("TTL", "number", "ua", "ttl"),
    ]),
]


# ---- Netwatch ----
def _watch(verb, attrs, row):
    """An emptied field goes back to its default. A new entry starts at once, and its scripts may change settings."""
    from openros_observer_netwatch import DEFAULTS
    cleared = {**DEFAULTS, "port": 0, "thr-loss-count": NONE, "check-certificate": True, "accept-icmp-time-exceeded": False,
               "early-success-detection": False, "early-failure-detection": False}
    attrs = {key: cleared[key] if value == "" and key in cleared else value for key, value in attrs.items()}
    return multiline("tool/netwatch", disabled=False)(verb, attrs, row)


def _option(name, child, on=None):
    """A Netwatch setting the client sends only while it is set."""
    return F(name, "opt", c=[child], **({"on": on} if on else {}))


def _measure(name, wire, key, unit, scale, on=None, **attrs):
    """A time with a fixed unit. The console writes it with any unit."""
    def read(row):
        return seconds(row[key]) / unit if row.get(key) else None

    def write(value, attrs):
        attrs[key] = f"{float(value) * unit:.6f}".rstrip("0").rstrip(".") + "s" if value else ""
    return _option(name, F("", "fixedpoint", wire, key, read=read, write=write, postfix="ms" if unit == 0.001 else "s", scale=scale,
                           **attrs), on)


def _known(key, *unset):
    return lambda row: None if row.get(key) in (None, "", *unset) else row[key]


def _clock(key):
    """The console keeps times in UTC. The client shows the clock of the router."""
    def read(row):
        if not row.get(key):
            return None
        from datetime import datetime
        return datetime.fromisoformat(row[key]).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    return read


def _case(name, *preds):
    return {"name": name, "type": "cond", "hidedynamicly": 1, "c": [{"on": on, "pred": pred} for on, pred in preds]}


def _names(name, wire, key, on):
    # The encoder has no list of texts of this kind, so a hidden field sends it.
    return [F(name, "stringarray", wire, cols=20, on=on, ro=1, rows=4),
            F("", "multistring", wire, key, [F("", "string")], nonpublic=1)]


def _any_of(*values):
    return {"type": "or", "pred": [one_of(value) for value in values]}


def _delay(name, wire, key, on="icmp"):
    return F(name, "fixedpoint", wire, key, on=on, postfix="ms", ro=1, scale=1000)


DNS, WEB, SECURE = one_of(5), _any_of(3, 4), one_of(4)
NETWATCH = T("Netwatch", "map", (51, 1), "tool/netwatch", [
    tab("Host"),
    _option("Name", F("", "string", "sfe0010", "name", width=100)),
    F("Host", "addr", "ma", "host", allow="46viD", req=1, width=100),
    F("Type", "enm", "uf", "type", values=static("simple", "icmp", "tcp-conn", "http-get", "https-get", "dns"), width=45),
    _option("Src. Address", F("", "addr", "mb", "src-address", allow="46", req=1)),
    _option("Interval", F("", "interval", "u12", "interval", **{"def": 1000}, min=100, scale=100, width=60)),
    _measure("Timeout", "u10", "timeout", 1, 100, low=1, width=60),
    _option("Start Delay", F("", "interval", "u11", "start-delay", scale=100)),
    _option("Startup Delay", F("", "interval", "u13", "startup-delay")),
    _option("Ignore Initial Up", F("", "bool", "b14", "ignore-initial-up")),
    _option("Ignore Initial Down", F("", "bool", "b15", "ignore-initial-down")),
    dict(LINE, on="icmp"),
    _measure("Packet Interval", "u1f", "packet-interval", 1, 100, "icmp", low=2),
    _option("Packet Count", F("", "number", "u20", "packet-count", min=1, max=1000), "icmp"),
    _option("Packet Size", F("", "number", "u1e", "packet-size", min=50, max=65535), "icmp"),
    dict(LINE, on="icmp"),
    *(_measure("Thr. " + name, wire, "thr-" + name.lower(), 0.001, 1000, "icmp")
      for name, wire in (("Max", "u28"), ("Avg", "u29"), ("Stdev", "u2a"), ("Jitter", "u2b"))),
    _option("Thr. Loss Percent", F("", "fixedpoint", "u2c", "thr-loss-percent", high=1000, low=0, postfix="%", scale=10), "icmp"),
    _option("Thr. Loss Count", F("", "number", "u2d", "thr-loss-count", read=_known("thr-loss-count", NONE)), "icmp"),
    _option("TTL", F("", "number", "u21", "ttl", min=1, max=255, opt=1), "icmp"),
    _option("Accept ICMP Time Exceeded", F("", "bool", "b22", "accept-icmp-time-exceeded"), "icmp"),
    _option("Early Success Detection", F("", "bool", "b23", "early-success-detection"), "icmp"),
    _option("Early Failure Detection", F("", "bool", "b24", "early-failure-detection"), "icmp"),
    dict(LINE, on="dns"),
    F("", "opt", c=[F("Record Type", "enm", "u96", "record-type", values=static(n1="A", n2="NS", n15="MX", n28="AAAA"))], on="dns"),
    _option("DNS Server", F("", "addr", "m97", "dns-server", allow="46", req=1), "dns"),
    dict(LINE, on="tcporhttpX"),
    _option("Port", F("", "number", "u32", "port", read=_known("port", 0), min=1, max=65535), "tcporhttpX"),
    _measure("Thr. TCP Connection Time", "u33", "thr-tcp-connection-time", 0.001, 1000, "tcp", high=30000000, low=0),
    _measure("Thr. HTTP Time", "u3c", "thr-http-time", 0.001, 1000, "httpX"),
    F("HTTP Codes", "multinumberrange", "U3d", "http-codes", [F("", "numberrange", min=100, max=599)], on="httpX"),
    _option("Certificate", F("", "enm", "u27", "certificate", values=default(0, "none", dynamic(
        19, 1, pred={"type": "slot", "pred": one_of(1), "slot": "type"}))), "https"),
    _option("Check Certificate", F("", "bool", "b26", "check-certificate"), "https"),
    tab("Status"),
    F("Status", "enm", "u65", read=lambda row: row["status"] if row.get("status") in ("up", "down") else "unknown", opt=1, ro=1,
      values=static("unknown", "down", "up"), width=60),
    F("Since", "dateandtime", "u69", read=_clock("since"), opt=1, ro=1, width=130),
    F("Done Tests", "number", "u67", "done-tests", ro=1), F("Failed Tests", "number", "u68", "failed-tests", ro=1),
    dict(LINE, on="dns"),
    F("IP Address", "ipaddr", "u98", "ip-address", on="A", ro=1), F("IPv6 Address", "ip6addr", "a99", "ipv6-address", on="AAAA", ro=1),
    *_names("Name Servers", "S9a", "name-servers", "NS"), *_names("Mail Servers", "S9b", "mail-servers", "MX"),
    dict(LINE, on="icmp"),
    F("Sent Count", "number", "u6e", "sent-count", on="icmp", ro=1),
    F("Response Count", "number", "u6f", "response-count", on="icmp", ro=1),
    F("Loss Count", "number", "u70", "loss-count", on="icmp", ro=1),
    F("Loss Percent", "fixedpoint", "u71", "loss-percent", on="icmp", postfix="%", ro=1, scale=10),
    dict(LINE, on="icmp"),
    _delay("RTT Avg", "u78", "rtt-avg"), _delay("RTT Min", "u79", "rtt-min"), _delay("RTT Max", "u7a", "rtt-max"),
    _delay("RTT Jitter", "u7b", "rtt-jitter"), _delay("RTT Stdev", "u7c", "rtt-stdev"),
    dict(LINE, on="tcporhttpX"),
    _delay("TCP Connect Time", "u82", "tcp-connect-time", "tcp"),
    F("HTTP Status", "number", "u8c", "http-status", on="httpX", ro=1),
    _delay("HTTP Response Time", "u8d", "http-response-time", "httpX"),
    tab("Up"), F("On Up", "script", "s19", "up-script"),
    tab("Down"), F("On Down", "script", "s1a", "down-script"),
    tab("Test"), F("On Test", "script", "s1b", "test-script"),
    ENABLE, REMARK, ABOUT,
    _case("AAAA", ("Record Type", one_of(28)), ("Type", DNS)), _case("MX", ("Record Type", one_of(15)), ("Type", DNS)),
    _case("NS", ("Record Type", one_of(2)), ("Type", DNS)),
    _case("A", ("Record Type", {"type": "not", "pred": _any_of(28, 15, 2)}), ("Type", DNS)),
    _case("dns", ("Type", DNS)), _case("icmp", ("Type", one_of(1))), _case("tcp", ("Type", one_of(2))), _case("httpX", ("Type", WEB)),
    _case("https", ("Type", SECURE)), _case("tcporhttpX", ("Type", _any_of(3, 2, 4))),
], name="Netwatch Host", change=_watch, autorefresh=1000, icons={"0": 103}, nameval="Host", refreshfilter=2)


# ---- Email ----
SECURITY = static("no", "yes", "start tls")
CHECKS = {"no": "no", "yes": "yes", "yes without crl": "yes without crl"}


def _mail_state(row):
    text = row.get("last-status", "")
    if text in ("", "idle", "cancelled"):
        return "none"
    return "in-progress" if text in ("queued", "sending") else "succeeded" if text.startswith("accepted") else "failed"


def _mail(verb, attrs, row):
    """The client has no switch for mail. It works as soon as a server and a sender are there."""
    now = console("tool/e-mail/print", {})[0]
    merged = {**now, **attrs}
    account = not merged["user"] or bool(attrs.get("password") or now["password-set"])
    return console("tool/e-mail/set", {**attrs, "enabled": bool(merged["server"] and merged["from"]) and account})


def _send_mail(attrs):
    console("tool/e-mail/send-email", {key: value for key, value in attrs.items() if value != ""})


def _mail_server():
    """An address or a name. Without a server the client shows the address 0.0.0.0, and may send it beside a new name."""
    def read(kind):
        def value(row):
            server = row.get("server") or "0.0.0.0"
            try:
                found = f"ipv{ipaddress.ip_address(server).version}"
            except ValueError:
                found = "name"
            return server if found == kind else None
        return value

    def write(value, attrs):
        if value in ("", "0.0.0.0", "::"):
            attrs.setdefault("server", "")
        else:
            attrs["server"] = value
    parts = ("ipaddr", "u1", "ipv4", {}), ("ip6addr", "ac", "ipv6", {}), ("string", "se", "name", {"min": 1})
    return F("Server", "union", c=[F("", kind, wire, read=read(family), write=write, **attrs) for kind, wire, family, attrs in parts], single=1)


def _sender():
    # "<>" is how the client writes a sender that is not set.
    def write(value, attrs):
        attrs["from"] = "" if value == "<>" else value
    return F("From", "string", "s3", "from", read=lambda row: row.get("from") or "<>", write=write)


def _attached(name, table, on):
    node = F("", "string", values=dynamic(*table, pred={"type": "slot", "pred": one_of(1), "slot": "family"}))
    return F(name, "multistring", "S6", c=[node], on=on)


EMAIL = [
    T("Email Settings", "item", (40,), "tool/e-mail", [
        _mail_server(),
        F("Port", "number", "u7", "port", max=65535, opt=1),
        F("TLS", "enm", "ud", "tls", values=SECURITY),
        F("VRF", "enm", "u12", "vrf", values=dynamic(20, 101)),
        LINE,
        _sender(),
        F("User", "string", "s8", "user", opt=1),
        F("Password", "secret", "s9", "password", opt=1),
        worded("Certificate Verification", "enm", "u13", "certificate-verification", CHECKS, values=static(*CHECKS.values())),
        F("Last Status", "enm", "u14", read=_mail_state, ro=1,
          values=static("None", "Resolving DNS", "In Progress", "Failed", "Succeeded")),
        F("Last Address", "union", None, "last-address", [F("", "ipaddr", "uf"), F("", "ip6addr", "a10")], ro=1),
    ], change=_mail),
    button("Send Email", (40,), 123, _send_mail, [
        _mail_server(),
        F("Port", "number", "u7", "port", max=65535, opt=1),
        F("User", "string", "s8", "user", max=255, opt=1),
        F("Password", "secret", "s9", "password", max=255, opt=1),
        F("TLS", "enm", "ud", "tls", values=SECURITY),
        worded("Certificate Verification", "enm", "u13", "certificate-verification", CHECKS, values=static(*CHECKS.values())),
        LINE,
        F("To", "multistring", "S11", "to", [F("", "string")]), F("CC", "multistring", "Sb", "cc", [F("", "string")]),
        _sender(), F("Subject", "string", "s4", "subject"),
        F("Body", "multilinestring", "s5", "body", lines=10),
        dict(_attached("Old Files", (72,), "oldfileman"), title="Files"), _attached("Files", (72, 5), "newfileman"),
        {"name": "newfileman", "type": "cond", "hide": 1, "c": [{"pred": {"type": "supportmsgid"}}]},
        {"name": "oldfileman", "type": "cond", "hide": 1, "c": [{"pred": {"type": "not", "pred": {"type": "supportmsgid"}}}]},
    ]),
]


# ---- SMS ----
MODEMS = static("Serial", "LTE Interface")


def _modem(value, attrs):
    if value not in ("lte-interface", "true"):
        raise ValueError("SMS needs a modem with an LTE interface")


def _modem_fields(channel=None):
    return [
        F("Modem Type", "enm", "b10", "modem", read=lambda row: "LTE Interface", write=_modem, compact=1, radio=1, values=MODEMS),
        F("Port", "enm", "u4", on="port", values=dynamic(52, 1)), F("Channel", "number", "uc", channel, on="port"),
        F("Interface", "enm", "ue", "interface", on="iface",
          values=dynamic(20, 0, pred={"type": "slot", "pred": one_of(58), "slot": "type"})),
    ]


def _modem_cases():
    return [_case("port", ("Modem Type", one_of(0))), _case("iface", ("Modem Type", one_of(1)))]


def _sms(verb, attrs, row):
    if attrs.get("interface") == "":
        # No interface is chosen. That releases the one in use, and there is nothing to do without one.
        if attrs.get("receive-enabled") == "true":
            raise ValueError("Select the interface to receive messages on")
        del attrs["interface"]
        if console("tool/sms/print", {})[0]["interface"]:
            attrs["interface"] = "none"
    return console("tool/sms/set", attrs) if attrs else None


def _send_sms(attrs):
    chosen = attrs.pop("interface", "")
    bound = console("tool/sms/print", {})[0]["interface"]
    if chosen and chosen != bound:
        raise ValueError("Select this interface in the SMS settings first")
    console("tool/sms/send", {**attrs, "accept-charges": True})


SMS = [
    T("SMS", "item", (20, 125), "tool/sms", [
        F("Receive Enabled", "bool", "b7", "receive-enabled"),
        LINE,
        *_modem_fields("channel"),
        F("", "number", "ue", read=lambda row: None if row["interface"] else NONE, ro=1, nonpublic=1),
        F("Secret", "secret", "s9"),
        F("Allowed Numbers", "multistring", "S11", "allowed-numbers", [F("", "string")], read=listed("allowed-numbers")),
        F("SIM PIN", "secret", "sd"),
        *_modem_cases(),
    ], name="SMS Settings", change=_sms),
    T("Inbox", "map", (20, 125), "tool/sms/inbox", [
        F("Phone", "string", "s6", "phone", width=100), F("Timestamp", "string", "s8", "timestamp", width=150),
        F("Message", "multilinestring", "s3", "message", lines=1, width=200),
    ], name="SMS Message", nameval="Phone", removable=1, ro=1),
    button("Send SMS", (20, 125), 1, _send_sms, [
        *_modem_fields(),
        F("Phone Number", "string", "s2", "phone", min=1),
        F("SMSC", "string", "s1", opt=1),
        F("Type", "enm", "u5", **{"def": 1}, values=static(n0="class-0", n1="class-1", n2="ussd")),
        F("Status Report Request", "bool", "b12", **{"def": 1}),
        F("Message", "multilinestring", "s3", "message", lines=1, min=1),
        *_modem_cases(),
    ]),
]


# ---- Graphing ----
SPANS = (("Daily", "U5b", 300), ("Weekly", "U5c", 1800), ("Monthly", "U5d", 7200), ("Yearly", "U5e", 86400))
EVERY = {"5m": "5 min", "1h": "hour", "1d": "24 hours"}
OPEN = {"0.0.0.0/0", "::/0", "0.0.0.0/0,::/0"}


def _rule(menu):
    def change(verb, attrs, row):
        if row and attrs.get("allow-address") and row.get("allow-address", "").startswith(attrs["allow-address"] + ","):
            # The window shows the first of several networks. Leave the others alone unless the first one changes.
            del attrs["allow-address"]
        return console(menu + "/" + verb, {**({".id": row[".id"]} if row else {}), **attrs}) if attrs or verb == "remove" else None
    return change


def _rule_tab(title, path, kind, name, *target):
    def allowed(value, attrs):
        attrs["allow-address"] = "" if value in OPEN else value
    menu = "tool/graphing/" + kind
    return T(title, "map", path, menu, [
        *target[:1],
        F("Allow Address", "union", None, "allow-address", [F("", "network", "u1", maskid="u2"),
                                                           F("", "network6", "a5", deflen=0, maskid="u6")],
          read=lambda row: (row.get("allow-address") or "0.0.0.0/0").split(",")[0].strip(), write=allowed, single=1, width=100),
        F("Store on Disk", "bool", "b3", "store-on-disk", **{"def": 1}, width=65),
        *target[1:],
        ENABLE,
    ], name=name, change=_rule(menu), **({"nameval": target[0]["name"]} if target else {}))


def _store(value, attrs):
    words = {slug(choice): word for word, choice in EVERY.items()}
    if value not in words:
        raise ValueError("Choose 5 min, hour or 24 hours")
    attrs["store-every"] = words[value]


def _stored_every(row):
    return EVERY.get({300: "5m", 3600: "1h", 86400: "1d"}.get(round(seconds(row["store-every"]))))


def _histories(kind, columns):
    """The collected samples of one kind of graph: {target: {span: [(time, value, ...)], "last": time}}."""
    import openros_observer as observer
    import openros_observer_history as history
    result, now, started = {}, int(time.time()), time.time() - uptime()
    source = "tool/graphing/" + kind
    for key, path, row in observer._rules(observer.DB.load()):
        if path != source:
            continue
        target = row.get("interface") or row.get("simple-queue") or "router"
        if target in result:
            continue
        entry = result[target] = {"last": 0, "at": 0}
        for span, wire, _ in SPANS:
            points = []
            for point in history.read(key, kind, span.lower(), now)[-384:]:
                from datetime import datetime
                when = datetime.fromisoformat(point["time"]).timestamp()
                # A graph counts time in seconds since the router started.
                if when >= started and all(column in point for column in columns):
                    points += [round(when - started), *(min(0xFFFFFFFF, max(0, round(point[column]))) for column in columns)]
                    entry["last"] = max(entry["last"], round(when))
                    entry["at"] = max(entry["at"], points[-1 - len(columns)])
            entry[wire] = points
    return result


def _graph_rows(kind, path, columns):
    def rows():
        table = Names().table(path)[1]
        return [{".id": f"*{table[target]:X}", **entry} for target, entry in _histories(kind, columns).items() if target in table]
    return rows


def _resources():
    """The three graphs are always listed. They have samples while a resource rule collects them."""
    entry = next(iter(_histories("resource", ("cpu-load", "memory-used", "disk-used")).values()), None)
    entry = entry or {"last": 0, "at": 0, **{wire: [] for _, wire, _ in SPANS}}
    import os
    from openros_storage import RW
    disk = os.statvfs(RW)
    totals = 0, os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") >> 10, disk.f_blocks * disk.f_frsize >> 10
    result = []
    for number, total in enumerate(totals, 1):
        # Memory and disk are kept as a share of the whole. The graph shows KiB.
        curves = {wire: [value for at in range(0, len(entry[wire]), 4) for value in (
            entry[wire][at], entry[wire][at + number] * total // 100 if total else entry[wire][at + number])] for _, wire, _ in SPANS}
        result.append({".id": f"*{number:X}", "total": total, "last": entry["last"], "at": entry["at"], **curves})
    return result


def _graph(name, wire, step, curves, **attrs):
    model = dict(F("", "multinumber", wire, wire, [F("", "number")]), name="", **({} if "on" in attrs else {"nonpublic": 1}))
    return F(name, "graph", compact=1, curves=curves, length=384, model=model, timestep=step, **attrs)


def _curves(*names, **value):
    return [{"name": name, "value": value} for name in names]


def _times():
    # The original sends these beside the samples: when the last one was taken, as a date and as an uptime.
    return [F("", "number", "u65", read=lambda row: row["last"] or None, nonpublic=1),
            F("", "number", "u66", read=lambda row: row["at"] if row["last"] else None, nonpublic=1)]


def _graph_tab(title, path, name, column, table, rows):
    fields = [F(column, "enm", "ufe0001", nonpublic=1, values=dynamic(*table)), F(column, "columnalias", width=100)]
    for span, wire, step in SPANS:
        fields += [tab(span), _graph(span + " Graph", wire, step, _curves("Rx", "Tx", type="bigbitrate"))]
    return T(title, "map", path, None, fields + _times(), name=name, rows=rows, nameval=column, refetchonopen=2, ro=1)


def _resource_fields():
    kinds = (("CPU", "CPU", "cpu", {"type": "number", "postfix": "%"}), ("Memory", "Memory Used", "mem", {"type": "decimal", "postfix": "KiB"}),
             ("HDD", "HDD Used", "hdd", {"type": "decimal", "postfix": "KiB"}))
    for span, wire, step in SPANS:
        yield tab(span)
        for kind, curve, on, value in kinds:
            yield _graph(f"{kind} {span} Graph", wire, step, _curves(curve, **value), maxfield="Total", on=on)
    for number, (_, _, on, _) in enumerate(kinds, 1):
        yield {"name": on, "type": "cond", "hide": 1, "c": [{"on": "Type", "pred": one_of(number)}]}


GRAPHING = [
    _rule_tab("Interface Rules", (25, 3), "interface", "Interface Graphing Rule",
              F("Interface", "enm", "u4", "interface", values=default(0, "all", LINKS), width=100)),
    T("Graphing Settings", "item", (25, 10), "tool/graphing", [
        F("Store Every", "enm", "u1", "store-every", read=_stored_every, write=_store, values=static("", *EVERY.values())),
        F("Page Refresh", "interval", "u4", "page-refresh", **{"def": 300}, min=1, max=86400, values=static("never")),
    ]),
    _rule_tab("Queue Rules", (25, 2), "queue", "Queue Graphing Rule",
              F("Simple Queue", "enm", "u4", "simple-queue", values=default(0, "all", dynamic(20, 9)), width=100),
              F("Allow Target", "bool", "ba", "allow-target", **{"def": 1}, width=65)),
    _rule_tab("Resource Rules", (25, 5), "resource", "Resource Graphing Rule"),
    _graph_tab("Interface Graphs", (25, 4), "Interface Graph", "Interface", (20, 0),
               _graph_rows("interface", (20, 0), ("rx-rate", "tx-rate"))),
    _graph_tab("Queue Graphs", (25, 1), "Queue Graph", "Queue", (20, 9), _graph_rows("queue", (20, 9), ("ingress-rate", "rate"))),
    T("Resource Graphs", "map", (25, 6), None, [
        F("Type", "enm", "ufe0001", nonpublic=1, values=static("", "CPU", "Memory", "HDD")),
        F("Total", "number", "uc94", "total", nonpublic=1),
        F("Type", "columnalias", width=100),
        *_resource_fields(), *_times(),
    ], name="Resource Graph", rows=_resources, nameval="Type", refetchonopen=2, ro=1),
]


# ---- MAC Server and RoMON ----
# Both speak protocols of their own below IP. This router does not. The console keeps the settings of the MAC servers, so that
# the configuration of another router can be read, and these windows show the same ones.
def _kept(title, path, field, menu, **attrs):
    def rows():
        from openros_engine import live as engine
        return [{key: {"true": True, "false": False}.get(value, value) for key, value in engine().table(menu)[0].items()}]

    def change(verb, given, row):
        from openros_engine import live as engine
        engine().command([*menu.split("/"), "set", *(f"{key}={ {'True': 'yes', 'true': 'yes', 'False': 'no', 'false': 'no'}.get(str(value), value)}"
                                                     for key, value in given.items())])
    return T(title, "item", path, None, [field], rows=rows, change=change, **attrs)


def _who(wire):
    return F("Allowed Interface List", "enm", wire, "allowed-interface-list", values=dynamic(20, 90))


MAC_SERVER = [
    T("Active Sessions", "map", (15, 2), None, [
        F("Interface", "enm", "u1", "interface", values=LINKS, width=100), F("Src. Address", "macaddr", "r2", "src-address", width=100),
        F("Uptime", "interval", "u3", "uptime", width=60),
    ], name="MAC Session", rows=list, autorefresh=3000, nameval="Src. Address", ro=1),
    _kept("MAC Telnet Server", (15, 1), _who("u4"), "tool/mac-server", name="MAC Telnet Server"),
    _kept("MAC WinBox Server", (2, 1), _who("u2"), "tool/mac-server/mac-winbox", name="MAC WinBox Server"),
    _kept("MAC Ping Server", (18,), F("MAC Ping Server Enabled", "bool", "b1", "enabled"), "tool/mac-server/ping"),
]
NO_ROMON = "RoMON is not running. OpenROS manages it only on RouterBOARD peers, from the console"


def _romon(task):
    raise ValueError(NO_ROMON)


def _rtt(name, wire):
    return F(name, "number", wire, **{"def": NONE}, opt=1, postfix="ms")


ROMON = [
    T("RoMON", "item", (127, 2), None, [
        F("Enabled", "bool", "b1", "enabled"), F("ID", "macaddr", "r2", "id", opt=1),
        F("Secrets", "multistring", "S3", "secrets", [F("", "secret")]),
        LINE,
        F("Current ID", "macaddr", "r65", ro=1),
        ABOUT,
    ], name="RoMON Settings", rows=lambda: [{"enabled": False, "id": "00:00:00:00:00:00", "secrets": ","}], change=refuse(NO_ROMON)),
    T("Ports", "map", (127, 1), None, [
        F("Interface", "enm", "u1", "interface", values=pair(default(NONE, "all", able(0x40)), dynamic(20, 90)), width=120),
        F("Forbid", "bool", "b2", "forbid", width=60),
        LINE,
        F("Cost", "number", "u3", "cost", **{"def": 100}, width=60),
        F("Secrets", "multistring", "S4", "secrets", [F("", "secret")]),
        ENABLE, AUTOMATIC, REMARK, {"type": "preset"},
    ], name="RoMON Port", rows=list, change=refuse(NO_ROMON), fulltitle="RoMON Ports", nameval="Interface"),
    command("Discovery", "query", (127, 4), _romon, name="RoMON Discovery", **MEASURES, c=[
        F("Address", "macaddr", "r1", width=120), F("Cost", "number", "u2", width=50), F("Hops", "number", "u3", width=50),
        F("Path", "multiraw", "R5", c=[F("", "macaddr")], width=120), F("L2MTU", "number", "u4", width=60),
        F("Identity", "string", "s6", width=80), F("Version", "string", "s7", width=80), F("Board", "string", "s9", width=80),
        F("Uptime", "interval", "ua", width=80), F("active", "flag", "b8", hint="A"),
    ]),
    command("Ping", "query", (127, 2), _romon, start=7, cancel=8, name="RoMON Ping", autolimit=1000, autoscroll=1, **MEASURES, request=[
        F("ID", "macaddr", "r1", "id"), F("Packet Size", "number", "u2", "size", **{"def": 32}, min=4, max=65535),
        F("Interval", "fixedpoint", "u4", "interval", **{"def": 1000}, high=5000, low=10, scale=1000),
        F("Count", "number", "u3", "count", opt=1),
    ], status=[statusbar(F("", "integer", "u6b", **{"def": NONE}, opt=1, postfix="% packet loss"),
                         _rtt("Min", "u66"), _rtt("Avg", "u68"), _rtt("Max", "u67"))], c=[
        F("Seq #", "number", "u6d", width=45), F("Host", "macaddr", "r1", width=120), F("Time", "fixedpoint", "u64", scale=1000),
        F("Reply Size", "number", "u2", width=60), F("Status", "string", "s65", width=100),
    ]),
]


# ---- Traffic Monitor ----
MONITOR = T("Traffic Monitor", "map", (20, 49), "tool/traffic-monitor", [
    F("Name", "string", "sfe0010", "name", width=80), F("Interface", "enm", "u7", "interface", values=LINKS, width=80),
    F("Traffic", "enm", "uc", "traffic", **{"def": 1}, values=static("", "transmitted", "received"), width=60),
    F("Trigger", "enm", "ub", "trigger", **{"def": 1}, values=static("", "above", "below", "always"), width=60),
    F("Threshold", "unit", "ua", "threshold", postfix="bits/s", width=60),
    F("On Event", "script", "s9", "on-event", width=80),
    ENABLE, REMARK,
], name="Traffic Monitor", change=multiline("tool/traffic-monitor", disabled=False), nameval="Name", prefix="tmon")


# ---- Apptraffic ----
USAGE = (("Last Minute", "last-minute", 0x6E, 0x70, {}), ("Last 10 Minutes", "last-10-minutes", 0x78, 0x7A, {"wide": 1}),
         ("Last Hour", "last-hour", 0x82, 0x84, {}), ("Last Day", "last-day", 0x8C, 0x8E, {"wide": 1}),
         ("Last Week", "last-week", 0x96, 0x98, {}))


def _usage(kind):
    def rows():
        found = console(f"tool/apptraffic/{kind}/print", {})
        for key in {key for row in found for key in row if key.startswith(("upload-last", "download-last", "total-"))}:
            total = sum(row.get(key, 0) for row in found)
            for row in found:
                row[key + "-share"] = 100 * row.get(key, 0) // total if total else 0
        return found
    return rows


def _usage_fields():
    for title, key, size, share, style in (*USAGE, ("Total", "total", 0x67, 0x69, {})):
        yield tab(title)
        for offset, word in enumerate(("Upload", "Download")):
            name = f"Total {word}" if key == "total" else f"{word} {title}"
            field = f"total-{word.lower()}" if key == "total" else f"{word.lower()}-{key}"
            yield F(name, "bigbytes", f"q{size + offset:x}", field, **({"width": 150} if style else {}))
            yield F(name, "number", f"u{share + offset:x}", field + "-share", **({"inlinepostfix": 1, "postfix": "%", "width": 50}
                                                                               if style else {"postfix": "%"}))


def _statistics(verb, attrs, row):
    """The counters need to know which interface faces the provider. Without a choice it is the one of the default route."""
    now = console("tool/apptraffic/configuration/print", {})[0]
    if str(attrs.get("enable-statistics")).lower() == "true" and not now["wan-interface"]:
        links = sorted({route["dev"] for route in live._ip("route", "show", "default") if "dev" in route})
        if not links:
            raise ValueError("There is no default route that tells which interface to count on")
        attrs = {**attrs, "wan-interface": ",".join(links[:8])}
    return console("tool/apptraffic/configuration/set", attrs)


APPTRAFFIC = [
    T("Applications", "map", (117, 1), None, [
        F("Application", "string", "s65", "application", width=100), F("Category", "string", "s66", "category", width=100),
        *_usage_fields(),
        F("Clear", "doit", path=[117], cmd=3, **{"global": 1}),
    ], name="Applications", rows=_usage("applications"), autorefresh=1000, ro=1),
    T("Categories", "map", (117, 3), None, [F("Category", "string", "s66", "category", width=100), *_usage_fields()],
      name="Categories", rows=_usage("categories"), autorefresh=1000, ro=1),
    T("Configuration", "item", (117, 2), "tool/apptraffic/configuration", [F("Enable Statistics", "bool", "bb", "enable-statistics")],
      change=_statistics, autorefresh=3000),
]
# The Clear button above has a path of its own.
COUNTERS = button("Counters", (117,), 3, lambda attrs: console("tool/apptraffic/applications/clear", {}), [])


# ---- Traffic Generator ----
# The generator of this router measures UDP streams on a loopback of its own. It never sends to a network, so the
# fields that shape packets for a real link are there, and refuse a value.
HEADERS = static("", "mac", "vlan", "ip", "udp", "raw", "ipv6", "tcp")
GROUPS, STREAMS, PACKETS, RAW_PACKETS = dynamic(119, 8), dynamic(119, 2), dynamic(119, 9), dynamic(119, 6)
FLAGS = numbered({name: 1 << bit for bit, name in enumerate(("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR", "NS", "RES0", "RES1", "RES2"))})
CARRIED_IP = numbered({"icmp": 1, "igmp": 2, "ggp": 3, "ip-encap": 4, "st": 5, "tcp": 6, "egp": 8, "pup": 12, "udp": 17, "hmp": 20,
                       "xns-idp": 22, "rdp": 27, "iso-tp4": 29, "dccp": 33, "xtp": 36, "ddp": 37, "idpr-cmtp": 38, "ipv6-encap": 41,
                       "rsvp": 46, "gre": 47, "ipsec-esp": 50, "ipsec-ah": 51, "rspf": 73, "vmtp": 81, "ospf": 89, "ipip": 94,
                       "etherip": 97, "encap": 98, "pim": 103, "vrrp": 112, "l2tp": 115, "sctp": 132, "udp-lite": 136})
DATA = static("uninitialized", "random", "specific byte", "incrementing")


def _generator(menu, **preset):
    def change(verb, attrs, row):
        if row and row.get("dynamic"):
            raise ValueError("This entry comes from a packet template. Change it there")
        mbps = attrs.pop("mbps", None)
        if mbps and int(mbps) != round((row or {}).get("mbps", 0)):
            size = int(attrs.get("packet-size") or (row or {}).get("packet-size") or 256)
            attrs["pps"] = str(max(1, round(int(mbps) * 125000 / size)))
        attrs = {key: value for key, value in {**(preset if verb == "add" else {}), **attrs}.items() if value != "" or key == "comment"}
        return console(f"{menu}/{verb}", {**({".id": row[".id"]} if row else {}), **attrs}) if attrs or row else None
    return change


def _second(name, wire):
    """The upper ends of a list of ranges, which the client sends apart from the lower ones."""
    def write(value, attrs):
        if value:
            raise ValueError(f"{name} is not available on OpenROS")
    return F("", "multinumber", wire, c=[F("", "number")], read=lambda row: None, write=write, nonpublic=1)


def _run_fields():
    several = {"max": 16}
    return [
        F("Test ID", "number", "u5", "test-id", max=255),
        F("Stream", "multinumber", "Ua", "stream", [F("", "enm", values=STREAMS)], **several),
        F("Port", "multinumber", "Ub", c=[F("", "enm", values=GROUPS)], **several),
        F("Interface", "multinumber", "U12", c=[F("", "enm", values=LINKS)], **several),
        F("Packet Size", "multinumberrange", "Ud", c=[F("", "numberrange", defhigh=1500, deflow=1500, max=65535, min=1)], id2="Ue",
          read=lambda row: None, write=_one_size, **several),
        F("PPS", "multinumber", "Uf", "pps", [F("", "number")], **several),
        F("Mbps", "multinumber", "U10", c=[F("", "number")], **several),
        F("Tx Template", "multinumber", "U11", c=[F("", "enm", values=PACKETS)], **several),
    ]


def _one_size(value, attrs):
    raise ValueError("Set packet sizes in Streams")


def _begin(msg, reply, row):
    apply(GENERATOR[0], "start", {}, None)


def _finish(msg, reply, row):
    apply(GENERATOR[0], "stop", {}, None)


def _micro(key):
    return lambda row: f"{row[key]:g}us" if row.get(key) is not None else None


def _merged(rows, **labels):
    """One row that sums up several."""
    total = {key: sum(row.get(key, 0) for row in rows) for key in (
        "tx-packets", "tx-bytes", "tx-rate", "rx-packets", "rx-bytes", "rx-rate", "rx-out-of-order-packets", "lost-packets",
        "lost-bytes", "lost-rate", "rx-unknown-packets", "rx-unknown-bytes", "tx-unknown-rate")}
    timed = [row for row in rows if row.get("lat-avg") is not None]
    if timed:
        weight = sum(row["rx-packets"] for row in timed)
        total.update({"lat-min": min(row["lat-min"] for row in timed), "lat-max": max(row["lat-max"] for row in timed),
                      "lat-avg": round(sum(row["lat-avg"] * row["rx-packets"] for row in timed) / weight, 3)})
    spread = [row["jitter"] for row in rows if row.get("jitter") is not None]
    if spread:
        total["jitter"] = round(sum(spread) / len(spread), 3)
    total["lost-ratio"] = f"{100 * total['lost-packets'] / total['tx-packets']:.4f}%" if total["tx-packets"] else "n/a"
    return {**total, **labels}


def _numbered_rows(rows):
    return [{**row, ".id": f"*{number:X}"} for number, row in enumerate(rows, 1)]


def _measured(kind):
    """The windows of the last run, one a second, and the totals below them."""
    def rows():
        import openros_lab as lab
        windows, totals = lab.read(lab.DETAIL), lab.read(lab.PORTS if kind == "port" else lab.STATS)
        if kind == "port":
            seen = dict.fromkeys((row["seq"], row["port"]) for row in windows)
            windows = [_merged([row for row in windows if (row["seq"], row["port"]) == key], seq=key[0], port=key[1]) for key in seen]
        found = [*sorted(windows, key=lambda row: row["seq"]), *({**row, "seq": "TOT"} for row in totals)]
        if totals and kind != "port":
            found.append(_merged(totals, seq="TOT", id="TOT", port="TOT"))
        return _numbered_rows({**row, "interface": "lo"} for row in found)
    return rows


def _sequence(name, wire, key):
    return F(name, "enm", wire, key, [F("", "number")], values=static(n4294967295="TOT"), width=45)


def _group(total):
    values = default(NONE, "TOT", GROUPS) if total else GROUPS
    return F("Port", "tuple", c=[F("", "enm", "u76", "port", values=values), F("", "enm", "u64", "interface", values=LINKS)], sep=":", width=120)


def _counted(brief=False, unknown=False, order="Rx Out Of Order Packets"):
    def block(word, packets, size, rate, key):
        return [LINE, F(f"{word} Packets", "bigdecimal", packets, read=lambda row: row.get(key + "-packets"), width=80),
                *([] if brief else [F(f"{word} Bytes", "bigbytes", size, key + "-bytes")]),
                F(f"{word} Rate", "bigbitrate", rate, key + "-rate", width=80)]
    fields = []
    if unknown:
        fields += [LINE, F("Rx Unknown Packets", "bigdecimal", "q68", read=lambda row: row.get("rx-unknown-packets"), width=80),
                   F("Rx Unknown Bytes", "bigbytes", "q69", "rx-unknown-bytes"),
                   F("Tx Unknown Rate", "bigbitrate", "q6a", "tx-unknown-rate", width=80)]
    return [*fields, *block("Tx", "q6c", "q6d", "q6e", "tx"), *block("Rx", "q6f", "q70", "q71", "rx"),
            *([LINE] if unknown or not order.count("Of") else []),
            F(order, "bigdecimal", "q72", read=lambda row: row.get("rx-out-of-order-packets")),
            *block("Lost", "q78", "q79", "q7a", "lost"), F("Lost Ratio", "string", "s7c", "lost-ratio", width=55), LINE,
            *(F(name, "string", wire, read=_micro(key), width=45) for name, wire, key in (
                ("Lat. Min.", "s73", "lat-min"), ("Lat. Avg.", "s74", "lat-avg"), ("Lat. Max.", "s75", "lat-max"), ("Jitter", "s77", "jitter")))]


def _quick_start(task):
    """Start a run and show its windows until it ends. Closing the tab stops it."""
    import openros_lab as lab
    from openros_winbox_objects import WRITE_LOCK
    with WRITE_LOCK:
        lab.change(lab.BASE, "start", dict(task.attrs))
    task.on_stop = lambda: lab.change(lab.BASE, "stop", {})
    rows, running = _measured("stream"), True
    while running and not task.wait(0.5):
        running = lab.read(lab.BASE)[0]["running"]
        for row in rows():
            # The totals keep the highest numbers, below them comes one row for each second and stream.
            seq, ident = (0xFFFF if row[key] == "TOT" else row[key] for key in ("seq", "id"))
            task.row(row, seq << 16 | ident)
    state = lab.read(lab.BASE)[0]
    task.on_stop = None
    if state.get("error"):
        raise ValueError(state["error"])


def _inject(task):
    raise ValueError("The generator works on a loopback of its own. It sends no captures to an interface")


def _spread(task):
    import openros_lab as lab
    attrs = task.attrs
    first, _, last = attrs.get("sequence", "").partition("-")
    for row in lab.distribution(int(attrs["stream"]) if attrs.get("stream") else None, attrs.get("port") or None,
                                int(first or 0), int(last or first or 1 << 32)):
        task.row(row)


def _content(value, attrs):
    if value == "random":
        raise ValueError("Random data is not available on OpenROS")
    # Unset content may hold anything. It holds zeros here, and so does a specific byte of zero.
    attrs["data"] = "increment" if value == "incrementing" else "zero"


def _byte(value, attrs):
    if value and int(value, 16):
        raise ValueError("The only specific byte on OpenROS is zero")


def _data_fields():
    return [F("Data", "enm", "u4", "data", read=lambda row: "incrementing" if row["data"] == "increment" else "specific byte",
              write=_content, values=DATA, width=80),
            F("Data Byte", "number", "u5", "data-byte", read=lambda row: None if row["data"] == "increment" else "0x0", write=_byte,
              max=255, on="specbyte", radix=16, width=60)]


def _set_of(name, wire, on, optid, *child, **attrs):
    """A list of values the generator would step through. A run on the loopback has none."""
    return F(name, "multinumber", wire, c=[F("", "number", **attrs)], max=16, on=on, optid=optid)


def _pairs(name, wire, second, on, optid):
    return [F(name, "multinumberrange", wire, c=[F("", "numberrange", max=65535)], id2=second, max=16, on=on, optid=optid,
              read=lambda row: None, write=lambda value, attrs: _second(name, second)["_write"](value, attrs)), _second(name, second)]


def _assumed(name, wire, on, key=None, six=False, type="multinumber", child="number", **attrs):
    read = (lambda row: row.get(key) if (row["header-stack"] == "ipv6,udp") == six else None) if key else None
    return F("Assumed " + name, type, wire, key, [F("", child, **attrs)], on=on, ro=1, **({"read": read} if key else {}))


def _in_stack(name, number):
    return {"name": name, "type": "cond", "hidedynamicly": 1, "c": [{"on": "Header Stack", "pred": {"type": "numarrayany", "value": number}}]}


def _packet_fields():
    ether = {"max": 65535, "radix": 16, "values": PROTOCOLS}
    split = lambda on: dict(LINE, on=on)  # noqa: E731
    return [
        tab("General"),
        F("Name", "string", "sfe0010", "name", min=1, width=120),
        F("Header Stack", "multinumber", "U64", "header-stack", [F("", "enm", values=HEADERS)], max=16, width=100),
        LINE, *_data_fields(), LINE,
        F("Port", "opt", "b13c", c=[F("", "enm", "ud8", "port", values=GROUPS)], width=80),
        F("Interface", "opt", "b13d", c=[F("", "enm", "ud9", values=LINKS)], width=100),
        LINE,
        F("Assumed Port", "enm", "u1a0", "assumed-port", opt=1, ro=1, values=default(NONE, "none", GROUPS)),
        F("Assumed Interface", "enm", "u1a1", "assumed-interface", opt=1, ro=1, values=LINKS),
        REMARK,
        {"name": "Raw Packet Templates", "type": "contextmenu", "autostart": 1, "group": "Tools", "link": [], "open": "Traffic Generator",
         "tab": "Raw Packet Templates"},
        tab("MAC", on="mac"),
        F("Src.", "multimacnetwork", "Rc9", c=[F("", "macnetwork")], maskid="Rdd", max=16, on="mac", optid="b12d"),
        F("Dst.", "multimacnetwork", "Rc8", c=[F("", "macnetwork")], maskid="Rdc", max=16, on="mac", optid="b12c"),
        _set_of("Protocol", "Uca", "mac", "b12e", **ether), split("mac"),
        _assumed("Src.", "R191", "mac", type="multiraw", child="macaddr"), _assumed("Dst.", "R190", "mac", type="multiraw", child="macaddr"),
        _assumed("Protocol", "U192", "mac", **ether),
        tab("VLAN", on="vlan"),
        _set_of("Priority", "Ucb", "vlan", "b12f", max=7), _set_of("VLAN ID", "Ucc", "vlan", "b130", max=4095),
        _set_of("Protocol", "Ucd", "vlan", "b131", **ether), split("vlan"),
        _assumed("Priority", "U193", "vlan"), _assumed("VLAN ID", "U194", "vlan"), _assumed("Protocol", "U195", "vlan", **ether),
        tab("IP", on="ip"),
        F("Src.", "multinetwork", "Ud3", c=[F("", "network", range=1)], maskid="Ude", max=16, on="ip", optid="b137"),
        F("Dst.", "multinetwork", "Ud4", c=[F("", "network", range=1)], maskid="Udf", max=16, on="ip", optid="b138"),
        _set_of("Protocol", "Ud2", "ip", "b136", max=255, values=CARRIED_IP),
        F("Gateway", "opt", "b13e", c=[F("", "ipaddr", "uda")], on="ip"), split("ip"),
        _set_of("DSCP (+ECN)", "Uce", "ip", "b132", max=255), _set_of("IP ID", "Ucf", "ip", "b133", max=65535),
        _set_of("Frag. Offset", "Ud0", "ip", "b134", max=65535), _set_of("TTL", "Ud1", "ip", "b135", max=255), split("ip"),
        _assumed("Src.", "U19b", "ip", "assumed-src", type="multiipaddr", child="ipaddr"),
        _assumed("Dst.", "U19c", "ip", "assumed-dst", type="multiipaddr", child="ipaddr"),
        _assumed("Protocol", "U19a", "ip", "assumed-protocol", values=CARRIED_IP), split("ip"),
        _assumed("DSCP (+ECN)", "U196", "ip"), _assumed("IP ID", "U197", "ip"), _assumed("Frag. Offset", "U198", "ip"),
        _assumed("TTL", "U199", "ip", "assumed-ttl"),
        tab("UDP", on="udp"),
        *_pairs("Src. Port", "Ud5", "Ue0", "udp", "b139"), *_pairs("Dst. Port", "Ud6", "Ue1", "udp", "b13a"), split("udp"),
        _assumed("Src. Port", "U19d", "udp"), _assumed("Dst. Port", "U19e", "udp"),
        tab("TCP", on="tcp"),
        *_pairs("TCP Src. Port", "Ueb", "Uec", "tcp", "b14d"), *_pairs("TCP Dst. Port", "Ued", "Uee", "tcp", "b14e"),
        *_pairs("TCP SYN", "Uef", "Uf0", "tcp", "b14f"), *_pairs("TCP ACK", "Uf1", "Uf2", "tcp", "b150"),
        _set_of("TCP Data Offset", "Uf3", "tcp", "b151", max=15),
        F("TCP Flags", "multinumber", "Uf4", c=[F("", "enm", values=FLAGS)], on="tcp", optid="b152"),
        _set_of("TCP Window Size", "Uf5", "tcp", "b153", max=65535), _set_of("TCP Urgent Pointer", "Uf6", "tcp", "b154", max=65535), split("tcp"),
        *(_assumed("TCP " + name, wire, "tcp") for name, wire in (
            ("Src. Port", "U1b0"), ("Dst. Port", "U1b1"), ("SYN", "U1b2"), ("ACK", "U1b3"), ("Data Offset", "U1b4"))),
        _assumed("TCP Flags", "U1b5", "tcp", child="enm", values=FLAGS),
        _assumed("TCP Window Size", "U1b6", "tcp"), _assumed("TCP Urgent Pointer", "U1b7", "tcp"),
        tab("Raw", on="raw"),
        F("Header", "multistring", "Sd7", c=[F("", "string")], max=16, on="raw", optid="b13b"), split("raw"),
        _assumed("Header", "S19f", "raw", type="multistring", child="string"),
        tab("IPv6", on="ipv6"),
        F("Src.", "multinetwork6", "Ae6", c=[F("", "network6", deflen=0)], maskid="Ue8", max=16, on="ipv6", optid="b14a"),
        F("Dst.", "multinetwork6", "Ae7", c=[F("", "network6", deflen=0)], maskid="Ue9", max=16, on="ipv6", optid="b14b"),
        _set_of("Next Header", "Ue4", "ipv6", "b148", max=255, values=CARRIED_IP),
        F("Gateway", "opt", "b14c", c=[F("", "ip6addr", "aea")], on="ipv6"),
        _set_of("Traffic Class", "Ue2", "ipv6", "b146", max=255), _set_of("Flow Label", "Ue3", "ipv6", "b147", max=65535),
        _set_of("Hop Limit", "Ue5", "ipv6", "b149", max=255), split("ipv6"),
        _assumed("Src.", "A1ae", "ipv6", "assumed-src", True, type="multiip6addr", child="ip6addr"),
        _assumed("Dst.", "A1af", "ipv6", "assumed-dst", True, type="multiip6addr", child="ip6addr"),
        _assumed("Next Header", "U1ac", "ipv6", "assumed-protocol", True, values=CARRIED_IP),
        _assumed("Traffic Class", "U1aa", "ipv6"), _assumed("Flow Label", "U1ab", "ipv6"),
        when("specbyte", "Data", one_of(2)),
        *(_in_stack(name, number) for name, number in (("mac", 1), ("vlan", 2), ("ip", 3), ("udp", 4), ("tcp", 7), ("raw", 5), ("ipv6", 6))),
    ]


def _footer(value, attrs):
    if value != "true":
        raise ValueError("The generator always adds its footer. Turn Special Footer on")


def _raw_rows():
    """Streams choose from this table, so it lists the packet templates too."""
    return [*console("tool/traffic-generator/raw-packet-template/print", {}),
            *({**row, "dynamic": True, "header": "udp6" if row["header-stack"] == "ipv6,udp" else "udp4", "special-footer": True,
               "header-length": 48 if row["header-stack"] == "ipv6,udp" else 28}
              for row in console("tool/traffic-generator/packet-template/print", {}))]


def _raw_fields():
    offsets = {"type": "multinumber", "width": 80}
    return [
        F("Name", "string", "sfe0010", "name", min=1, width=120),
        F("Port", "opt", "bb", c=[F("", "enm", "ua", "port", values=GROUPS)], width=80),
        F("Header", "multilinestring", "s2", "header", cols=10, lines=6, width=100),
        F("Header Length", "number", "u3", "header-length", **{"def": NONE}, opt=1, ro=1, width=45),
        LINE, *_data_fields(),
        F("Random Byte Offsets And Masks", "multituple", c=[
            F("Offset", "multinumber", "U6", c=[F("", "number", max=255)]),
            F("Mask", "multinumber", "U7", c=[F("", "number", **{"def": 255}, max=255, opt=1, radix=16)])], max=16, on="random", sep=":"),
        F("Random Ranges", "multi", "Me", c=[F("", "tuple", c=[
            F("Offset", "number", "u1", max=255),
            F("Width", "enm", "u2", **{"def": 32}, values=static(n8="8", n16="16", n32="32")),
            F("Range", "numberrange", "u3", highid="u4")], sep=":")], max=16, on="random"),
        F("IP Header Offset", offsets["type"], "U8", c=[F("", "number", max=65535)], max=2, width=80),
        F("IPv6 Header Offset", offsets["type"], "Ud", c=[F("", "number", max=65535)], max=2, width=80),
        F("UDP Header Offset", offsets["type"], "U9", c=[F("", "number", max=65535)], max=1, width=80),
        F("Special Footer", "bool", "bc", "special-footer", write=_footer),
        AUTOMATIC, REMARK,
        when("random", "Data", one_of(1)), when("specbyte", "Data", one_of(2)),
    ]


def _single(value, attrs):
    first, _, last = value.partition("-")
    if last and last != first:
        raise ValueError("Use one packet size instead of a range")
    attrs["packet-size"] = "" if first == "0" else first


def _count(key):
    def write(value, attrs):
        attrs[key] = "" if value == "0" else value
    return write


GENERATOR = [
    T("Traffic Generator", "item", (119, 1), "tool/traffic-generator", [
        F("Test ID", "number", "u5", "test-id", max=255),
        F("Latency Distribution Max.", "number", "u8", "latency-distribution-max", postfix="us"),
        F("Stats Samples To Keep", "number", "u7", "stats-samples-to-keep"),
        LINE,
        F("Latency Distribution Samples", "number", "u3", "latency-distribution-samples", ro=1),
        F("Latency Distribution Measure Interval", "string", "s4", "latency-distribution-measure-interval", ro=1),
        {"name": "Quick Start", "type": "contextmenu", "group": "Tools", "link": [], "open": "Traffic Generator", "tab": "Quick Start"},
        {"type": "buttonsep"},
        F("Start", "doit", c=_run_fields(), cmd=1, **{"global": 1}), F("Stop", "doit", cmd=2, **{"global": 1}),
        {"type": "buttonsep"},
        {"name": "Inject Pcap", "type": "contextmenu", "group": "Tools", "link": [], "open": "Traffic Generator", "tab": "Inject Pcap"},
        {"type": "buttonsep"},
        {"name": "Stats", "type": "contextmenu", "autostart": 1, "group": "Tools", "link": [], "open": "Traffic Generator Stats"},
        {"type": "buttonsep"},
        statusbar(F("Running", "bool", "b1", "running", ro=1)),
    ], name="Traffic Generator Settings", run={1: _begin, 2: _finish}),
    command("Inject Pcap", "action", (119, 1), _inject, start=6, poll=8, cancel=7, hide=1, nonpublic=1, request=[
        F("Interface", "enm", "u1", "interface", values=LINKS),
        F("Old Pcap File", "string", "s3", "file", title="Pcap File", on="oldfileman", values=dynamic(72)),
        F("Pcap File", "string", "s3", "file", on="newfileman", values=dynamic(72, 5)),
        F("Speed Multiplier", "fixedpoint", "u4", "speed", **{"def": 1000}, scale=1000, values=static(n4294967295="blast")),
        F("Loop", "bool", "b5", "loop"),
        {"name": "newfileman", "type": "cond", "hide": 1, "c": [{"pred": {"type": "supportmsgid"}}]},
        {"name": "oldfileman", "type": "cond", "hide": 1, "c": [{"pred": {"type": "not", "pred": {"type": "supportmsgid"}}}]},
    ], c=[F("Iteration", "number", "u64"), F("Tx Packets", "number", "u66"), F("Tx Bytes", "number", "u67")]),
    command("Quick Start", "query", (119, 1), _quick_start, start=1, cancel=2, hide=1, nonpublic=1, request=[
        *_run_fields(), _second("A range of packet sizes", "Ue")],
        c=[_sequence("Seq", "u65", "seq"), _sequence("ID", "u6b", "id"), *_counted(brief=True)]),
    T("Ports", "map", (119, 8), "tool/traffic-generator/port", [
        F("Name", "string", "sfe0010", "name", min=1, width=80), F("Interface", "enm", "u1", "interface", values=LINKS, width=100),
        F("First Header", "enm", "u2", "first-header", opt=1, ro=1, values=HEADERS, width=80),
        ENABLE, BROKEN, AUTOMATIC,
    ], name="Traffic Generator Port", change=_generator("tool/traffic-generator/port", disabled="false"),
        fulltitle="Traffic Generator Ports", nameval="Name", prefix="port", refetchonchange=1),
    T("Packet Templates", "map", (119, 9), "tool/traffic-generator/packet-template", _packet_fields(), name="Packet Template",
      change=_generator("tool/traffic-generator/packet-template", disabled="false"),
      fulltitle="Traffic Generator Packet Templates", nameval="Name", prefix="packet-template"),
    T("Raw Packet Templates", "map", (119, 6), "tool/traffic-generator/raw-packet-template", _raw_fields(), name="Raw Packet Template",
      rows=_raw_rows, change=_generator("tool/traffic-generator/raw-packet-template", disabled="false"),
      fulltitle="Traffic Generator Raw Packet Templates", nameval="Name", prefix="packet-template"),
    T("Streams", "map", (119, 2), "tool/traffic-generator/stream", [
        F("Name", "string", "sfe0010", "name", min=1, width=100),
        F("Default Port", "enm", "ub", "default-port", opt=1, ro=1, values=GROUPS, width=80),
        F("Port", "opt", "ba", c=[F("", "enm", "u9", "port", read=_known("port"), values=GROUPS)], width=80),
        F("ID", "number", "u3", "id", max=255, width=45),
        F("Packet Size", "numberrange", "u4", "packet-size", write=_single, defhigh=0, deflow=0, highid="u5", max=65535, min=1, opt=1, width=80),
        F("Packet Count", "number", "uc", "packet-count", write=_count("packet-count"), opt=1),
        F("Mbps", "number", "u7", "mbps", read=lambda row: round(row["mbps"]), write=_count("mbps"), opt=1, width=50),
        F("PPS", "number", "u6", "pps", write=_count("pps"), opt=1, width=50),
        F("Tx Template", "enm", "u8", "tx-template", values=RAW_PACKETS, width=100),
        ENABLE, BROKEN,
    ], name="Packet Stream", change=_generator("tool/traffic-generator/stream", disabled="false"),
        fulltitle="Traffic Generator Streams", nameval="Name", prefix="str"),
]
LATENCY = command("Latency Distribution", "query", (119, 7), _spread, start=NONE, ordered=1, **MEASURES, request=[
    F("Stream ID", "opt", c=[F("", "number", "u2", "stream")]), F("Port", "opt", c=[F("", "enm", "u1", "port", values=GROUPS)]),
    F("Sequence", "opt", c=[F("", "numberrange", "u3", "sequence", highid="u4")]), F("", "number", "u186a0", nonpublic=1),
], c=[F("Latency", "string", "s5", "latency", width=100), F("Count", "bignumber", "q7", "count", width=60),
      F("Share", "fixedpoint", "u8", "share", max=100000, postfix="%", scale=1000, width=200)])
del LATENCY["autorefresh"]
GENERATOR_STATS = [
    T("Streams", "map", (119, 4), None, [_sequence("Seq", "u65", "seq"), _sequence("ID", "u6b", "id"), *_counted()],
      name="Traffic Generator Stream Stats", rows=_measured("stream"), nameval=_joined("Seq", "ID", ":"), ro=1),
    LATENCY,
    T("Ports", "map", (119, 5), None, [_sequence("Seq", "u65", "seq"), _group(False), *_counted(unknown=True)],
      name="Traffic Generator Port Stats", rows=_measured("port"), nameval=_joined("Seq", "Port", ":"), ro=1),
    T("Raw", "map", (119, 3), None, [_sequence("Seq", "u65", "seq"), _group(True), _sequence("ID", "u6b", "id"),
                                    *_counted(order="Rx Out of Order Packets")],
      name="Traffic Generator Raw Stream Stats", rows=_measured("raw"), nameval=_joined("Seq", _joined("ID", "Port", ":"), ":"), ro=1),
]


WINDOWS = [W(name, tabs, group="Tools") for name, tabs in (
    ("Ping", [PING]), ("Traceroute", [TRACEROUTE]), ("Torch", [TORCH]), ("Profile", [PROFILE]), ("IP Scan", [SCAN]),
    ("Bandwidth Test", [BANDWIDTH]), ("BTest Server", BTEST), ("Speed Test", [SPEED]), ("Ping Speed", [PING_SPEED]),
    ("Flood Ping", [FLOOD]), ("WoL", [WOL]), ("Packet Sniffer", SNIFFER), ("Netwatch", [NETWATCH]), ("Email", EMAIL), ("SMS", SMS),
    ("Graphing", GRAPHING), ("MAC Server", MAC_SERVER), ("RoMON", ROMON), ("Traffic Monitor", [MONITOR]),
    ("Traffic Generator", GENERATOR), ("Apptraffic", APPTRAFFIC),
)]
WINDOWS.insert(-1, W("Traffic Generator Stats", GENERATOR_STATS, group="Tools", nonpublic=1,
                     owner={"title": "Traffic Generator", "group": "Tools"}))
WINDOWS.append(W("Apptraffic Counters", [COUNTERS], group="Tools", _internal=1))
