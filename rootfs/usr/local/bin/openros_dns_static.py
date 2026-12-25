# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The records of /ip dns static and the settings of /ip dns.

The DNS cache answers from these records before it asks a server. Records with a regular expression or with subdomain
matching form one list that is searched in order, before the records for a single name. A name that has a record of any
type belongs to this router, so no server is asked about its other types.
"""
from collections import OrderedDict
import fcntl
import functools
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import time

FIELDS = {"A": ("address",), "AAAA": ("address",), "CNAME": ("cname",), "FWD": ("forward-to",),
          "MX": ("mx-preference", "mx-exchange"), "NS": ("ns",), "NXDOMAIN": (),
          "SRV": ("srv-priority", "srv-weight", "srv-port", "srv-target"), "TXT": ("text",)}
DATA = tuple(dict.fromkeys(field for fields in FIELDS.values() for field in fields))
NUMBERS = {"mx-preference", "srv-priority", "srv-weight", "srv-port"}
HOSTS = {"cname", "mx-exchange", "ns", "srv-target"}
# The hotspot writes the addresses and names of its pages here. The DNS cache reads it without any rights.
GUESTS = Path("/run/openros-hotspot-names")
NEIGHBORS = Path("/run/openros-neighbor-names")
COMMON = ("name", "regexp", "type", "ttl", "match-subdomain", "address-list", "disabled", "comment")
LISTED = {"A", "AAAA", "FWD"}
LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
# The name of a record can hold a *, which stands for itself: only a question for the * itself finds the record.
OWNER = re.compile(r"[a-z0-9_*](?:[a-z0-9_*-]{0,61}[a-z0-9_*])?")
STATES = 2000


# ---- regular expressions ----
class Pattern:
    """A regular expression that reads each character of a name once. Who sends the question chooses the name, so the
    time an expression takes must not depend on how it repeats itself."""

    CLASSES = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "lower": "a-z", "upper": "A-Z", "xdigit": "0-9A-Fa-f",
               "space": r"\s", "punct": r"!-/:-@\[-`{-~"}
    WORDS = {"CATEGORY_DIGIT": str.isdecimal, "CATEGORY_SPACE": str.isspace, "CATEGORY_WORD": lambda c: c.isalnum() or c == "_"}

    def __init__(self, text):
        from re import _parser
        if not 1 <= len(text) <= 255 or not text.isascii() or not text.isprintable():
            raise ValueError("Use a regular expression of up to 255 printable characters")

        def named(match):
            if match[1] not in self.CLASSES:
                raise ValueError(f"The regular expression names an unknown class {match[1]}")
            return self.CLASSES[match[1]]
        try:
            tree = _parser.parse(re.sub(r"\[:(\w+):\]", named, text))
            if tree.state.flags & ~re.UNICODE:
                raise ValueError("The regular expression sets options, which it cannot")
        except (re.error, OverflowError, RecursionError) as exc:
            raise ValueError(f"The regular expression is not valid: {getattr(exc, 'msg', 'too long')}") from None
        # A state is (kind, what it takes, the states after it). State 0 is the end.
        self.states, self.work = [("match", None, ())], 0
        self.start = self._sequence(list(tree), 0)
        self._forget()

    def _state(self, kind, what, after):
        if len(self.states) >= STATES:
            raise ValueError("The regular expression repeats too much")
        self.states.append((kind, what, after))
        return len(self.states) - 1

    def _sequence(self, nodes, after):
        for op, value in reversed(nodes):
            after = self._node(str(op), value, after)
        return after

    def _node(self, op, value, after):
        self.work += 1
        if self.work > 20000:
            raise ValueError("The regular expression repeats too much")
        if op == "LITERAL":
            return self._state("char", self._both(chr(value)), (after,))
        if op == "NOT_LITERAL":
            return self._state("char", self._all() - self._both(chr(value)), (after,))
        if op == "ANY":
            return self._state("char", self._all(), (after,))
        if op == "IN":
            return self._state("char", self._set(value), (after,))
        if op == "AT" and str(value) in ("AT_BEGINNING", "AT_BEGINNING_STRING", "AT_END", "AT_END_STRING"):
            return self._state("begin" if "BEGIN" in str(value) else "end", None, (after,))
        if op == "SUBPATTERN" and not value[1] and not value[2]:
            return self._sequence(list(value[3]), after)
        if op == "BRANCH":
            return self._state("split", None, tuple(self._sequence(list(part), after) for part in value[1]))
        if op in ("MAX_REPEAT", "MIN_REPEAT"):
            low, high, part = value
            part = list(part)
            if str(high) == "MAXREPEAT":
                loop = self._state("split", None, ())
                self.states[loop] = ("split", None, (self._sequence(part, loop), after))
                after = loop
            else:
                if high > STATES:
                    raise ValueError("The regular expression repeats too much")
                end = after
                for _ in range(high - low):
                    after = self._state("split", None, (self._sequence(part, after), end))
            if low > STATES:
                raise ValueError("The regular expression repeats too much")
            for _ in range(low):
                after = self._sequence(part, after)
            return after
        raise ValueError("The regular expression uses something other than characters, sets, groups, repeats, | ^ and $")

    @staticmethod
    def _all():
        return frozenset(map(chr, range(128)))

    @staticmethod
    def _both(chars):
        """Small and capital letters are the same in a name."""
        return frozenset(chars.lower() + chars.upper())

    def _set(self, items):
        found, inverse = set(), False
        for op, value in items:
            op = str(op)
            if op == "NEGATE":
                inverse = True
            elif op == "LITERAL":
                found.add(chr(value))
            elif op == "RANGE":
                found.update(map(chr, range(value[0], value[1] + 1)))
            elif op == "CATEGORY":
                name = str(value)
                test = self.WORDS[name.replace("_NOT_", "_")]
                found.update(c for c in self._all() if test(c) != ("_NOT_" in name))
        found = self._both("".join(found))
        return self._all() - found if inverse else found

    def _follow(self, starts, first=False, last=False):
        """The states reached without reading a character."""
        seen, waiting = set(), list(starts)
        while waiting:
            number = waiting.pop()
            if number in seen:
                continue
            seen.add(number)
            kind, _, after = self.states[number]
            if kind == "split" or kind == "begin" and first or kind == "end" and last:
                waiting.extend(after)
        return frozenset(seen)

    def _forget(self):
        # The sets of states met so far, and which one follows on each character. This makes a name cost one look-up
        # for each character. A long table is dropped and built again.
        self.sets, self.numbers, self.moves, self.ends = [], {}, [], []
        self._number(self._follow([self.start], first=True))

    def _number(self, states):
        if states not in self.numbers:
            self.numbers[states] = len(self.sets)
            self.sets.append(states)
            self.moves.append({})
            self.ends.append(0 in states or 0 in self._follow(states, last=True))
        return self.numbers[states]

    def search(self, name):
        if len(self.sets) > 2000:
            self._forget()
        now = 0
        for char in name:
            if 0 in self.sets[now]:
                return True
            move = self.moves[now].get(char)
            if move is None:
                taken = [self.states[n][2][0] for n in self.sets[now] if self.states[n][0] == "char" and char in self.states[n][1]]
                # The expression can begin at each character, unless it says otherwise.
                move = self._number(self._follow([*taken, self.start]))
                self.moves[now][char] = move
            now = move
        return self.ends[now]


# ---- records ----
def host(value, what="static DNS name", label=LABEL):
    name = value.lower().removesuffix(".")
    if len(name) > 253 or not all(label.fullmatch(part) for part in name.split(".")):
        raise ValueError(f"invalid {what}")
    return name


def lifetime(value):
    """Seconds of a TTL. Zero means that nobody keeps the answer."""
    from openros_dhcp import interval
    if re.fullmatch(r"0+s?|0+:00:00", value):
        return 0
    seconds = interval(value)
    if not 1 <= seconds <= 2147483647:
        raise ValueError("expected a finite DNS TTL")
    return seconds


def _number(value, field):
    if not re.fullmatch(r"\d{1,5}", str(value)) or int(value) > 65535:
        raise ValueError(f"{field} is a number up to 65535")
    return str(int(value))


def _target(value):
    """Where an FWD record sends its questions: to servers, to a named forwarder or, when empty, to the usual servers."""
    from openros_provider import label
    if not value:
        return ""
    try:
        servers = [ipaddress.ip_address(part.strip()) for part in value.split(",")]
    except ValueError:
        return label(value)
    from openros_resolver import _servers
    return ",".join(_servers(",".join(map(str, servers))))


def _flag(value):
    from openros_network import yes
    return value if type(value) is bool else yes(value or "no")


def guests():
    """The records that the running hotspots give, with the names of their pages."""
    try:
        lines = [line.split() for line in GUESTS.read_text(encoding="ascii").splitlines()]
        return [{"name": host(name), "type": "A", "address": str(ipaddress.IPv4Address(address)), "ttl": "5m"} for address, name in lines]
    except (OSError, ValueError):
        return []


def neighbors():
    """The records of the neighbors that told their names, when the administrator asked for them."""
    result = []
    try:
        for line in NEIGHBORS.read_text(encoding="utf-8").splitlines():
            address, name, ttl, link = line.split(" ", 3)
            address = ipaddress.ip_address(address)
            result.append({"name": host(name), "type": "A" if address.version == 4 else "AAAA", "address": str(address),
                           "ttl": f"{int(ttl)}s", "comment": f"neighbor on {link}"})
    except (OSError, ValueError):
        return []
    return result


def record(attrs):
    """Check one record and return it the way it is kept. The name and the address are always there, and empty when the
    record has none."""
    attrs = {key: value for key, value in attrs.items() if value not in ("", None)}
    if attrs.keys() - {*COMMON, *DATA}:
        raise ValueError("unsupported static DNS property")
    if "name" in attrs and "regexp" in attrs:
        raise ValueError("Use a name or a regular expression, not both")
    if "name" not in attrs and "regexp" not in attrs:
        raise ValueError("A static record needs a name or a regular expression")
    kind = str(attrs.get("type", "")).upper()
    if not kind:
        # The data says what the record is.
        kind = next((kind for kind, fields in FIELDS.items() if any(field in attrs for field in fields)), "A")
        kind = "AAAA" if kind == "A" and ":" in attrs.get("address", "") else kind
    if kind not in FIELDS:
        raise ValueError("Choose the type " + ", ".join(FIELDS))
    foreign = next((key for key in DATA if key in attrs and key not in FIELDS[kind]), None)
    if foreign:
        raise ValueError(f"A record of type {kind} has no {foreign}")
    row = {"name": host(attrs["name"], label=OWNER) if "name" in attrs else "", "address": "", "type": kind, "ttl": attrs.get("ttl", "1d")}
    if "regexp" in attrs:
        Pattern(attrs["regexp"])
        row["regexp"] = attrs["regexp"]
    lifetime(row["ttl"])
    for field in FIELDS[kind]:
        value = attrs.get(field, "")
        if field == "address":
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                address = None
            if address is None or address.version != (4 if kind == "A" else 6) or "%" in value:
                raise ValueError(f"A record of type {kind} needs an IPv{4 if kind == 'A' else 6} address")
            row[field] = str(address)
        elif field in NUMBERS:
            row[field] = _number(value or 0, field)
        elif field in HOSTS:
            if not value:
                raise ValueError(f"A record of type {kind} needs {field}")
            row[field] = host(value, field)
        elif field == "text":
            if len(value.encode()) > 1024 or value and not value.isprintable():
                raise ValueError("Use a text of up to 1024 printable characters")
            row[field] = value
        else:
            row[field] = _target(value)
    match = _flag(attrs.get("match-subdomain", False))
    if match and "regexp" in attrs:
        raise ValueError("Subdomain matching needs a name. A regular expression matches what it says")
    if match or kind == "FWD":
        row["match-subdomain"] = match
    if attrs.get("address-list"):
        if kind not in LISTED:
            raise ValueError("Only records of type A, AAAA and FWD fill an address list")
        from openros_firewall_rules import set_name
        set_name(attrs["address-list"])
        row["address-list"] = attrs["address-list"]
    comment = attrs.get("comment", "")
    if len(comment) > 512 or comment and not comment.isprintable():
        raise ValueError("expected a single-line DNS comment up to 512 characters")
    return {**row, "disabled": _flag(attrs.get("disabled", False)), "comment": comment}


def edited(old, given):
    """A record with some properties changed. What only its former type had goes when the type changes."""
    row = {**old, **given}
    kind = str(given.get("type", "")).upper()
    if kind and kind != old.get("type") and kind in FIELDS:
        kept = {*COMMON, *FIELDS[kind], *given} - ({"address-list"} - given.keys() if kind not in LISTED else set())
        row = {key: value for key, value in row.items() if key in kept}
    return record(row)


def same(first, second):
    keys = ("name", "regexp", "type", *DATA)
    return [first.get(key) or "" for key in keys] == [second.get(key) or "" for key in keys]


def content(row):
    """The data of a record in the usual notation."""
    fields = [row.get(field, "") for field in FIELDS[row["type"]]]
    if row["type"] in ("CNAME", "MX", "NS", "SRV"):
        fields[-1] += "."
    return " ".join(fields)


def plan(rows, forwarders, off=()):
    """The enabled records in the form the cache works with. off: the forwarders that are disabled."""
    result = []
    for attrs in rows:
        row = record(attrs)
        if row["disabled"]:
            continue
        item = {"type": row["type"], "ttl": lifetime(row["ttl"]), "data": content(row) if row["type"] != "FWD" else ""}
        item["regexp" if row.get("regexp") else "name"] = row.get("regexp") or row["name"]
        if row.get("match-subdomain"):
            item["children"] = True
        if row.get("address-list"):
            item["list"] = row["address-list"]
        target = row.get("forward-to")
        if target:
            try:
                item["servers"] = [str(ipaddress.ip_address(part)) for part in target.split(",")]
            except ValueError:
                # The name of a forwarder, or of a server whose address is looked up. This router asks the usual servers.
                if target in off:
                    raise ValueError("Select one enabled forwarder for each active static FWD name")
                if target in forwarders:
                    item["forwarder"] = target
                elif target != "localhost":
                    item["host"] = host(target)
        result.append(item)
    return result


def parents(name):
    while name:
        yield name
        name = name.partition(".")[2]


def hosts(text):
    """The names of a hosts file as records. The router's own name and localhost come from there."""
    rows = []
    for line in text.splitlines():
        address, *names = line.partition("#")[0].split() or [""]
        try:
            kind = "A" if ipaddress.ip_address(address).version == 4 else "AAAA"
            rows += [{"type": kind, "ttl": 0, "data": address, "name": host(name)} for name in names]
        except ValueError:
            continue
    return rows


# Reverse zones of addresses that no public server knows.
PRIVATE = {"0.in-addr.arpa", "10.in-addr.arpa", "127.in-addr.arpa", "254.169.in-addr.arpa", "168.192.in-addr.arpa",
           "0.0.192.in-addr.arpa", "2.0.192.in-addr.arpa", "100.51.198.in-addr.arpa", "113.0.203.in-addr.arpa",
           *(f"{n}.172.in-addr.arpa" for n in range(16, 32)), *(f"{n}.100.in-addr.arpa" for n in range(64, 128)),
           *(f"{n}.in-addr.arpa" for n in range(240, 256)), "c.f.ip6.arpa", "d.f.ip6.arpa",
           *(f"{n}.e.f.ip6.arpa" for n in "89ab"), "8.b.d.0.1.0.0.2.ip6.arpa",
           *(ipaddress.ip_address(address).reverse_pointer for address in ("::", "::1"))}


def private(name, kind):
    """Names that only this network can know. Only servers inside of it are asked about them, unless a forwarder is set."""
    return "." not in name and kind in ("A", "AAAA") or name.endswith(".arpa") and any(part in PRIVATE for part in parents(name))


def nearby(servers):
    """The servers with an address of a private network. Such a server can know the names of the network."""
    return [server for server in servers if ipaddress.ip_address(server).is_private]


class Table:
    """The records of a plan, ready for questions. The caller holds a lock."""

    def __init__(self, rows=()):
        groups, self.exact, self.gone, self.owners = OrderedDict(), {}, {}, {}
        for row in map(dict, rows):
            if row.get("regexp") or row.get("children"):
                key = (row.get("regexp"), row.get("name"))
                groups.setdefault(key, []).append(row)
            else:
                self.exact.setdefault(row["name"], []).append(row)
                if row["type"] == "NXDOMAIN":
                    self.gone[row["name"]] = row
            if row["type"] in ("A", "AAAA") and row.get("name"):
                self.owners.setdefault(ipaddress.ip_address(row["data"]).reverse_pointer, row)
        self.groups = [(Pattern(regexp) if regexp else None, name, rows) for (regexp, name), rows in groups.items()]
        self.matching = functools.lru_cache(4096)(self._matching)

    def _matching(self, name):
        return [rows for pattern, suffix, rows in self.groups
                if (pattern.search(name) if pattern else name == suffix or name.endswith("." + suffix))]

    @staticmethod
    def pick(rows, kind):
        """The records of one name that answer a question for this type."""
        for wanted in ("CNAME", kind, "FWD", "NXDOMAIN"):
            found = [row for row in rows if row["type"] == wanted]
            if found:
                return found if wanted == kind else found[:1]
        return [row for row in rows if row["type"] in FIELDS and row["type"] not in ("FWD", "NXDOMAIN")] if kind == "ANY" else []

    def find(self, name, kind):
        """The records that answer, an empty list when the name has records of other types only, or None when the name is
        not this router's."""
        lists = [*self.matching(name), *([self.exact[name]] if name in self.exact else [])] if self.groups or self.exact else []
        for rows in lists:
            if found := self.pick(rows, kind):
                return found
        for parent in parents(name):
            if parent in self.gone and parent != name:
                return [self.gone[parent]] if not lists else []
        if kind == "PTR" and not lists and name in self.owners:
            owner = self.owners[name]
            return [{"type": "PTR", "ttl": owner["ttl"], "data": owner["name"] + "."}]
        return [] if lists else None


# ---- settings of /ip dns ----
MOMENTS = {"cache-max-ttl": (0, 31536000), "query-server-timeout": (.1, 30), "query-total-timeout": (.1, 30),
           "address-list-extra-time": (0, 21474836), "doh-timeout": (.001, 60)}
COUNTS = {"cache-size": (64, 4194303), "max-udp-packet-size": (64, 65507), "max-concurrent-queries": (1, 1000),
          "max-concurrent-tcp-sessions": (1, 200), "doh-max-server-connections": (1, 100),
          "doh-max-concurrent-queries": (1, 1000)}
USUAL = {"cache-size": "2048", "cache-max-ttl": "1w", "max-udp-packet-size": "4096", "query-server-timeout": "2s",
         "query-total-timeout": "10s", "max-concurrent-queries": "100", "max-concurrent-tcp-sessions": "20",
         "address-list-extra-time": "0s", "use-doh-server": "", "verify-doh-cert": False, "doh-max-server-connections": "5",
         "doh-max-concurrent-queries": "50", "doh-timeout": "5s", "vrf": "main"}


def _seconds(name, value):
    from openros_script import ScriptError, seconds
    try:
        found = seconds(value)
    except ScriptError:
        raise ValueError(f"{name} is not a time") from None
    low, high = MOMENTS[name]
    if not low <= found <= high:
        raise ValueError(f"{name} can be {low:g} to {high} seconds")
    return found


def setting(name, value):
    """One setting in the form it is kept. An empty value means the usual one."""
    if name not in USUAL:
        raise ValueError(f"unknown DNS setting {name}")
    if value in ("", None):
        return USUAL[name]
    if name in COUNTS:
        value, (low, high) = str(value), COUNTS[name]
        value = value.removesuffix("KiB") if name == "cache-size" else value
        if not value.isascii() or not value.isdecimal() or not low <= int(value) <= high:
            raise ValueError(f"{name} can be {low} to {high}")
        return str(int(value))
    if name == "verify-doh-cert":
        return _flag(value)
    if name == "use-doh-server":
        from openros_doh import endpoint
        endpoint(value)
        return value
    if name == "vrf":
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", str(value)):
            raise ValueError("vrf is the name of a VRF, or main")
        return value
    from openros_engine import compact
    return compact(round(_seconds(name, value) * 10**9))


def change(dns, given):
    """Take new settings into the saved ones, which hold only what differs from the usual."""
    for name, value in given.items():
        value = setting(name, value)
        if value == USUAL[name]:
            dns.pop(name, None)
        else:
            dns[name] = value


def settings(dns):
    unknown = dns.keys() - {"servers", "allow-remote-requests", *USUAL}
    if unknown:
        raise ValueError("unknown DNS setting " + sorted(unknown)[0])
    return {**USUAL, **{name: setting(name, dns[name]) for name in USUAL if name in dns}}


def room():
    """The largest cache in KiB that this machine takes: a third of its memory, and always what older versions took."""
    try:
        with open("/proc/meminfo", encoding="ascii") as stream:
            memory = int(re.search(r"^MemTotal:\s+(\d+) kB", stream.read(), re.M)[1])
    except (OSError, TypeError):
        memory = 0
    return max(65536, memory // 3)


def fits(size):
    if int(size) > room():
        raise ValueError(f"cache-size can be up to {room()} KiB with the memory of this router")


def warning(dns):
    """What the administrator should know about the settings, or None."""
    if dns.get("use-doh-server") and not dns.get("verify-doh-cert"):
        return "The certificate of the DNS over HTTPS server is not checked, so somebody on the way can answer in its place"
    if dns.get("answers") == "dhcp-servers":
        return "Answers only the networks of the DHCP servers. Set allow-remote-requests=yes again to answer everywhere"
    return None


def limits(dns=None):
    """The settings as the numbers the cache works with."""
    now = settings(dns or {})
    payload = int(now["max-udp-packet-size"])
    doh = {"url": now["use-doh-server"], "verify": now["verify-doh-cert"], "connections": int(now["doh-max-server-connections"]),
           "queries": int(now["doh-max-concurrent-queries"]), "timeout": _seconds("doh-timeout", now["doh-timeout"])}
    # A backup of a larger router can hold a cache that does not fit here.
    return {"doh": doh, "vrf": now["vrf"] if now["vrf"] != "main" else None,
            "size": min(int(now["cache-size"]), room()) * 1024, "life": int(_seconds("cache-max-ttl", now["cache-max-ttl"])),
            # Below 512 bytes it is no longer a size that DNS can name, only one to cut answers at.
            "payload": max(512, payload), "cut": payload if payload < 512 else None, "server": _seconds("query-server-timeout", now["query-server-timeout"]),
            "total": _seconds("query-total-timeout", now["query-total-timeout"]), "queries": int(now["max-concurrent-queries"]),
            "extra": int(_seconds("address-list-extra-time", now["address-list-extra-time"]))}


def options(dns):
    """The same for dnsmasq, which speaks to the clients."""
    now = settings(dns)
    # The answers of the router itself need room next to the questions that wait for a server.
    waiting = max(150, int(now["max-concurrent-queries"]) + 50)
    # Without all-servers dnsmasq repeats each question that failed.
    # A client has to take 512 bytes in any case. Below that the DNS cache cuts its answers itself.
    return ["no-hosts", "all-servers", f"edns-packet-max={max(512, int(now['max-udp-packet-size']))}", f"dns-forward-max={waiting}",
            f"max-tcp-connections={now['max-concurrent-tcp-sessions']}"]


# ---- address lists ----
KEPT = 4096
MARK = "DNS answer for "


def _locked(paths, patience=1.5):
    until = time.monotonic() + patience
    held = []
    for path in paths:
        lock = path.open("a")
        held.append(lock)
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() > until:
                    for one in held:
                        one.close()
                    raise ValueError("The firewall is busy") from None
                time.sleep(.02)
    return held


def remember(items):
    """Put addresses that DNS answers held into address lists, for as long as the answers may be used. items are
    (list, address, seconds, name)."""
    import openros_firewall as firewall
    import openros_ipv6 as ipv6
    ipv6.RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    held = _locked([firewall.STATE.with_suffix(".lock"), ipv6.RUN / "configuration.lock"])
    try:
        saved, now, fresh = firewall._timed(), firewall.boot_time(), []
        by_key = {(row["family"], row["list"], row["address"]): row for row in saved}
        for name, address, seconds, origin in items:
            address = ipaddress.ip_address(address)
            row = by_key.get((address.version, name, str(address)))
            until = now + max(1, seconds)
            if row is not None and (not row.get("comment", "").startswith(MARK) or row["until"] >= until):
                # An entry the administrator made keeps its own end.
                continue
            if row is None:
                if sum(row.get("comment", "").startswith(MARK) for row in saved) >= KEPT:
                    raise ValueError("Too many addresses from DNS answers in the address lists")
                row = {"family": address.version, "list": name, "address": str(address), "since": now, "comment": MARK + origin}
                saved.append(row)
                by_key[address.version, name, str(address)] = row
                fresh.append((row, False))
            else:
                fresh.append((row, True))
            row["until"] = until
        if not fresh:
            return
        firewall._write(firewall.TIMED, saved)
        if not all([_element(firewall, row, known) for row, known in fresh]):
            # The sets do not take entries that end yet, or a range covers the address. Written again they do.
            families = {row["family"] for row, _ in fresh}
            if 4 in families:
                with firewall.applying():
                    firewall._apply(firewall._load())
            if 6 in families:
                ipv6._apply_firewall(ipv6.saved())
    finally:
        for lock in held:
            lock.close()


def _element(firewall, row, known):
    """Add one address to the sets the rules use now. True when nothing more has to be done."""
    from openros_firewall_rules import set_name
    done = True
    seconds = max(1, int(row["until"] - firewall.boot_time()))
    tables, prefix = (firewall.TABLES, "addr_") if row["family"] == 4 else (("ip6 openros_ipv6",), "v6_")
    for table in tables:
        target = f"element {table} {set_name(row['list'], prefix)} {{ {row['address']}"
        text = (f"delete {target} }}\n" if known else "") + f"add {target} timeout {seconds}s }}\n"
        cp = subprocess.run(["nft", "-f", "-"], input=text, capture_output=True, text=True, timeout=5)
        if cp.returncode and "No such file or directory" not in cp.stderr:
            done = False
        elif cp.returncode and known:
            # The set is not there, or the address is not in it.
            done = False
    return done
