# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Rows and changes behind the firewall windows.

The client splits some properties over several fields: a limit is a rate, a period, a burst and a unit. The fields of
such a property are called "limit/rate" and so on here. split() gives their values and joined() puts them together."""
import ipaddress
import threading
import zlib

import openros_firewall_rules as rules
import openros_qos as qos
from openros_winbox_forms import M2, Names, STD_ID, U, bindings, choices, decode, encode, handle, holds, interfaces, seconds, text

FILTER, NAT, MANGLE, RAW, LIST = ("ip/firewall/" + part for part in ("filter", "nat", "mangle", "raw", "address-list"))
OWN = {FILTER: "filter", NAT: "nat", LIST: "address-list"}
PERIODS = {"sec": "1", "min": "60", "hour": "3600"}


def printed(menu):
    from openros_management import execute
    return execute(menu + "/print", {}, encrypted=True)[0]


def listed(menu):
    """The rows of a rule menu with counters and flags. IPv4 filter, NAT and lists are read from the firewall itself."""
    if menu in OWN:
        from openros_firewall import shown
        return shown(OWN[menu])
    return printed(menu)


def edited(menu, verb, attrs, row=None):
    ident = row[".id"] if row else None
    if menu in OWN:
        from openros_firewall import change
        return change(OWN[menu], verb, attrs, ident)
    if verb.startswith("reset-counters"):
        import openros_ipv6
        return openros_ipv6.change(menu, verb, {".id": ident} if ident else {})
    from openros_management import execute
    return execute(menu + "/" + verb, {**({".id": ident} if ident else {}), **attrs}, encrypted=True)[1]


# ---- properties shown in several fields ----
def _rate(value):
    """10k/1m as the client sends it: the amount and the length of the period in seconds."""
    sign, value = ("!", value[1:]) if value.startswith("!") else ("", value)
    amount, _, every = value.partition("/")
    every = f"{seconds(every):g}" if every else "1"
    return f"{sign}{amount}" + (f",{every}" if every != "1" else "")


def _period(value):
    amount, _, every = value.partition(",")
    every = PERIODS.get(every, every)
    return amount + (f"/{every}s" if every not in ("", "1") else "")


def split(key, value):
    if not value:
        return {}
    value = rules.full(key, text(value))
    if key == "limit":
        body, _, mode = value.rpartition(":")
        rate, _, burst = body.rpartition(",")
        return {"rate": _rate(rate), "burst": burst, "mode": mode}
    if key == "dst-limit":
        body, _, expire = value.rpartition("/")
        rate, burst, by = body.split(",")
        return {"rate": _rate(rate), "burst": burst, "by": by, "expire": f"{seconds(expire):g}"}
    if key == "time":
        # The window has no place for the ! of a time. An edit there keeps it.
        inverted, plain = rules.invert(value)
        span, _, days = plain.partition(",")
        return {"span": span, "days": days, **({"not": "true"} if inverted else {})}
    if key == "psd":
        return dict(zip(("threshold", "delay", "low", "high"), value.split(",")))
    if key == "connection-limit":
        count, _, size = value.partition(",")
        return {"count": count, "size": size, "both": f"{count}/{size}"}
    if key == "tos":
        number, _, mask = value.partition("/")
        return {"value": number, "mask": mask}
    if key == "icmp-options":
        kind, _, code = value.partition(":")
        return {"type": kind, "code": code}
    if key == "headers":
        names, _, how = value.removeprefix("!").rpartition(":")
        return {"names": names, "how": how, "not": str(value.startswith("!")).lower()}
    how, _, by = value.partition(":")
    return {"how": "change" if how == "set" else how, "by": by}


# What a field means when the client turns its property on and leaves the field alone.
UNSET = {"limit": {"rate": "1", "burst": "5", "mode": "packet"},
         "dst-limit": {"rate": "1", "burst": "5", "by": "dst-address", "expire": "100"},
         "time": {"span": "0s-1d", "days": ",".join(rules.DAYS)},
         "psd": {"threshold": "21", "delay": "3s", "low": "3", "high": "1"},
         "connection-limit": {"count": "100"}, "tos": {"value": "0x0", "mask": ""}, "icmp-options": {"type": "0", "code": ""},
         "headers": {"names": "", "how": "exact", "not": "false"}, "new-ttl": {"how": "change", "by": "0"}}


def joined(key, part):
    if key == "limit":
        return f"{_period(part['rate'])},{part['burst']}:{part['mode']}"
    if key == "dst-limit":
        return f"{_period(part['rate'])},{part['burst']},{part['by']}/{part['expire']}s"
    if key == "time":
        first, _, last = part["span"].partition("-")
        return ("!" if part.get("not") else "") + f"{first}-{last or '1d'},{part['days']}"
    if key == "psd":
        return ",".join(part[name] for name in ("threshold", "delay", "low", "high"))
    if key == "connection-limit":
        if "both" in part:
            count, _, mask = part["both"].partition("/")
            size = ipaddress.IPv4Network("0.0.0.0/" + mask).prefixlen if mask else 32
            return f"{count},{size}"
        return f"{part['count']},{part.get('size') or 64}"
    if key == "tos":
        return part["value"] + (f"/{part['mask']}" if part["mask"] not in ("", "0xff") else "")
    if key == "icmp-options":
        return part["type"] + (f":{part['code']}" if part["code"] else "")
    if key == "headers":
        return ("!" if part["not"] == "true" else "") + f"{part['names']}:{part['how']}"
    return f"{'set' if part['how'] == 'change' else part['how']}:{part['by']}"


def numbered(value, values):
    """An ICMP type by its number. The client's list has words for the common ones."""
    sign, value = ("!", value[1:]) if value.startswith("!") else ("", value)
    kind, colon, code = value.partition(":")
    words = {label.replace(" ", "-"): number for number, label in choices(values).items() if label}
    return f"{sign}{words.get(kind.replace(' ', '-'), kind)}{colon}{code}"


def refused(name, why):
    """Write for a field that nothing on the router can use. A rule must never lose a matcher without a word."""
    def write(value, attrs):
        if value not in ("", "false"):
            raise ValueError(f"{name} is not available on OpenROS: {why}")
    return {"read": lambda row: None, "write": write}


def chosen(key):
    """Read and write for a number or an address whose zero says that it is not set."""
    return {"read": lambda row: row.get(key),
            "write": lambda value, attrs: attrs.__setitem__(key, "" if value in ("0", "0.0.0.0") else value)}


def gathered(attrs, row):
    """The attributes with every split property put together again. What the client did not send keeps its value."""
    found = {key: value for key, value in attrs.items() if "/" not in key}
    for key in dict.fromkeys(key.partition("/")[0] for key in attrs if "/" in key or key in UNSET):
        sent = {name.partition("/")[2]: value for name, value in attrs.items() if name.startswith(key + "/")}
        if not sent and found.get(key) not in ("", "true", None):
            # One field holds this property in this window.
            continue
        turned = found.pop(key, None)
        have = split(key, (row or {}).get(key))
        if key == "connection-limit" and "both" not in sent:
            have.pop("both", None)
        if turned == "" or turned is None and not have and key != "new-ttl":
            if have:
                found[key] = ""
            continue
        optional = {"mask", "code"}
        parts = {**UNSET[key], **have, **{name: value for name, value in sent.items() if value != "" or name in optional}}
        found[key] = joined(key, parts)
    return found


# ---- changes ----
def changer(menu, page):
    """The change function of a rule tab. page() gives the tab, whose fields tell what the client could show."""
    family = 6 if menu.startswith("ipv6/") else 4

    def change(verb, attrs, row):
        if verb not in ("add", "set"):
            return edited(menu, verb, attrs, row)
        attrs = gathered(attrs, row)
        action = attrs.get("action") or (row or {}).get("action") or "accept"
        for key in {key for taken in rules.TAKES.values() for key in taken} - set(rules.TAKES.get(action, ())):
            # The client sends the fields of an action it no longer shows. Only those of the chosen one count.
            attrs.pop("to-address" if family == 6 and key == "to-addresses" else key, None)
        if row:
            attrs = {key: value for key, value in attrs.items()
                     if value != text(row.get(key)) and not (value == "" and unseen(page(), row, key))}
            if not attrs:
                return row
        return edited(menu, verb, attrs, row)
    return change


def unseen(page, row, key):
    """Whether the client could not show the value a rule has, such as an interface that is gone. A client that sends
    nothing for it does not ask to clear it, and clearing it would make the rule match more than it should."""
    if not row.get(key):
        return False
    names = Names()
    for node in bindings(page):
        if node.get("_key") == key:
            value = text(node["_read"](row) if "_read" in node else row[key])
            try:
                return not encode(node, value, M2(), names)
            except (ValueError, KeyError, OverflowError):
                return True
    return False


def command(menu, verb):
    """A button that acts on the whole table."""
    def run(request, reply, row):
        edited(menu, verb, {})
    return run


def plain_change(menu):
    """A change that sends only what is new. The client sends every field of the form."""
    def change(verb, attrs, row):
        if verb == "set":
            attrs = {key: value for key, value in attrs.items() if value != text(row.get(key))}
            if not attrs:
                return row
        return edited(menu, verb, attrs, row)
    return change


def track(verb, attrs, row):
    """Connection tracking. Only what is new is written: the client sends every timeout."""
    import openros_conntrack as conntrack
    now = conntrack.read(conntrack.TRACKING)[0]
    attrs = {key: value for key, value in attrs.items() if value != text(now.get(key))}
    return conntrack.change(conntrack.TRACKING, verb, attrs) if attrs else now


def numbered_type(family):
    """The type of an echo request goes by number in the list of connections. The field takes words."""
    def read(row):
        return text(row.get("icmp-type"))
    return read


def list_rows(menu):
    """The entries of the address lists. What the router looked up for a name hangs below the entry with the name."""
    rows = listed(menu)
    for row in rows:
        if row.get("parent"):
            row["parent"] = str(int(row["parent"][1:], 16))
    return rows


def list_change(menu):
    def change(verb, attrs, row):
        if verb == "set":
            attrs = {key: value for key, value in attrs.items() if value != text(row.get(key))}
            if not attrs:
                return row
        return edited(menu, verb, attrs, row)
    return change


# ---- names for the choices of other fields ----
def named(names):
    """Rows of a table that holds only names. The numbers stay the same as long as the name does."""
    return [{".id": f"*{zlib.crc32(name.encode()) & 0x7FFFFFFF or 1:X}", "name": name} for name in names]


def chains(menu):
    """The chains of a rule table: the ones the router has and the ones its rules make."""
    def rows():
        own = tuple(rules.HOOKS[menu.rpartition("/")[2]])
        used = {row[key] for row in saved(menu) for key in ("chain", "jump-target") if row.get(key)}
        return [{".id": f"*{n:X}", "name": name} for n, name in enumerate(own, 1)] + named(sorted(used - set(own)))
    return rows


def saved(menu):
    """The saved rows of a menu, without counters."""
    if menu in OWN:
        import openros_firewall as firewall
        state = firewall._load()
        return state["address-list"] if menu == LIST else [row for row in state["rules"] if firewall.kind(row) == OWN[menu]]
    import openros_ipv6
    return openros_ipv6.saved().get(menu, [])


def lists(menu):
    """The names of the address lists: those with entries and those that rules fill or look at."""
    def rows():
        found = {row["list"] for row in listed(menu)}
        for part in rules.HOOKS:
            for row in saved(menu.rpartition("/")[0] + "/" + part):
                found |= {row[key].removeprefix("!") for key in ("src-address-list", "dst-address-list", "address-list") if row.get(key)}
        return named(sorted(found))
    return rows


def marks(what):
    def rows():
        import openros_ipv6
        tables = {**openros_ipv6.saved(), "ip/firewall": [*saved(FILTER), *saved(NAT)]}
        if what == "packet":
            tables["queue"] = [{"packet-mark": name} for name in qos.marks()]
        return [{".id": "*0", "name": "no-mark"}] + named(rules.marks(tables, what))
    return rows


# ---- queues ----
def half(key, place, plain=text):
    """Upload or download of a value that the console writes as upload/download."""
    def read(row):
        parts = text(row.get(key)).split("/")
        return plain(parts[place]) if len(parts) == 2 and parts[place] else None
    return {"read": read, "write": lambda value, attrs: attrs.__setitem__(f"{key}/{place}", value)}


def spent(value):
    """A time as a plain number of seconds, which some fields of the queues show."""
    return f"{seconds(text(value) or '0s'):g}"


def stays(name, value):
    """A field that OpenROS has nothing for. It shows what holds and refuses anything else."""
    def write(new, attrs):
        if new not in ("", value):
            raise ValueError(name + " is not available on OpenROS yet")
    return {"read": lambda row: value, "write": write}


def queued(menu):
    """A change of a queue. The two directions come in two fields, and the console takes them together."""
    def change(verb, attrs, row):
        found = {key: value for key, value in attrs.items() if key[-2:] not in ("/0", "/1")}
        for key in dict.fromkeys(key[:-2] for key in attrs if key not in found):
            have = text((row or {}).get(key)) or f"{qos.DEFAULTS[key]}/{qos.DEFAULTS[key]}"
            found[key] = "/".join(old if new is None else new or qos.DEFAULTS[key]
                                  for old, new in zip(have.split("/"), (attrs.get(f"{key}/0"), attrs.get(f"{key}/1"))))
        found = gathered(found, row)
        return qos.change(menu, verb, {**({".id": row[".id"]} if row else {}), **found})
    return change


def waiting(request, reply, row):
    """The bytes and packets that wait in all queues."""
    found = qos.backlog()
    reply.add(U, 1, min(sum(item[2] for item in found.values()), 0xFFFFFFFF)).add(U, 2, min(sum(item[1] for item in found.values()), 0xFFFFFFFF))


def type_rows():
    """The queue types. The client gets the settings of every kind, those of the others at their defaults."""
    every = {key: value for table in qos.TYPE_FIELDS.values() for key, value in table.items()}
    return [{**every, **row} for row in qos.read(qos.TYPE)]


def type_change(verb, attrs, row):
    if verb in ("add", "set"):
        kind = attrs.get("kind") or (row or {}).get("kind") or "pfifo"
        # The form holds the settings of every kind. Only those of the chosen one count.
        attrs = {key: value for key, value in attrs.items() if key in ("name", *qos.TYPE_FIELDS[kind])
                 and (row is None or value != text(row.get(key)))}
        if row is None or kind != row["kind"]:
            attrs["kind"] = kind
        if not attrs:
            return row
    return qos.change(qos.TYPE, verb, {**({".id": row[".id"]} if row else {}), **attrs})


def interface_queues():
    """The interfaces that the Interfaces window shows. It shares the table, and leaves out the kernel's own devices."""
    from openros_interfaces import view
    shown = {row["name"] for row in view()[0]}
    return [row for row in qos.read(qos.INTERFACE) if row["interface"] in shown]


def in_milliseconds(key):
    return {"read": lambda row: f"{seconds(row[key]) * 1000:g}" if row.get(key) else None,
            "write": lambda value, attrs: attrs.__setitem__(key, f"{value}ms" if float(value) >= 1 or not float(value) else f"{float(value) * 1000:g}us")}


def in_microseconds(key):
    """The largest number stands for no threshold."""
    return {"read": lambda row: f"{seconds(row[key]) * 1000000:g}" if row.get(key) else "4294967295",
            "write": lambda value, attrs: attrs.__setitem__(key, "" if value in ("", "4294967295") else f"{float(value) / 1000:g}ms"
                                                          if float(value) >= 1000 else value + "us")}


def as_mask(key):
    return {"read": lambda row: str(ipaddress.IPv4Network("0.0.0.0/" + row[key]).netmask),
            "write": lambda value, attrs: attrs.__setitem__(key, str(ipaddress.IPv4Network("0.0.0.0/" + value).prefixlen))}


class Beside(dict):
    """The SET command of a tab that shows more of a table which other windows own. Requests without the field of this
    tab go on to theirs."""
    passing = threading.local()

    def __init__(self, field):
        super().__init__({0xFE0003: self.work})
        self.field = field

    def __contains__(self, cmd):
        return super().__contains__(cmd) and not getattr(self.passing, "on", False)

    def work(self, request, reply, row):
        from openros_winbox_objects import WRITE_LOCK
        if not holds(request, U, int(self.field["id"][1:], 16)):
            self.passing.on = True
            try:
                return handle((20, 0), 0xFE0003, request, reply)
            finally:
                self.passing.on = False
        number = request.one(U, STD_ID)
        name = next((name for name, known in interfaces().items() if known == number), None)
        if name is None:
            raise ValueError("no such interface")
        import openros_safemode as safe
        with safe.consistent(), WRITE_LOCK:
            qos.change(qos.INTERFACE, "set", {".id": name, "queue": decode(self.field, request, Names())})
        return reply.add(U, STD_ID, number)


# ---- the IPv6 menu ----
def answered(menu, verb, attrs, row=None):
    from openros_management import execute
    return execute(menu + "/" + verb, {**({".id": row[".id"]} if row else {}), **attrs}, encrypted=True)[1]


def addresses():
    import openros_ipv6_address as address
    return address.read()


def address_change(verb, attrs, row):
    import openros_ipv6_address as address
    if row is not None and text(row.get("dynamic")) == "true":
        raise ValueError("The router made this address by itself. It cannot be changed here")
    return address.change(verb, {**({".id": row[".id"]} if row else {}), **attrs})


def unset_is_0(key):
    """A number that is 0 on the wire while nothing is set."""
    return {"read": lambda row: text(row.get(key) or 0), "write": lambda value, attrs: attrs.__setitem__(key, value or "0")}


def nd_change(menu):
    def change(verb, attrs, row):
        if row is not None and text(row.get("dynamic")) == "true":
            raise ValueError("This prefix belongs to an address of the router. Change that address")
        return answered(menu, verb, attrs, row)
    return change


def nd_settings():
    row = printed("ipv6/nd/settings")[0]
    distance = row.get("ra-route-distance") or row.get("default-metric")
    return [{**row, "distance": text(distance) if str(distance).isdigit() and int(distance) < 256 else None}]


def nd_settings_change(verb, attrs, row):
    now = nd_settings()[0]
    found = {}
    if attrs.get("distance") not in (None, "", "0", now["distance"]):
        found["ra-route-distance"] = attrs["distance"]
    if "ra-ignored-options" in attrs and attrs["ra-ignored-options"] != (now.get("ra-ignored-options") or "none"):
        found["ra-ignored-options"] = attrs["ra-ignored-options"]
    return answered("ipv6/nd/settings", "set", found) if found else now


def neighbors():
    """The neighbor table, with the mark of those that say they are routers."""
    import json
    from openros_interfaces import view
    from openros_network import command as system
    routers = {(item["dst"], item["dev"]) for item in json.loads(system("ip", "-6", "-j", "neigh", "show")) if "router" in item}
    ports = {row["name"]: row for row in view()[0]}
    return [{**row, "status": ",".join(row["status"] if isinstance(row.get("status"), list) else [row.get("status") or ""]).lower(),
             "router": (row["address"], row["interface"]) in routers, "vrf": ports.get(row["interface"], {}).get("vrf") or "main"}
            for row in printed("ipv6/neighbor")]


def neighbor_change(verb, attrs, row):
    if verb == "set" and text(row.get("dynamic")) == "true":
        raise ValueError("This entry was learned. Make it static first")
    return answered("ipv6/neighbor", verb, attrs, row)


def pools():
    """The pools of the router, and those that a DHCPv6 client keeps filled."""
    rows = printed("ipv6/pool")
    lasts = {row.get("pool-name"): row.get("prefix-expires-after") for row in printed("ipv6/dhcp-client")} if any(
        text(row.get("dynamic")) == "true" for row in rows) else {}
    return [{**row, "valid": lasts.get(row["name"]) if text(row.get("dynamic")) == "true" else None,
             "invalid": not row.get("actual-prefix")} for row in rows]


def pool_change(verb, attrs, row):
    if row is not None and text(row.get("dynamic")) == "true":
        raise ValueError("The DHCPv6 client fills this pool. Change the client")
    return answered("ipv6/pool", verb, attrs, row)


def settings6():
    import openros_ipv6_address as address
    return [address.settings()]


def settings6_change(verb, attrs, row):
    import openros_ipv6_address as address
    now = address.settings()
    attrs = {key: value for key, value in attrs.items() if value != "" and value != text(now.get(key))}
    if attrs:
        address.change_settings(attrs)
    return address.settings()


STEPS = {"disabled": "stopped", "stopped": "stopped", "starting": "searching...", "searching": "searching...", "waiting-for-link": "searching...",
         "expired": "searching...", "requesting": "requesting...", "bound": "bound", "renewing": "renewing...", "rebinding": "rebinding...",
         "requesting-information": "requesting info...", "assignment-failed": "error", "released": "idle"}


def in_hex(duid):
    return "0x" + duid.replace(":", "") if duid else None


def clients6():
    from openros_dhcp6_client import own_duid
    rows = printed("ipv6/dhcp-client")
    for row in rows:
        try:
            row["identity"] = in_hex(row.get("duid") or own_duid(row).hex())
        except (OSError, ValueError):
            row["invalid"] = True  # the interface is gone
        row["step"] = STEPS.get(row.get("status"), "stopped")
        row["use-interface-duid"] = row.get("use-interface-duid", True)
    return rows


def client6_change(verb, attrs, row):
    """The form sends the fields of a request it no longer shows. Only those of the chosen one count."""
    request = attrs.get("request") or text((row or {}).get("request"))
    if verb in ("add", "set") and "request" in attrs:
        hidden = [] if "prefix" in request else ["pool-name", "pool-prefix-length", "prefix-hint", "custom-iapd-id", "accept-prefix-without-address"]
        hidden += [] if "address" in request else ["custom-iana-id", "accept-prefix-without-address"]
        attrs = {**attrs, **{key: "" for key in hidden if key in attrs or (row or {}).get(key)}}
        if verb == "add":
            attrs = {key: value for key, value in attrs.items() if value != ""}
    return answered("ipv6/dhcp-client", verb, attrs, row)


def servers6():
    return [{**row, "invalid": row.get("status") == "stopped"} for row in printed("ipv6/dhcp-server")]


def bindings6():
    return [{**row, "duid": in_hex(row["duid"]), "last-seen": row.get("last-seen") or "never"} for row in printed("ipv6/dhcp-server/binding")]


def binding6_change(verb, attrs, row):
    attrs, now = dict(attrs), row or {}
    if attrs.pop("prefix-or-address-pool", "") not in ("", text(now.get("prefix-or-address-pool"))):
        raise ValueError("The pool of a binding is that of its server")
    if attrs.get("address", "").endswith("/128"):
        attrs["address"] = attrs["address"][:-4]
        attrs.setdefault("binding-type", "address")
    if verb == "set" and text(now.get("dynamic")) == "true":
        raise ValueError("This binding is a lease. Make it static first")
    return answered("ipv6/dhcp-server/binding", verb, attrs, row) if attrs or verb != "set" else row


def no_reconfigure(request, reply, row):
    raise ValueError("Reconfigure messages are not available on OpenROS yet")


def relays6():
    rows = printed("ipv6/dhcp-relay")
    for row in rows:
        toward = "%" + row["upstream-interface"] if row.get("upstream-interface") else ""
        row["servers"] = ",".join(server + toward for server in text(row["dhcp-server"]).split(","))
    return rows


def relay6_change(verb, attrs, row):
    attrs = dict(attrs)
    if "servers" in attrs:
        found = [server.partition("%")[::2] for server in attrs.pop("servers").split(",") if server]
        toward = {dev for _, dev in found}
        if len(toward) > 1:
            raise ValueError("All servers of a relay are reached through one interface")
        attrs.update({"dhcp-server": ",".join(server for server, _ in found), "upstream-interface": "".join(toward)})
        if verb == "add":
            attrs = {key: value for key, value in attrs.items() if value != ""}
    return answered("ipv6/dhcp-relay", verb, attrs, row)


def count_anew(request, reply, row):
    from openros_dhcp_edge import reset_passed
    reset_passed()
    return reply


def relayed(verb, attrs, row):
    raise ValueError("The relay forgets a binding by itself when its life time ends")


def usual(name, value):
    """A switch of a feature that OpenROS lacks. Its usual setting means nothing here, so it is not shown. Another one is refused."""
    return {**stays(name, value), "read": lambda row: None}
