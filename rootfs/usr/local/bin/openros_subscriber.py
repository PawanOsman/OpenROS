# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Compile subscriber policy into FreeRADIUS files-module checks and replies."""
import datetime as dt
import calendar
import hmac
import ipaddress
import json
import re
import secrets
import string
import time

BASE = "user-manager/"
ATTRIBUTE = BASE + "attribute"
GROUP, PLAN, ASSIGN, LIMIT, BIND = (BASE + key for key in
    ("user/group", "profile", "user-profile", "limitation", "profile-limitation"))
USERS = BASE + "user"
EDIT = "add set remove"
SCHEMAS = {
    ATTRIBUTE: (EDIT, "*name #vendor-id *#type-id *value-type packet-types !standard-name !subscriber-reply !custom"),
    GROUP: (EDIT, "*name outer-auths inner-auths attributes comment !default"),
    PLAN: (EDIT, "*name validity starts-when override-shared-users price name-for-users comment"),
    ASSIGN: (EDIT + " activate", "*user *profile !state !end-time !start-time !time-left !name-for-users "
             "!active-limitations !quota-usage !quota-remaining !quota-reset-time !admission"),
    LIMIT: (EDIT, "*name session-limit idle-timeout download-upload-limit transfer-limit rx-tx-rate-limit "
            "rx-tx-rate-limit-burst rx-tx-rate-limit-burst-threshold rx-tx-rate-limit-burst-time "
            "#rate-limit-priority rx-tx-min-rate rx-tx-min-rate-limit reset-counters-start-time reset-counters-interval comment"),
    BIND: (EDIT, "*profile *limitation from-time till-time weekdays comment !login-window !active-now !next-change"),
}
DEFAULTS = {ATTRIBUTE: {"vendor-id": 0, "packet-types": "access-accept"}, GROUP: {"outer-auths": "", "inner-auths": "", "attributes": ""},
            PLAN: {"validity": 0}, ASSIGN: {},
            LIMIT: {"session-limit": 0, "idle-timeout": 0, "rx-tx-rate-limit": ""}, BIND: {}}
HINTS = {
    ATTRIBUTE: "An attribute of your own needs a name, the number of its vendor (zero for a standard one), its type number and "
               "a value type. Users and groups can then send it with an accepted login.",
    GROUP: "Outer methods are what a router may ask with, inner methods what runs inside an encrypted tunnel. The TLS, TTLS and "
           "PEAP methods need a server certificate in the User Manager settings. EAP-TLS checks the certificate of the user "
           "against the certificates that are trusted for userman.",
    PLAN: "Use starts-when=assigned or first-accounting to begin at the first verified NAS Start. Shared-user override accepts off, unlimited or a number. Zero validity means no expiration.",
    ASSIGN: "Additional profiles queue in creation order. Signed accounting advances the queue after expiry once all sessions close. Activate starts the chosen profile immediately while the subscriber is offline. Remove used entries before deleting the last current profile.",
    LIMIT: "Time and byte limits count from the start of the user's profile, or from the last reset with a counter interval. Intervals are hourly, daily, weekly or monthly in UTC with an optional start. Both and shared users require NAS accounting. MikroTik rates use NAS rx/tx order.",
    BIND: "Use UTC HH:MM times and weekdays mon through sun. Overnight windows continue into the next day. Overlapping limitations all apply. Multiple limitations on one profile require signed NAS accounting.",
}
VENDORS = {"standard": 0, "Cisco": 9, "Microsoft": 311, "Mikrotik": 14988}
KINDS = {"a": "ip-address", "p": "ip6-prefix", "s": "string", "u": "uint32"}


def _known():
    """The attributes that need no entry: the common standard ones, and those of the vendor in the order of their numbers."""
    rows = []
    for at, item in enumerate((
            "Framed-IP-Address 8a", "Framed-IP-Netmask 9a", "Session-Timeout 27u", "Idle-Timeout 28u", "Framed-Pool 88s",
            "Framed-IPv6-Address 168a", "Framed-IPv6-Pool 100s", "Framed-IPv6-Prefix 97p", "Delegated-IPv6-Prefix 123p",
            "Tunnel-Type 64u", "Tunnel-Medium-Type 65u", "Tunnel-Private-Group-ID 81s", "Acct-Interim-Interval 85u"), 1):
        name, code = item.split()
        rows.append((at, name, name, int(code[:-1]), code[-1], 0))
    for code, item in enumerate((
            "Recv-Limit u", "Xmit-Limit u", "Group s", "Wireless-Forward u", "Wireless-Skip-Dot1x u", "Wireless-Enc-Algo u",
            "Wireless-Enc-Key s", "Rate-Limit s", "Realm s", "Host-IP a", "Mark-Id s", "Advertise-URL s", "Advertise-Interval u",
            "Recv-Limit-Gigawords u", "Xmit-Limit-Gigawords u", "Wireless-PSK s", "Total-Limit u", "Total-Limit-Gigawords u",
            "Address-List s", "Wireless-MPKey s Management-Protection-Key", "Wireless-Comment s", "Delegated-IPv6-Pool s",
            "DHCP-Option-Set s", "DHCP-Option-Param-STR1 s DHCP-Option-Param-Str1", "DHCP-Option-Param-STR2 s DHCP-Option-Param-Str2",
            "Wireless-VLANID u Wireless-VLAN-ID", "Wireless-VLANIDtype u Wireless-VLAN-ID-Type",
            "Wireless-Minsignal s Wireless-Min-Signal", "Wireless-Maxsignal s Wireless-Max-Signal", "Switching-Filter s"), 1):
        name, kind, *other = item.split()
        rows.append((999 + code, "Mikrotik-" + name, "MT-" + (other or [name])[0], code, kind, 14988))
    return [{".id": f"*{0x7F000000 + at:X}", "name": name, "standard-name": standard, "type-id": code, "value-type": KINDS[kind],
             "vendor-id": vendor, "packet-types": "access-accept"} for at, name, standard, code, kind, vendor in rows]


KNOWN = _known()
# More standard attributes that an answer may carry by name.
REPLIES = {"Filter-Id": "string", "Reply-Message": "string", "Delegated-IPv6-Prefix-Pool": "string",
           **{row["name"]: row["value-type"] for row in KNOWN}}
# Where the name of an item stands in others.
NAMED = {GROUP: ((USERS, "group"),), PLAN: ((ASSIGN, "profile"), (BIND, "profile")), LIMIT: ((BIND, "limitation"),),
         USERS: ((ASSIGN, "user"),)}
# What the server itself puts into an answer, and nobody else may.
RESERVED = {(0, code) for code in (2, 3, 24, 25, 26, 33, 60, 79, 80)} | {(311, code) for code in (7, 8, 12, 16, 17, 26)}
METHODS = {"pap": "User-Password", "chap": "CHAP-Password", "mschap1": "MS-CHAP-Response", "mschap2": "MS-CHAP2-Response"}
OUTER = (*METHODS, "eap-tls", "eap-ttls", "eap-peap", "eap-mschap2")
INNER = (*("ttls-" + method for method in METHODS), "peap-mschap2")
# Groups that always exist. The second one is for the name that a device shows outside of its tunnel.
BUILT_IN = {"default": {"outer-auths": ",".join(OUTER), "inner-auths": ",".join(INNER), "attributes": ""},
            "default-anonymous": {"outer-auths": "eap-ttls,eap-peap", "inner-auths": "", "attributes": ""}}
DAYS = {"mon": "Mo", "tue": "Tu", "wed": "We", "thu": "Th", "fri": "Fr", "sat": "Sa", "sun": "Su"}
RATES = ("rx-tx-rate-limit", "rx-tx-rate-limit-burst", "rx-tx-rate-limit-burst-threshold",
         "rx-tx-rate-limit-burst-time", "rate-limit-priority", "rx-tx-min-rate")


def login_window(binding):
    days = binding.get("weekdays", "")
    start, end = binding.get("from-time", ""), binding.get("till-time", "")
    if not (days or start or end):
        return ""
    selected = days.split(",") if days else list(DAYS)
    if len(selected) != len(set(selected)) or not set(selected) <= DAYS.keys():
        raise ValueError("Use weekdays mon,tue,wed,thu,fri,sat,sun without duplicates")
    if not start and not end:
        start, end = "00:00", "24:00"
    for value in (start, end):
        if not re.fullmatch(r"(?:(?:[01]\d|2[0-3]):[0-5]\d|24:00)(?::00)?", value, re.ASCII):
            raise ValueError("Specify both UTC times to the minute, e.g. 09:00 and 17:30")
    if start[:5] == end[:5] or start[:5] == "24:00":
        raise ValueError("Use distinct start and end times. Only the end may be 24:00")
    prefix = "".join(code for day, code in DAYS.items() if day in selected)
    if start[:5] > end[:5]:
        evening = prefix + start[:5].replace(":", "") + "-2400"
        if end[:5] == "00:00":
            return evening
        following = "".join(code for idx, code in enumerate(DAYS.values()) if list(DAYS)[idx-1] in selected)
        return evening + "," + following + "0000-" + end[:5].replace(":", "")
    return prefix + start[:5].replace(":", "") + "-" + end[:5].replace(":", "")


def schedule(bindings):
    windows = [login_window(binding) for binding in bindings]
    if len(set(windows)) != len(windows) or len(windows) > 1 and "" in windows:
        raise ValueError("A profile cannot duplicate a login window or combine unrestricted and restricted access")
    value = ",".join(windows)
    if len(value) > 240:
        raise ValueError("The combined profile login windows exceed the RADIUS string limit")
    return value


WEEK = 7 * 86400


def spans(binding):
    """Return half-open second ranges on a UTC Monday-to-Monday timeline."""
    if not login_window(binding):
        return [(0, WEEK)]
    start = binding.get("from-time") or "00:00"
    end = binding.get("till-time") or "24:00"
    def seconds(value):
        return 3600 * int(value[:2]) + 60 * int(value[3:5])
    first, last = seconds(start), seconds(end)
    if last < first:
        last += 86400
    days = binding["weekdays"].split(",") if binding.get("weekdays") else DAYS
    ranges = []
    for day in days:
        offset = list(DAYS).index(day) * 86400
        ranges.append((offset + first, min(WEEK, offset + last)))
        if offset + last > WEEK:
            ranges.append((0, offset + last - WEEK))
    return ranges


def active(ranges, now):
    # Jan 1 1970 was a Thursday. Skip touching edges across adjacent windows.
    second = (now + 3 * 86400) % WEEK
    def contains(t):
        return any(a <= t < b for a, b in ranges)
    current = contains(second)
    for delta in sorted({(edge - second) % WEEK for span in ranges for edge in span}):
        if delta and contains((second + delta) % WEEK) != current:
            return current, now + delta
    return current, None


def window_view(binding, now):
    enabled, change = active(spans(binding), now)
    return {**binding, "login-window": login_window(binding) or "always", "active-now": enabled,
            "next-change": _date(change).isoformat() if change else ""}


def combined_rate(limits):
    rates = {v for row in limits if (v := rate_limit(row))}
    if len(rates) < 2:
        return next(iter(rates), "")
    if any(" " in v for v in rates):
        raise ValueError("Overlapping burst policies must specify the same rate and burst settings")
    ceilings = [_pair(v) for v in rates]
    # Zero is no limit.
    return "/".join(str(min((pair[i] for pair in ceilings if pair[i]), default=0)) for i in (0, 1))


def _validate_windows(bindings, tables):
    by_limit = {}
    for row in bindings:
        by_limit.setdefault(row["limitation"], []).append(row)
    if len(by_limit) > 8:
        raise ValueError("A subscriber profile supports at most eight independent limitations")
    ranges = {}
    for name, items in by_limit.items():
        schedule(items)
        ranges[name] = [span for b in items for span in spans(b)]
    limits = {r["name"]: r for r in tables[LIMIT]}
    for left, first in ranges.items():
        for right, second in ranges.items():
            if (left < right and left in limits and right in limits
                    and any(a < d and c < b for a, b in first for c, d in second)):
                combined_rate([limits[left], limits[right]])


def _pair(value, *, seconds=False):
    unit = "" if seconds else "[kMG]?"
    if not re.fullmatch(rf"(?:0|[1-9][0-9]{{0,11}}){unit}/(?:0|[1-9][0-9]{{0,11}}){unit}", value):
        raise ValueError("Use paired seconds or rates in NAS rx/tx order, e.g. 10/10 or 5M/20M. Zero is no limit")
    result = []
    for item in value.split("/"):
        multiplier = {"k": 1000, "M": 10**6, "G": 10**9}.get(item[-1], 1)
        number = int(item[:-1] if multiplier != 1 else item) * multiplier
        if seconds and number > 86400:
            raise ValueError("Burst time exceeds one day")
        result.append(number)
    return result


def rate_limit(row):
    """The rates in one text: rate, burst, threshold, time, priority and the smallest rate. What is not set is zero, and
    the priority eight, when a later part is there. A rate that no router can use, such as a burst below it, is left as
    it was entered."""
    values = [row.get(k, "") for k in RATES]
    if row.get("rx-tx-min-rate-limit"):
        if values[-1] and values[-1] != row["rx-tx-min-rate-limit"]:
            raise ValueError("Minimum rate and its legacy alias disagree")
        values[-1] = row["rx-tx-min-rate-limit"]
    if type(values[4]) is int and not 0 <= values[4] <= 8:
        raise ValueError("Rate priority must be 1 through 8")
    pairs = [value if i == 4 else _pair(value or "0/0", seconds=i == 3) for i, value in enumerate(values)]
    used = [bool(pair) if i == 4 else any(pair) for i, pair in enumerate(pairs)]
    if not any(used):
        return ""
    last = max(i for i, there in enumerate(used) if there)
    # The three burst fields belong together.
    last = 3 if last in (1, 2) else last
    return " ".join(str(value or (8 if i == 4 else "0/0")) for i, value in enumerate(values[:last + 1]))


def byte_replies(row):
    """Map subscriber download to NAS transmit and upload to NAS receive."""
    combined = row.get("transfer-limit") or "0"
    pair = (row.get("download-upload-limit") or "0/0").split("/")
    if len(pair) != 2:
        raise ValueError("Download/upload byte limits must contain two values separated by /")
    replies = []
    for key, value in zip(("Xmit", "Recv", "Total"), [*pair, combined]):
        if not re.fullmatch(r"0|[1-9][0-9]{0,19}", value) or int(value) >= 1 << 64:
            raise ValueError("Use unsigned byte counts below 2^64. Zero means no limit")
        if int(value):
            high, low = divmod(int(value), 1 << 32)
            prefix = "Mikrotik-" + key + "-Limit"
            replies.append(f"{prefix} := {low}")
            if high:
                replies.append(f"{prefix}-Gigawords := {high}")
    return replies


def octets(kind, value, name=""):
    """The bytes of a value on the wire. Raise for one that its type does not have."""
    try:
        if kind == "uint32" and re.fullmatch("0|[1-9][0-9]{0,9}", value):
            return int(value).to_bytes(4, "big")
        if kind == "ip-address":
            address = ipaddress.ip_address(value)
            if name not in REPLIES or (address.version == 6) == ("IPv6" in name):
                return address.packed
        if kind == "ip6-prefix":
            prefix = ipaddress.IPv6Network(value)
            return bytes((0, prefix.prefixlen)) + prefix.network_address.packed[:(prefix.prefixlen + 7) // 8]
        if kind == "hex" and re.fullmatch("0[xX](?:[0-9A-Fa-f]{2}){1,120}", value):
            return bytes.fromhex(value[2:])
        if kind == "string" and re.fullmatch(r"[ !#&-+./0-9:-@A-Z\[\]^_a-z|~-]{1,240}", value):
            return value.encode("ascii")
    except (ValueError, OverflowError):
        pass
    raise ValueError(f"The value of {name or 'the attribute'} does not fit its type {kind}")


def own(tables):
    return {row["name"]: row for row in (tables or {}).get(ATTRIBUTE, ())}


def attributes(value, tables=None):
    """The attributes of an answer, {name: value}. They are written name:value, and name=value in older settings."""
    definitions, result = own(tables), {}
    for entry in value.split(",") if value else ():
        key, _, arg = entry.strip().partition(":" if re.match("[^=]*:", entry) else "=")
        key = key.strip()
        kind = definitions[key]["value-type"] if key in definitions else REPLIES.get(key)
        if kind is None or key in result:
            raise ValueError("input does not match any value of attribute")
        octets(kind, arg, key)
        result[key] = arg
    return result


def answer(name, value, tables):
    """One line of an accepted login for the server. An attribute of the administrator is sent by its numbers."""
    row = own(tables).get(name)
    if row is None:
        return f"{name} := {value}" if REPLIES[name] != "string" else f'{name} := "{value}"'
    number = f"26.{row['vendor-id']}.{row['type-id']}" if row["vendor-id"] else str(row["type-id"])
    return f"Attr-{number} := 0x{octets(row['value-type'], value, name).hex()}"


def definitions(tables):
    """Check the attributes that the administrator added."""
    names, seen = {name.lower() for name in REPLIES}, {(row["vendor-id"], row["type-id"]) for row in KNOWN}
    for row in tables[ATTRIBUTE]:
        number = row["vendor-id"], row["type-id"]
        if row["value-type"] not in ("hex", "ip-address", "ip6-prefix", "string", "uint32"):
            raise ValueError("Choose the value type hex, ip-address, ip6-prefix, string or uint32")
        if row["packet-types"] != "access-accept":
            raise ValueError("The server sends attributes with an accepted login only. Choose access-accept")
        if number in RESERVED or not 0 <= number[0] <= 0xffffff or not 1 <= number[1] <= 255:
            raise ValueError("The server sets this attribute itself")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,62}", row["name"]) or row["name"].lower() in names:
            raise ValueError("Use a new name of letters, digits, dots, hyphens and underscores")
        if number in seen or len(tables[ATTRIBUTE]) > 64:
            raise ValueError("Use at most 64 attributes, each with a vendor and type that no other one has")
        names.add(row["name"].lower())
        seen.add(number)


def price(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:0|[1-9][0-9]{0,8})(?:\.[0-9]{1,2})?", value):
        raise ValueError("Use a nonnegative decimal price with at most two fractional digits")
    units, _, fraction = value.partition(".")
    return units + "." + fraction.ljust(2, "0")


def duration(value):
    match = re.fullmatch(r"([0-9]{1,9})([smhd]?)", str(value))
    if not match:
        raise ValueError("Expected seconds or an s/m/h/d duration")
    result = int(match[1]) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[match[2]]
    if result > 10 * 366 * 86400:
        raise ValueError("Use a validity up to ten years")
    return result


def start_time(tables, profile, now):
    plan = _find(tables[PLAN], "name", profile)
    if not plan:
        raise ValueError("Select an existing subscriber profile")
    return 0 if plan.get("starts-when") == "first-accounting" else now


def period(limit, epoch):
    """UTC reset boundaries, anchored to the original day even in short months."""
    every = limit.get("reset-counters-interval", "disabled")
    raw = limit.get("reset-counters-start-time")
    if every not in ("disabled", "hourly", "daily", "weekly", "monthly"):
        raise ValueError("Use disabled, hourly, daily, weekly or monthly for counter resets")
    if raw:
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}Z?", raw):
            raise ValueError("Use a UTC reset start in YYYY-MM-DDTHH:MM:SS")
        base = dt.datetime.fromisoformat(raw.rstrip("Z")).replace(tzinfo=dt.timezone.utc)
        if not 1970 <= base.year <= 2100:
            raise ValueError("Use a reset year between 1970 and 2100")
    else:
        base = _date(4 * 86400 if every == "weekly" else 0)
    first = int(base.timestamp())
    if every == "disabled":
        return None
    if epoch < first:
        return 0, first
    if every != "monthly":
        seconds = {"hourly": 3600, "daily": 86400, "weekly": 604800}[every]
        start = first + (epoch-first) // seconds * seconds
        return start, start + seconds
    now = _date(epoch)
    def boundary(offset):
        year, month = divmod(now.year * 12 + now.month - 1 + offset, 12)
        day = min(base.day, calendar.monthrange(year, month+1)[1])
        return int(base.replace(year=year, month=month+1, day=day).timestamp())
    return (boundary(-1), boundary(0)) if epoch < boundary(0) else (boundary(0), boundary(1))


def upgrade(data):
    """Settings of earlier versions have no built-in groups, and other words for methods and types."""
    tables = data["tables"]
    for row in tables[ATTRIBUTE]:
        row["value-type"] = {"integer": "uint32", "ipaddr": "ip-address"}.get(row["value-type"], row["value-type"])
        row["packet-types"] = row["packet-types"].lower()
    for row in tables[GROUP]:
        # An empty choice of outer methods meant both direct ones.
        row.setdefault("outer-auths", "pap,chap")
        row["inner-auths"] = ",".join("ttls-" + word if word in METHODS else word for word in row.get("inner-auths", "").split(","))
    for at, (name, values) in enumerate(BUILT_IN.items()):
        if all(row["name"] != name for row in tables[GROUP]) and len(tables[GROUP]) < 512:
            tables[GROUP].insert(at, {".id": f"*{data['next']:X}", "name": name, **values})
            data["next"] += 1


def words(value, known, message):
    chosen = value.split(",") if value else []
    if set(chosen) - set(known) or len(chosen) != len(set(chosen)):
        raise ValueError(message + ", ".join(known))
    return chosen


def validate(tables):
    definitions(tables)
    users = tables[BASE + "user"]
    groups = {r["name"] for r in tables[GROUP]}
    if any(r.get("group") and r["group"] not in groups for r in users):
        raise ValueError("Unknown subscriber group or group in use")
    for row in tables[GROUP]:
        attributes(row["attributes"], tables)
        words(row["outer-auths"], OUTER, "Choose outer methods among ")
        words(row["inner-auths"], INNER, "Choose inner methods among ")
    for row in users:
        attributes(row.get("attributes", ""), tables)
        if row.get("caller-id") and not re.fullmatch("[a-zA-Z0-9_.+@:-]{1,64}", row["caller-id"]):
            raise ValueError("Use an exact Calling-Station-Id with simple characters")
        if row.get("otp-secret") and not re.fullmatch("[A-Z2-7]{16,128}={0,6}", row["otp-secret"]):
            raise ValueError("Use a one-time password secret of 16 to 128 base32 characters (A-Z and 2-7)")
    windows = {}
    for row in tables[BIND]:
        windows.setdefault(row["profile"], []).append(row)
    for bindings in windows.values():
        _validate_windows(bindings, tables)
    for row in tables[PLAN]:
        if row.get("starts-when", "assigned") not in ("assigned", "first-accounting"):
            raise ValueError("Use assigned or first-accounting for profile activation")
        override = row.get("override-shared-users", "off")
        if override not in ("off", "unlimited") and (
                not re.fullmatch(r"[1-9][0-9]{0,2}", override) or int(override) > 512):
            raise ValueError("Shared user override must be off, unlimited or 1..512")
    for row in tables[LIMIT]:
        rate_limit(row), byte_replies(row), period(row, int(time.time()))
    for path, left, first, right, second in (
            (ASSIGN, "user", users, "profile", tables[PLAN]),
            (BIND, "profile", tables[PLAN], "limitation", tables[LIMIT])):
        keys = {r["name"] for r in first}
        refs = {r["name"] for r in second}
        for r in tables[path]:
            if r[left] not in keys or r[right] not in refs:
                raise ValueError("Missing or duplicate subscriber policy reference")
    owners = set()
    for r in tables[ASSIGN]:
        if type(r.get("_since")) is not int or not 0 <= r["_since"] <= 0xffffffff:
            raise ValueError("Missing subscriber activation timestamp")
        if "_queue" in r:
            if r["_queue"] == "waiting" and r["_since"] == 0 and "_closed" not in r:
                continue
            if (r["_queue"] == "used" and type(r.get("_closed")) is int
                    and 1 <= r["_closed"] <= 0xffffffff):
                continue
            raise ValueError("Invalid subscription queue state")
        if r["user"] in owners or "_closed" in r:
            raise ValueError("Each subscriber must have one current profile")
        owners.add(r["user"])
        if not r["_since"] and start_time(tables, r["profile"], 1):
            raise ValueError("Activate pending subscriptions before changing their start policy")
    if {r["user"] for r in tables[ASSIGN] if r.get("_queue") == "waiting"} - owners:
        raise ValueError("A profile cannot wait for one that is not there")


def selected(tables, user):
    return next((a for a in tables[ASSIGN] if a["user"] == user and not a.get("_queue")), None)


def enqueue(tables, entry, now):
    if selected(tables, entry["user"]):
        entry.update({"_queue": "waiting", "_since": 0})
    else:
        entry["_since"] = start_time(tables, entry["profile"], now)


def activate(tables, entry, now, *, manual=False):
    current = selected(tables, entry["user"])
    if current and current is not entry:
        end = _expiry(current, tables)
        current.update({"_queue": "used", "_closed": min(now, end) if end else now})
    entry.pop("_queue", None)
    entry.pop("_closed", None)
    entry["_since"] = now if manual else start_time(tables, entry["profile"], now)


def removed(tables, entry, now):
    """The next profile of the user takes the place of one that was removed."""
    following = next((r for r in tables[ASSIGN] if r["user"] == entry["user"] and r.get("_queue") == "waiting"), None)
    if following and not selected(tables, entry["user"]):
        activate(tables, following, now)


def _find(rows, field, value):
    return next((r for r in rows if r[field] == value), None)


def _expiry(assignment, tables):
    valid = _find(tables[PLAN], "name", assignment["profile"])["validity"]
    return assignment["_since"] + valid if valid and assignment["_since"] else 0


def _date(epoch):
    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc)


def public(row, tables):
    result = dict(row)
    start = result.pop("_since")
    end = _expiry(row, tables)
    result.update({"start-time": _date(start).isoformat() if start else "", "end-time": _date(end).isoformat() if end else "",
                   "state": "pending" if not start else "expired" if end and time.time() >= end else "active"})
    plan = _find(tables[PLAN], "name", row["profile"])
    result["name-for-users"] = plan.get("name-for-users") or plan["name"]
    result["time-left"] = max(0, end - int(time.time())) if end else plan["validity"] or "unlimited"
    if "_queue" in result:
        result["state"] = result.pop("_queue")
        if result["state"] == "used":
            result["time-left"] = 0
            result["end-time"] = _date(result.pop("_closed")).isoformat()
    return result


CHARACTERS = {"numbers": string.digits, "uppercase": string.ascii_uppercase, "lowercase": string.ascii_lowercase}


# How many random names there must be for each one that is made. Nine letters, or seven letters and digits, are enough.
GUESSES = 1 << 32


def batch(number, length, prefix, characters, profile, values):
    """Add subscribers with random names in one step. Passwords are never shown, so each one is the name itself."""
    import openros_access as access
    import openros_radius as radius
    if characters - CHARACTERS.keys() or not characters:
        raise ValueError("Choose the characters of the names")
    if not 1 <= number <= 256 or not 3 <= length <= 32:
        raise ValueError("Add 1 to 256 subscribers with names of 3 to 32 characters")
    if len(prefix) + length < 12:
        raise ValueError("The names are the passwords, so they need at least 12 characters with the prefix")
    pool = "".join(CHARACTERS[kind] for kind in sorted(characters))
    if len(pool) ** length < GUESSES * number:
        # Everyone knows the prefix. Only the random part keeps a name, and with it the password, from being guessed.
        raise ValueError("The names are the passwords. Use a longer random part or more kinds of characters")
    access._require(USERS)
    with access._locked():
        data, previous = access._load(), access._load()
        tables, now = data["tables"], int(time.time())
        taken = {row["name"] for row in tables[USERS]}

        def insert(path, attrs):
            row = {".id": f"*{data['next']:X}", **access.DEFAULT[path], **access._normalize(path, attrs)}
            data["next"] += 1
            if path == ASSIGN:
                enqueue(tables, row, now)
            tables[path].append(row)
        for _ in range(number):
            name = next(name for name in iter(lambda: prefix + "".join(secrets.choice(pool) for _ in range(length)), None)
                        if name not in taken)
            taken.add(name)
            insert(USERS, {**values, "name": name, "password": name})
            if profile:
                insert(ASSIGN, {"user": name, "profile": profile})
        access.validate_settings(data)
        radius.commit(data, previous, access._server_files(tables))
    return number


def group_of(row, tables):
    return _find(tables[GROUP], "name", row.get("group") or "default") or BUILT_IN["default"]


def effective_replies(row, tables):
    return {**attributes(group_of(row, tables)["attributes"], tables), **attributes(row.get("attributes", ""), tables)}


def accounting_class(row, tables, ledger_key):
    """Opaque group and subscription binding, independent of activation time."""
    assignment = selected(tables, row["name"]) or {}
    group = _find(tables[GROUP], "name", row["group"]) if row.get("group") else {}
    values = [row[".id"], row["name"], row.get("caller-id", ""), row.get("address", ""), group,
              assignment.get(".id", ""), assignment.get("profile", "")]
    key = hmac.digest(bytes.fromhex(ledger_key), b"OpenROS RADIUS Class binding v1", "sha256")
    return b"OR1-" + hmac.digest(key, json.dumps(values, sort_keys=True).encode(), "sha256").hex().encode()


# The numbers of the EAP methods in the packets, and the mark that lets a user of the server use each of them.
TYPES = {"eap-tls": ("0d", "Tmp-Integer-2"), "eap-ttls": ("15", "Tmp-Integer-3"), "eap-peap": ("19", "Tmp-Integer-4"),
         "eap-mschap2": ("1a", "Tmp-Integer-5")}


def compile_user(row, tables, *, mode="plain"):
    """The checks and answers of one user: with a password at once, inside a tunnel (ttls, peap), or for EAP itself."""
    group = group_of(row, tables)
    outer, inner = group["outer-auths"].split(","), group["inner-auths"].split(",")
    password, otp, checks = row.get("password"), row.get("otp-secret"), []
    if mode in ("plain", "ttls"):
        methods = {name for name in METHODS if (name in outer if mode == "plain" else "eap-ttls" in outer and "ttls-" + name in inner)}
        if otp:
            # Only a password that arrives readable can have the one-time code at its end.
            methods &= {"pap"}
        if not methods or not password:
            return None
        checks += [f"{attribute} !* ANY" for name, attribute in METHODS.items() if name not in methods]
        if otp:
            checks.append(f'TOTP-Secret := "{otp}"')
    elif mode == "peap":
        if "eap-peap" not in outer or "peap-mschap2" not in inner or not password or otp:
            return None
    else:
        # The name outside of a tunnel needs no password of its own.
        checks = [f"{mark} := 1" for name, (_, mark) in TYPES.items()
                  if name in outer and (name != "eap-mschap2" or password and not otp)]
        if not checks:
            return None
        if not any(inner):
            checks.append("Tmp-Integer-6 := 1")
    if password:
        checks.insert(0, f'Cleartext-Password := "{password}"')
    replies = []
    if row.get("address"):
        replies.append("Framed-IP-Address := " + row["address"])
    limits = [row.get("session-timeout", 0)]
    if row.get("caller-id", "bind") != "bind":
        checks.append(f'Calling-Station-Id == "{row["caller-id"]}"')
    replies.extend(answer(k, v, tables) for k, v in effective_replies(row, tables).items())
    assignment = selected(tables, row["name"])
    if assignment:
        end = _expiry(assignment, tables)
        if end:
            checks.append('Expiration := "' + _date(end).strftime("%d %b %Y %H:%M:%S") + '"')
        bindings = [r for r in tables[BIND] if r["profile"] == assignment["profile"]]
        # Profiles with distinct limits use the live admission projection.
        # Do not send a stale static rate or byte ceiling outside its window.
        if bindings and len({b["limitation"] for b in bindings}) == 1:
            window = schedule(bindings)
            if window:
                checks.append(f'Login-Time := "{window}"')
            limit = _find(tables[LIMIT], "name", bindings[0]["limitation"])
            limits.append(limit["session-limit"])
            if limit["idle-timeout"]:
                replies.append("Idle-Timeout := " + str(limit["idle-timeout"]))
            rate = rate_limit(limit)
            if rate:
                replies.append('Mikrotik-Rate-Limit := "' + rate + '"')
            replies.extend(byte_replies(limit))
    if any(limits):
        replies.append("Session-Timeout := " + str(min(t for t in limits if t)))
    return f'"{row["name"]}" ' + ", ".join(checks), replies
