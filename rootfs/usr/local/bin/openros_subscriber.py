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
import time

BASE = "user-manager/"
ATTRIBUTE = BASE + "attribute"
GROUP, PLAN, ASSIGN, LIMIT, BIND = (BASE + key for key in
    ("user/group", "profile", "user-profile", "limitation", "profile-limitation"))
EDIT = "add set remove"
SCHEMAS = {
    ATTRIBUTE: (EDIT, "*name *#vendor-id *#type-id *value-type packet-types !standard-name !subscriber-reply !custom"),
    GROUP: (EDIT, "*name outer-auths inner-auths attributes comment"),
    PLAN: (EDIT, "*name validity starts-when override-shared-users price name-for-users comment"),
    ASSIGN: (EDIT + " activate", "*user *profile !state !end-time !start-time !time-left !name-for-users "
             "!active-limitations !quota-usage !quota-remaining !quota-reset-time !admission"),
    LIMIT: (EDIT, "*name session-limit idle-timeout download-upload-limit transfer-limit rx-tx-rate-limit "
            "rx-tx-rate-limit-burst rx-tx-rate-limit-burst-threshold rx-tx-rate-limit-burst-time "
            "#rate-limit-priority rx-tx-min-rate rx-tx-min-rate-limit reset-counters-start-time reset-counters-interval comment"),
    BIND: (EDIT, "*profile *limitation from-time till-time weekdays comment !login-window !active-now !next-change"),
}
DEFAULTS = {ATTRIBUTE: {"packet-types": "Access-Accept"}, GROUP: {"attributes": ""}, PLAN: {"validity": 0}, ASSIGN: {},
            LIMIT: {"session-limit": 0, "idle-timeout": 0, "rx-tx-rate-limit": ""}, BIND: {}}
HINTS = {
    ATTRIBUTE: "Add OpenROS- prefixed vendor-specific reply names for a private dictionary vendor. "
               "Provide its enterprise number and attribute code. Installed dictionary records cannot be edited.",
    GROUP: "Choose direct pap, chap or eap-ttls. TTLS requires an explicit inner pap or chap selection and HTTPS-style server credential. Choose only eap-ttls to deny direct password authentication.",
    PLAN: "Use starts-when=assigned or first-accounting to begin at the first verified NAS Start. Shared-user override accepts off, unlimited or a number. Zero validity means no expiration.",
    ASSIGN: "Additional profiles queue in creation order. Signed accounting advances the queue after expiry once all sessions close. Activate starts the chosen profile immediately while the subscriber is offline. Remove used entries before deleting the last current profile.",
    LIMIT: "Limits apply per session unless a counter interval is selected. Intervals are hourly, daily, weekly or monthly in UTC with an optional start. Cumulative limits and shared users require NAS accounting. MikroTik rates use NAS rx/tx order.",
    BIND: "Use UTC HH:MM times and weekdays mon through sun. Overnight windows continue into the next day. Overlapping limitations all apply. Multiple limitations on one profile require signed NAS accounting.",
}
REPLIES = {"Filter-Id", "Framed-Pool", "Mikrotik-Group", "Mikrotik-Address-List", "Mikrotik-Delegated-IPv6-Pool"}
REPLIES.update({"Reply-Message", "Framed-IPv6-Pool", "Delegated-IPv6-Prefix-Pool", "Tunnel-Private-Group-Id"})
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
    return "/".join(str(min(pair[i] for pair in ceilings)) for i in (0, 1))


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
    if not re.fullmatch(rf"[1-9][0-9]{{0,8}}{unit}/[1-9][0-9]{{0,8}}{unit}", value):
        raise ValueError("Use positive paired seconds or rates in NAS rx/tx order, e.g. 10/10 or 5M/20M")
    result = []
    for item in value.split("/"):
        multiplier = {"k": 1000, "M": 10**6, "G": 10**9}.get(item[-1], 1)
        number = int(item[:-1] if multiplier != 1 else item) * multiplier
        if seconds and number > 86400:
            raise ValueError("Burst time exceeds one day")
        result.append(number)
    return result


def rate_limit(row):
    values = [row.get(k, "") for k in RATES]
    if row.get("rx-tx-min-rate-limit"):
        if values[-1] and values[-1] != row["rx-tx-min-rate-limit"]:
            raise ValueError("Minimum rate and its legacy alias disagree")
        values[-1] = row["rx-tx-min-rate-limit"]
    if values[4] == 0:
        values[4] = ""
    while values and values[-1] == "":
        values.pop()
    if not values:
        return ""
    if "" in values or len(values) in (2, 3):
        raise ValueError("Use base rate, optionally all three burst fields, then priority and minimum rate in order")
    pairs = []
    for i, value in enumerate(values):
        if i == 4:
            if type(value) is not int or not 1 <= value <= 8:
                raise ValueError("Rate priority must be 1 through 8")
            continue
        pairs.append(_pair(value, seconds=i == 3))
    if len(pairs) >= 4:
        for i in range(2):
            if pairs[1][i] < pairs[0][i] or pairs[2][i] > pairs[1][i]:
                raise ValueError("Burst rate must cover both the base rate and burst threshold")
            if len(pairs) > 4 and pairs[4][i] > pairs[0][i]:
                raise ValueError("Minimum rates cannot exceed base rates")
    return " ".join(map(str, values))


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


def attributes(value, tables=None):
    definitions = {r["name"]: r["value-type"] for r in (tables or {}).get(ATTRIBUTE, [])}
    result = {}
    for entry in value.split(",") if value else ():
        key, _, arg = entry.strip().partition("=")
        if (key not in REPLIES and key not in definitions or key in result
                or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,63}", arg)):
            raise ValueError("Expected unique supported RADIUS reply attributes with simple values")
        if definitions.get(key) == "integer" and (not re.fullmatch("0|[1-9][0-9]{0,9}", arg) or int(arg) > 0xffffffff):
            raise ValueError("Expected an unsigned 32-bit subscriber attribute")
        if definitions.get(key) == "ipaddr" and str(ipaddress.IPv4Address(arg)) != arg:
            raise ValueError("Expected a canonical IPv4 subscriber attribute")
        result[key] = arg
    return result


def dictionary(tables):
    """Only private definitions in the isolated instance. Never extend system defaults."""
    groups = {}
    names, seen = set(), set()
    for row in tables[ATTRIBUTE]:
        vendor, code = row["vendor-id"], row["type-id"]
        name, kind = row["name"], row["value-type"]
        if (not re.fullmatch(r"OpenROS-[A-Za-z][A-Za-z0-9-]{0,44}", name)
                or not 1 <= vendor <= 0xffffff or not 1 <= code <= 255
                or vendor in (9, 311, 14988) or kind not in ("integer", "string", "ipaddr")
                or row["packet-types"] != "Access-Accept"):
            raise ValueError("Use a private OpenROS- name, enterprise number, code 1–255 and supported reply type")
        if (vendor, code) in seen or name.lower() in names or len(seen) >= 64:
            raise ValueError("Use at most 64 vendor attributes, each with a unique name and code")
        seen.add((vendor, code))
        names.add(name.lower())
        groups.setdefault(vendor, []).append(f"ATTRIBUTE {name} {code} {kind}")
    lines = []
    for vendor, entries in sorted(groups.items()):
        marker = "OpenROS-Enterprise-" + str(vendor)
        lines.extend([f"VENDOR {marker} {vendor}", f"BEGIN-VENDOR {marker}", *entries, f"END-VENDOR {marker}"])
    return "\n".join(lines) + "\n"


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
    if every == "disabled":
        if raw:
            raise ValueError("Choose a counter interval before setting a start time")
        return None
    if every not in ("hourly", "daily", "weekly", "monthly"):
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


def validate(tables):
    dictionary(tables)
    users = tables[BASE + "user"]
    groups = {r["name"] for r in tables[GROUP]}
    if any(r.get("group") and r["group"] not in groups for r in users):
        raise ValueError("Unknown subscriber group or group in use")
    for row in tables[GROUP]:
        attributes(row["attributes"], tables)
        outer = (row.get("outer-auths") or "pap,chap").split(",")
        inner = row["inner-auths"].split(",") if row.get("inner-auths") else []
        if (set(outer) - {"pap", "chap", "eap-ttls"} or len(outer) != len(set(outer))
                or set(inner) - {"pap", "chap"} or len(inner) != len(set(inner))
                or bool(inner) != ("eap-ttls" in outer)):
            raise ValueError("Choose separate outer methods and set inner pap or chap only for EAP-TTLS")
    for row in users:
        attributes(row.get("attributes", ""), tables)
        if row.get("caller-id") and not re.fullmatch("[a-zA-Z0-9_.+@:-]{1,64}", row["caller-id"]):
            raise ValueError("Use an exact Calling-Station-Id with simple characters")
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
        if not any((rate_limit(row), byte_replies(row), row["session-limit"], row["idle-timeout"])):
            raise ValueError("Configure at least one limitation")
        if period(row, int(time.time())) and not (byte_replies(row) or row["session-limit"]):
            raise ValueError("Counter intervals require a time or byte quota")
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
    if owners != {r["user"] for r in tables[ASSIGN]}:
        raise ValueError("Activate another profile or remove the other subscriptions for this user first")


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


def effective_replies(row, tables):
    group = _find(tables[GROUP], "name", row["group"]) if row.get("group") else None
    replies = attributes(group["attributes"], tables) if group else {}
    replies.update(attributes(row.get("attributes", ""), tables))
    return replies


def accounting_class(row, tables, ledger_key):
    """Opaque group and subscription binding, independent of activation time."""
    assignment = selected(tables, row["name"]) or {}
    group = _find(tables[GROUP], "name", row["group"]) if row.get("group") else {}
    values = [row[".id"], row["name"], row.get("caller-id", ""), row.get("address", ""), group,
              assignment.get(".id", ""), assignment.get("profile", "")]
    key = hmac.digest(bytes.fromhex(ledger_key), b"OpenROS RADIUS Class binding v1", "sha256")
    return b"OR1-" + hmac.digest(key, json.dumps(values, sort_keys=True).encode(), "sha256").hex().encode()


def compile_user(row, tables, *, inner=False):
    checks = [f'Cleartext-Password := "{row["password"]}"']
    replies = []
    if row.get("address"):
        replies.append("Framed-IP-Address := " + row["address"])
    limits = [row.get("session-timeout", 0)]
    if row.get("caller-id"):
        checks.append(f'Calling-Station-Id == "{row["caller-id"]}"')
    group = _find(tables[GROUP], "name", row["group"]) if row.get("group") else {}
    outer = (group.get("outer-auths") or "pap,chap").split(",")
    methods = set(group.get("inner-auths", "").split(",")) if inner else set(outer)
    if inner and "eap-ttls" not in outer or not methods.intersection(("pap", "chap")):
        return None
    if "chap" not in methods:
        checks.extend(("User-Password =* ANY", "CHAP-Password !* ANY"))
    elif "pap" not in methods:
        checks.extend(("CHAP-Password =* ANY", "User-Password !* ANY"))
    replies.extend(f'{k} := "{v}"' for k, v in effective_replies(row, tables).items())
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
