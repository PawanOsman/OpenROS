# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The table of tracked connections, and how long the kernel keeps each kind of entry."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import time

import openros_firewall_rules as rules

STATE = Path("/etc/openros/conntrack.json")
KERNEL = Path("/proc/sys/net/netfilter")
TRACKING = "ip/firewall/connection/tracking"
TABLES = {"ip/firewall/connection": 4, "ipv6/firewall/connection": 6}
# The L2TP server listens here for every address of the router (openros_routing_l2tp). The list has the one that was called.
LISTENER = "192.0.0.8"
TIMEOUTS = {
    "tcp-syn-sent-timeout": "tcp_timeout_syn_sent", "tcp-syn-received-timeout": "tcp_timeout_syn_recv",
    "tcp-established-timeout": "tcp_timeout_established", "tcp-fin-wait-timeout": "tcp_timeout_fin_wait",
    "tcp-close-wait-timeout": "tcp_timeout_close_wait", "tcp-last-ack-timeout": "tcp_timeout_last_ack",
    "tcp-time-wait-timeout": "tcp_timeout_time_wait", "tcp-close-timeout": "tcp_timeout_close",
    "tcp-max-retrans-timeout": "tcp_timeout_max_retrans", "tcp-unacked-timeout": "tcp_timeout_unacknowledged",
    "udp-timeout": "udp_timeout", "udp-stream-timeout": "udp_timeout_stream", "icmp-timeout": "icmp_timeout",
    "generic-timeout": "generic_timeout"}
SWITCHES = {"loose-tcp-tracking": "tcp_loose", "liberal-tcp-tracking": "tcp_be_liberal"}
MODES = ("auto", "yes", "no")
# The kernel would keep a dead connection far longer. What an administrator saved wins over these.
DEFAULTS = {"tcp-syn-sent-timeout": "5s", "tcp-syn-received-timeout": "5s", "tcp-established-timeout": "1d", "tcp-fin-wait-timeout": "10s",
            "tcp-close-wait-timeout": "10s", "tcp-last-ack-timeout": "10s", "tcp-time-wait-timeout": "10s", "udp-stream-timeout": "3m",
            "icmp-timeout": "10s"}
SCHEMAS = {
    TRACKING: ("set", "enabled " + " ".join("?" + key for key in SWITCHES) + " " + " ".join(TIMEOUTS)
               + " !?active-ipv4 !?active-ipv6 !max-entries !total-entries !total-ip4-entries !total-ip6-entries"),
    **{path: ("remove", "!protocol !src-address !src-port !dst-address !dst-port !reply-src-address !reply-src-port "
              "!reply-dst-address !reply-dst-port !tcp-state !icmp-type !icmp-code !icmp-id !timeout !connection-type "
              "!connection-mark !orig-packets !orig-bytes !orig-rate !repl-packets !repl-bytes !repl-rate "
              "!?seen-reply !?assured !?confirmed !?expected !?dying !?srcnat !?dstnat !?fasttrack !?hw-offload !?uses-helper !gre-key "
              "!orig-fasttrack-packets !orig-fasttrack-bytes !repl-fasttrack-packets !repl-fasttrack-bytes") for path in TABLES},
}
HINTS = {TRACKING: "Timeouts take 30s, 5m or 1d. auto tracks connections while a rule needs them, no leaves every packet untracked.",
         **{path: "Removing a connection makes the router look at its next packet as a new one." for path in TABLES}}
STATES = {"SYN_SENT": "syn-sent", "SYN_SENT2": "syn-sent", "SYN_RECV": "syn-received", "ESTABLISHED": "established",
          "FIN_WAIT": "fin-wait", "CLOSE_WAIT": "close-wait", "LAST_ACK": "last-ack", "TIME_WAIT": "time-wait",
          "CLOSE": "close", "LISTEN": "listen"}
LIMIT = 10000
FAST = ("orig-fasttrack-packets", "orig-fasttrack-bytes", "repl-fasttrack-packets", "repl-fasttrack-bytes")
# Counters of the previous look at the table, which tell the speed of a connection.
_seen = {}


def _saved():
    try:
        found = json.loads(STATE.read_text())
    except FileNotFoundError:
        # Earlier releases kept three of the timeouts with the other sections.
        from openros_sections import _load
        found = {key: value for row in _load()["tables"].get(TRACKING, []) for key, value in row.items() if key != ".id"}
    if not isinstance(found, dict):
        raise ValueError("invalid connection tracking settings")
    return {key: _value(key, value) for key, value in found.items()}


def _value(key, value):
    if key == "enabled":
        if value not in MODES:
            raise ValueError("enabled must be auto, yes or no")
        return value
    if key in SWITCHES:
        return rules.yes(value)
    if key not in TIMEOUTS:
        raise ValueError("unsupported connection tracking setting: " + key)
    length = rules.seconds(str(value))
    if not 1 <= length <= 30 * 86400:
        raise ValueError(key + " must be from one second to 30 days")
    return rules.duration(length)


def _knob(key):
    return KERNEL / ("nf_conntrack_" + {**TIMEOUTS, **SWITCHES}[key])


def _read(name, default="0"):
    try:
        return (KERNEL / name).read_text().strip()
    except OSError:
        return default


def mode():
    """Whether connections are tracked: when a rule needs it, always or never."""
    try:
        return _saved().get("enabled", "auto")
    except (OSError, ValueError, TypeError, AttributeError):
        return "auto"


def _apply(settings):
    undo = []
    try:
        for key, value in settings.items():
            if key == "enabled":
                continue
            knobs = [_knob(key)] + ([KERNEL / "nf_conntrack_icmpv6_timeout"] if key == "icmp-timeout" else [])
            for knob in knobs:
                before = knob.read_text().strip()
                knob.write_text((str(int(value)) if isinstance(value, bool) else str(int(rules.seconds(value)))) + "\n")
                undo.append((knob, before))
    except OSError as exc:
        for knob, before in reversed(undo):
            knob.write_text(before + "\n")
        raise ValueError("the kernel did not take " + key) from exc


def boot():
    _apply({**DEFAULTS, **_saved()})
    try:
        # Without this the kernel counts for a connection only when it begins after a rule asked for its size.
        (KERNEL / "nf_conntrack_acct").write_text("1\n")
    except OSError:
        pass


def _lines(family, *more):
    cp = subprocess.run(["conntrack", "-L", "-f", f"ipv{family}", "-o", "extended,id", *more], capture_output=True, text=True)
    if cp.returncode:
        raise ValueError("could not read the connection table")
    return cp.stdout.splitlines()


def _marks():
    """The names of the marks that rules know."""
    import openros_ipv6 as other
    found = {rules.mark(name): name for name in rules.marks(other.saved(), "connection")}
    return {number: name for number, name in found.items() if number}


def parse(line):
    """One line of the connection list as the console names its parts, with its number."""
    words = line.split()
    if len(words) < 5 or words[0] not in ("ipv4", "ipv6"):
        return None
    number, pairs, flags = int(words[3]), [], set()
    for word in words[4:]:
        key, sep, value = word.partition("=")
        if sep:
            pairs.append((key, value))
        elif word.startswith("["):
            flags.add(word.strip("[]"))
    # Both directions use the same words. The second "src" begins the reply.
    split = [n for n, (key, _) in enumerate(pairs) if key == "src"]
    if len(split) != 2:
        return None
    sent, back = dict(pairs[:split[1]]), {}
    more = {}
    for key, value in pairs[split[1]:]:
        (back if key not in back and key not in ("mark", "use", "secctx", "zone", "helper") else more)[key] = value
    if "id" not in more:
        more["id"] = back.pop("id", "")
    if back["src"] == LISTENER:
        back["src"] = sent["dst"]
    six = words[0] == "ipv6"
    row = {".id": f"*{int(more['id']):X}", "protocol": rules.protocol_name(number, 6 if six else 4),
           "timeout": rules.duration(int(words[4])) if words[4].isdecimal() else "",
           "src-address": sent["src"], "dst-address": sent["dst"], "src-port": sent.get("sport", ""), "dst-port": sent.get("dport", ""),
           "reply-src-address": back["src"], "reply-dst-address": back["dst"], "reply-src-port": back.get("sport", ""),
           "reply-dst-port": back.get("dport", ""),
           "orig-packets": int(sent.get("packets", 0)), "orig-bytes": int(sent.get("bytes", 0)),
           "repl-packets": int(back.get("packets", 0)), "repl-bytes": int(back.get("bytes", 0)),
           "seen-reply": "UNREPLIED" not in flags, "assured": "ASSURED" in flags, "confirmed": True,
           "srcnat": (sent["src"], sent.get("sport")) != (back["dst"], back.get("dport")),
           "dstnat": (sent["dst"], sent.get("dport")) != (back["src"], back.get("sport")),
           "fasttrack": bool(flags & {"OFFLOAD", "HW_OFFLOAD"}), "hw-offload": "HW_OFFLOAD" in flags,
           # The kernel leaves out the ones that it is about to forget. Nothing here goes past the counters of a connection.
           "dying": False, "expected": False, **dict.fromkeys(FAST, 0),
           "uses-helper": "helper" in more, "_mark": int(more.get("mark", 0)), "_number": number}
    if number == 6 and len(words) > 5:
        row["tcp-state"] = STATES.get(words[5], "")
    if number in (1, 58):
        row.update({"icmp-type": sent.get("type", ""), "icmp-code": sent.get("code", ""), "icmp-id": sent.get("id", "")})
    if "srckey" in sent:
        row["gre-key"] = int(sent["srckey"], 16)
    if "helper" in more:
        row["connection-type"] = next((name for name, known in rules.HELPERS.items() if more["helper"] in (known or ())), more["helper"])
    return row


def connections(family):
    now, rows, names = time.monotonic(), [], None
    for line in _lines(family)[:LIMIT]:
        row = parse(line)
        if row is None:
            continue
        sizes = row["orig-bytes"], row["repl-bytes"]
        before = _seen.get(row[".id"])
        rates = (0, 0)
        if before and before[1] <= sizes[0] and before[2] <= sizes[1]:
            elapsed = now - before[0]
            # Two clients that look one after the other must not tell each other's speed from a moment.
            rates = before[3] if elapsed < 1 else tuple(int((new - old) * 8 / elapsed) for new, old in zip(sizes, before[1:3]))
        if not before or now - before[0] >= 1:
            _seen[row[".id"]] = (now, *sizes, rates)
        row["orig-rate"], row["repl-rate"] = rates
        number = row.pop("_mark")
        if number:
            names = _marks() if names is None else names
            row["connection-mark"] = names.get(number, str(number))
        rows.append(row)
    if any(row["uses-helper"] for row in rows):
        # What a helper waited for, such as the data connection of FTP. The list itself does not tell.
        waited = {row[".id"] for row in map(parse, _lines(family, "--status", "EXPECTED")) if row}
        for row in rows:
            row["expected"] = row[".id"] in waited
    for ident in [ident for ident, entry in _seen.items() if now - entry[0] > 60]:
        del _seen[ident]
    return rows


def total(family=None):
    if family is None:
        return int(_read("nf_conntrack_count"))
    return len(_lines(family))


def _needed(family):
    """Whether a rule of the firewall makes the router track connections."""
    import openros_firewall as firewall
    import openros_ipv6 as other
    menus = [rows for path, rows in other.saved().items() if path.startswith("ipv6/" if family == 6 else "ip/")
             and path.rpartition("/")[2] in rules.HOOKS]
    if family == 4:
        menus.append(firewall._load()["rules"])
    return any(not row.get("disabled") for rows in menus for row in rows)


def read(path):
    if path in TABLES:
        return [{key: value for key, value in row.items() if key != "_number"} for row in connections(TABLES[path])]
    count, chosen = total(), mode()
    row = {"enabled": chosen, **{key: rules.duration(int(_read("nf_conntrack_" + name))) for key, name in TIMEOUTS.items()},
           **{key: _read("nf_conntrack_" + name) == "1" for key, name in SWITCHES.items()},
           "max-entries": int(_read("nf_conntrack_max")), "total-entries": count,
           "total-ip4-entries": total(4) if count else 0, "total-ip6-entries": total(6) if count else 0}
    row["active-ipv4"], row["active-ipv6"] = (chosen == "yes" or chosen == "auto" and _needed(family) for family in (4, 6))
    return [row]


def change(path, verb, attrs):
    if path in TABLES:
        if verb != "remove" or set(attrs) != {".id"}:
            raise ValueError("a connection can only be removed")
        return _remove(TABLES[path], attrs[".id"])
    if verb != "set" or not attrs.keys() - {".id"}:
        raise ValueError("choose a connection tracking setting to change")
    import openros_firewall as firewall
    before = _saved()
    after = {**before, **{key: _value(key, value) for key, value in attrs.items() if key != ".id"}}
    _apply(after)
    try:
        _write(after)
        if after.get("enabled", "auto") != before.get("enabled", "auto"):
            firewall.reload()
    except (OSError, ValueError):
        _apply(before)
        _write(before)
        raise
    return {".id": "*1", **after}


def _write(settings):
    staged = STATE.with_suffix(".tmp")
    with staged.open("w") as stream:
        json.dump(settings, stream)
        stream.flush()
        os.fsync(stream.fileno())
    staged.replace(STATE)


def _remove(family, ident):
    row = next((row for row in connections(family) if row[".id"] == ident), None)
    if row is None:
        raise ValueError("this connection has ended")
    number = row["_number"]
    args = ["conntrack", "-D", "-f", f"ipv{family}", "-p", str(number), "-s", row["src-address"], "-d", row["dst-address"]]
    if number in rules.WITH_PORTS:
        args += ["--sport", row["src-port"], "--dport", row["dst-port"]]
    elif "icmp-type" in row:
        args += ["--icmp-type" if number == 1 else "--icmpv6-type", row["icmp-type"],
                 "--icmp-code" if number == 1 else "--icmpv6-code", row["icmp-code"],
                 "--icmp-id" if number == 1 else "--icmpv6-id", row["icmp-id"]]
    if subprocess.run(args, capture_output=True).returncode:
        raise ValueError("the connection could not be removed")
    return {".id": ident, "removed": True}
