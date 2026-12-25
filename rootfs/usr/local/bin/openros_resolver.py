# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""dnsmasq split DNS, block lists and local cache administration.

The configuration has the source of a block list only. A worker reads the names, tries again with growing pauses when a source
cannot be reached, and leaves them in a file of openros_dns_lists.
"""
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import signal
import sys
import time

import openros_network as net
import openros_provider as provider
import openros_storage as storage
import openros_dns_lists as lists
import openros_dns_proxy as proxy
import openros_dns_static as static
import openros_https as https
import openros_workers as workers
from openros_doh import endpoint

AD = "ip/dns/adlist"
FWD = "ip/dns/forwarders"
CACHE = "ip/dns/cache"
SCHEMAS = {
    AD: (provider.EDIT + " pause reload", "file url ?ssl-verify #refresh-interval ?disabled !old-file !last-update !refresh-status !problem !match-count !name-count !skipped-lines !digest comment"),
    FWD: (provider.EDIT, "*name dns-servers doh-servers doh-bootstrap ?verify-doh-certificate domains ?disabled comment"),
    CACHE: ("flush-cache", "!name !type !data !ttl !source"),
}
HINTS = {
    AD: "Choose a private text file or verified HTTPS hosts list. Set refresh-interval in seconds (300–604800, 0 for manual updates). Pause suspends filtering and refreshes. A list that cannot be reached keeps its last names and is tried again.",
    FWD: "Comma-separated upstream IPs or HTTPS DoH endpoints. Pairs host=IP in doh-bootstrap give the addresses of DoH names, which the ordinary servers tell otherwise. DNS servers are explicit fallback. Use * for defaults or select a forwarder in a static FWD record.",
    CACHE: "Static and live cached answers including negative SOA lifetimes. NXDOMAIN covers a name and NODATA covers a type. Flush invalidates dynamic entries only."
}
KEY = "dns-policies"
# What a row has besides its fields. Older configurations also have the names and their time.
PRIVATE = {".id", "_old_file", "_until", "_names", "_updated"}
# Seconds until a list that could not be read is tried again.
PAUSES = (10, 20, 40, 80, 160, 320, 640, 900)


def _domain(value):
    name = value.lower().removesuffix(".")
    if len(name) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
                                  for s in name.split(".")):
        raise ValueError("Use an ASCII domain name or its IDNA form")
    return name


def _names(row):
    """Reads the source of a list. A download takes long, so ask without the lock of the configuration."""
    if row.get("url"):
        from openros_crl import context
        return lists.parse(io.BytesIO(https.fetch(row["url"], limit=lists.BODY, timeout=15, total=300, context=context("fetch"))))
    name = row.get("file") or ""
    from openros_files import _name, _directory, _open, _report, MAX_UPLOAD
    if _report(_name(name)):
        raise ValueError("Select a text block list")
    with _directory() as directory:
        if directory is None:
            raise ValueError("No private files")
        with _open(directory, name) as (fd, _):
            with os.fdopen(os.dup(fd), "rb") as stream:
                raw = stream.read(MAX_UPLOAD + 1)
    if len(raw) > MAX_UPLOAD:
        raise ValueError("List too large")
    return lists.parse(io.BytesIO(raw))


def _split(value):
    items = [v.strip() for v in value.split(",")]
    if not 1 <= len(items) <= 16 or len(items) != len(set(items)):
        raise ValueError("Use one to sixteen distinct values")
    return items


def _servers(value):
    if not value:
        return []
    result = []
    for token in _split(value):
        addr = ipaddress.ip_address(token)
        if "%" in token or addr.is_multicast or addr.is_unspecified or addr.is_loopback or getattr(addr, "ipv4_mapped", None):
            raise ValueError("Use a unicast upstream IP")
        result.append(str(addr))
    return result


def _tables(cfg):
    return cfg.get(KEY, {AD: [], FWD: []})


def _suffixes(row):
    return ["*" if key == "*" else _domain(key) for key in _split(row.get("domains") or row["name"])]


def _upstream(row):
    addrs = _servers(row.get("dns-servers"))
    urls = _split(row["doh-servers"]) if row.get("doh-servers") else []
    if not addrs and not urls:
        raise ValueError("Select at least one DNS upstream")
    hosts = {endpoint(url)[0] for url in urls}
    bootstrap = {}
    for pair in _split(row["doh-bootstrap"]) if row.get("doh-bootstrap") else ():
        host, _, addr = pair.partition("=")
        if host not in hosts or host in bootstrap:
            raise ValueError("Each bootstrap host must match a single configured DoH name")
        bootstrap[host] = proxy._unicast(addr)
    # Without a pair the usual servers and the static records tell the address of the host.
    return {"addresses": addrs, "urls": urls, "bootstrap": bootstrap, "domains": _suffixes(row),
            "verify": row.get("verify-doh-certificate", True)}


def validate(cfg):
    if KEY not in cfg:
        return
    from openros_sections import fields, _validate
    from openros_files import _name
    tables = _tables(cfg)
    if not isinstance(tables, dict) or set(tables) != {AD, FWD} or len(json.dumps(tables).encode()) > 2 << 20:
        raise ValueError("Invalid DNS policies")
    ids, suffixes = set(), set()
    for path, rows in tables.items():
        if not isinstance(rows, list) or len(rows) > 64:
            raise ValueError("Too many DNS policies")
        seen = set()
        for row in rows:
            if not isinstance(row, dict) or type(row.get("disabled")) is not bool:
                raise ValueError("Invalid DNS record")
            key = row.get(".id")
            if not isinstance(key, str) or not re.fullmatch(r"\*[0-9A-F]{8}", key) or key in ids:
                raise ValueError("Invalid DNS ID")
            ids.add(key)
            attrs = {k: v for k, v in row.items() if k not in (PRIVATE if path == AD else (".id",))}
            if _validate({"fields": fields(SCHEMAS[path][1])}, attrs, creating=True) != attrs:
                raise ValueError("DNS policy types differ")
            if path == AD:
                if "_old_file" in row:
                    _name(row["_old_file"])
                if type(row.get("_updated",0)) is not int or row.get("_updated",0)<0:
                    raise ValueError("Invalid list update time")
                if type(row.get("_until",1)) is not int or row.get("_until",1)<1:
                    raise ValueError("Invalid end of a pause")
                period = row.get("refresh-interval",0)
                if period and not 300<=period<=604800:
                    raise ValueError("Choose a refresh interval from 300 to 604800 seconds or 0 for manual updates")
                if bool(row.get("file")) == bool(row.get("url")):
                    raise ValueError("Use exactly one adlist source")
                if row.get("url"):
                    https.endpoint(row["url"])
                    if not row.get("ssl-verify", True):
                        raise ValueError("HTTPS certificate verification is required")
                    identity = row["url"]
                else:
                    identity = _name(row["file"])
                names = row.get("_names", [])
                if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
                    raise ValueError("Invalid saved DNS block list")
            else:
                identity = provider.label(row["name"])
                _upstream(row)
                for suffix in _suffixes(row):
                    if not row["disabled"]:
                        if suffix in suffixes:
                            raise ValueError("Each active DNS suffix must be unique")
                        suffixes.add(suffix)
            if identity in seen:
                raise ValueError("Duplicate DNS policy")
            seen.add(identity)


def plan(cfg):
    from openros_dhcp_client import peer_mode
    validate(cfg)
    tables = _tables(cfg)
    rules = {r["name"]: _upstream(r) for r in tables[FWD] if not r["disabled"]}
    dns = cfg.get("dns", {})
    settings = {name: value for name, value in dns.items() if name in static.USUAL}
    vrf = static.settings(dns)["vrf"]
    if vrf != "main" and cfg.get("links", {}).get(vrf, {}).get("kind") != "vrf":
        raise ValueError(f"There is no VRF {vrf}")
    blocks = {r[".id"]: lists.source(r).hex() for r in tables[AD] if not r["disabled"]}
    defaults = dns.get("servers", [])
    off = {r["name"] for r in tables[FWD]} - rules.keys()
    return {"rules": rules, "static": static.plan(cfg.get("dns-static", {}).values(), rules, off), "settings": settings,
            "lists": blocks, "dynamic": peer_mode(cfg), "explicit": bool(dns.get("servers")),
            "servers": [proxy._unicast(addr) for addr in defaults]}


def options(cfg):
    plan(cfg)
    return True, ["server=%s#%d" % proxy.ENDPOINT]


def _public(row):
    if "name" in row:
        return {"verify-doh-certificate": True, **row}
    state, found = _state(row), lists.head(row) or {"updated": 0, "names": 0, "skipped": 0, "digest": ""}
    status = "waiting" if not found["names"] else "scheduled" if row.get("refresh-interval") else "manual"
    return {"refresh-interval": 0, "ssl-verify": True, **{key: value for key, value in row.items() if not key.startswith("_")},
            "old-file": row.get("_old_file", ""), "last-update": found["updated"], "name-count": found["names"],
            "skipped-lines": found["skipped"], "digest": found["digest"],
            "refresh-status": "paused" if row["disabled"] else state.get("status", status),
            "problem": "" if row["disabled"] else state.get("problem", "")}


def read(path):
    cfg = net.load()
    if path == CACHE:
        rows = [{".id": f"*{0xF0000000 + at:X}", "name": row["name"], "type": row["type"], "ttl": row["ttl"], "data": row["address"],
                 "source": "static"} for at, row in enumerate([*static.guests(), *static.neighbors()])]
        for key, row in cfg.get("dns-static", {}).items():
            r = net.static_record(row)
            # Only what holds for one name. A pattern has no name to list.
            if r["disabled"] or r["type"] == "FWD" or not r["name"] or r.get("match-subdomain"):
                continue
            gone = r["type"] == "NXDOMAIN"
            rows.append({".id": key, "name": r["name"], "type": "ANY" if gone else r["type"], "ttl": r["ttl"],
                         "data": "NXDOMAIN" if gone else static.content(r), "source": "negative" if gone else "static"})
        try:
            return rows + proxy.control("cache")["rows"]
        except (FileNotFoundError, ConnectionRefusedError):
            return rows
    rows = [_public(row) for row in _tables(cfg)[path]]
    if path == AD and rows:
        try:
            hits = proxy.control("hits")
        except (FileNotFoundError, ConnectionRefusedError):
            hits = {}
        for row in rows:
            row["match-count"] = hits.get(row[".id"], 0)
    return rows


def _flush(attrs):
    if set(attrs) - {".id"}:
        raise ValueError("Unexpected cache action arguments")
    pid = net.number(Path("/run/openros-dns.pid").read_text().strip(), 2, 1 << 24)
    fd = os.pidfd_open(pid)
    try:
        cmdline = storage._read(Path(f"/proc/{pid}/cmdline"), 4096).split(b"\0")
        if b"--conf-file=/run/openros-dns.conf" not in cmdline or Path(f"/proc/{pid}/comm").read_text().strip() != "dnsmasq":
            raise ValueError("The managed DNS service is unavailable")
        signal.pidfd_send_signal(fd, signal.SIGHUP)
    finally:
        os.close(fd)
    proxy.control("flush")
    return {"status": "flushed"}


def _marker(row):
    return Path("/run/openros-adlist-"+row[".id"][1:]+".json")


def _state(row):
    """How the last try to read the names went, if it was with the source that the list has now."""
    try:
        state = json.loads(storage._read(_marker(row), 1024))
        return state if state.pop("source") == lists.source(row).hex() else {}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def _note(row, **state):
    net.atomic(_marker(row), json.dumps({"source": lists.source(row).hex(), **state}))


def _due(row):
    """When the names of a list are read next, on a clock that nobody sets. None: not by itself."""
    state, found = _state(row), lists.head(row)
    if row["disabled"] and not state.get("asked"):
        return None
    if "next" in state:
        return state["next"]
    if found is None:
        return 0
    period = row.get("refresh-interval", 0)
    return time.monotonic() + max(0, min(period, found["updated"] + period - time.time())) if period else None


def _moved(cfg):
    """Takes the names that an older configuration has in it to the files of their lists. The source has them if that fails."""
    old = [row for row in _tables(cfg)[AD] if "_names" in row or "_updated" in row]
    for row in old:
        names, at = row.pop("_names", []), row.pop("_updated", 0)
        try:
            if lists.head(row) is None:
                lists.publish(lists.prepare(row, *lists.parse(name.encode() for name in names), at), row)
        except (OSError, ValueError):
            pass
    return bool(old)


def _tell():
    try:
        proxy.control("lists")
    except (FileNotFoundError, ConnectionRefusedError):
        pass


def _commit(cfg):
    validate(cfg)
    data = json.dumps(cfg, indent=2) + "\n"
    if len(data.encode()) > storage.FILE_LIMIT:
        raise ValueError("Network configuration exceeds backup file limit")
    net.restart_dns(cfg)
    try:
        net.atomic(net.STATE, data)
    except OSError:
        net.restart_dns(net.load())
        raise


def _waits(cfg):
    return any(row.get("_until") or _due(row) is not None for row in _tables(cfg)[AD])


def schedule(cfg):
    if _moved(cfg) or _waits(cfg):
        provider.worker(__file__, "adlist-refresh")


def _why(exc, row):
    if isinstance(exc, FileNotFoundError):
        return f"there is no file {row.get('file')}"
    if isinstance(exc, OSError):
        return (exc.strerror or type(exc).__name__).lower()
    return str(exc)[:200] if isinstance(exc, ValueError) else type(exc).__name__


def _refresh(row, tries):
    """Reads the names without the lock of the configuration, and keeps them if the list is still the same."""
    try:
        made, problem = lists.prepare(row, *_names(row)), ""
    except Exception as exc:
        made, problem = None, _why(exc, row)
    with provider.locked("network"):
        if all(one[".id"] != row[".id"] or lists.source(one) != lists.source(row) for one in _tables(net.load())[AD]):
            if made:
                os.unlink(made)
            return
        if problem:
            _note(row, status="failed", problem=problem, tries=tries, next=time.monotonic() + PAUSES[min(tries, len(PAUSES)) - 1],
                  asked=_state(row).get("asked", False))
            return
        lists.publish(made, row)
        _note(row, status="ok")
    _tell()


def _start(row):
    """Another process reads the list. The memory for it is free again when that ends."""
    state = _state(row)
    tries = state.get("tries", 0) + 1
    # If the process does not live to tell, the next one waits just as long.
    _note(row, status="loading", problem=state.get("problem", ""), tries=tries, asked=state.get("asked", False),
          next=time.monotonic() + PAUSES[min(tries, len(PAUSES)) - 1])
    pid = os.fork()
    if pid == 0:
        try:
            signal.alarm(600)
            _refresh(row, tries)
        finally:
            os._exit(0)
    return pid


def _resume():
    """Ends the pauses whose time is over."""
    with provider.locked("network"):
        cfg = net.load()
        over = [r for r in _tables(cfg)[AD] if r.get("_until") and r["_until"] <= time.time()]
        for row in over:
            del row["_until"]
            row["disabled"] = False
        if over:
            _commit(cfg)


def _settle():
    """Brings the files in line with the configuration. The process ends when no list needs it any more."""
    with provider.locked("network"):
        cfg = net.load()
        if _moved(cfg):
            net.atomic(net.STATE, json.dumps(cfg, indent=2) + "\n")
        lists.tidy(_tables(cfg)[AD])
        if not _waits(cfg):
            # The next worker is started with this lock held, so the mark that there is one goes first.
            workers.done()
            for fd in map(int, os.listdir("/proc/self/fd")):
                try:
                    if os.readlink(f"/proc/self/fd/{fd}").endswith("-worker.lock"):
                        os.close(fd)
                except OSError:
                    pass
            os._exit(0)


def _worker():
    child, stamp, rows = 0, None, []
    while True:
        try:
            if child and os.waitpid(child, os.WNOHANG)[0]:
                child, stamp = 0, None
            info = os.stat(net.STATE)
            if stamp != (info.st_ino, info.st_mtime_ns):
                if not child:
                    _settle()
                    info = os.stat(net.STATE)
                stamp, rows = (info.st_ino, info.st_mtime_ns), _tables(net.load())[AD]
            if any(row.get("_until", time.time() + 1) <= time.time() for row in rows):
                _resume()
                continue
            due = sorted((at, row[".id"]) for row in rows if (at := _due(row)) is not None and at <= time.monotonic())
            if due and not child:
                child = _start(next(row for row in rows if row[".id"] == due[0][1]))
        except Exception:
            pass
        time.sleep(1)


def _read(verb, attrs):
    """(name, what is in it) of the file that a change of the block lists reads, before anything is locked."""
    name = attrs.get("file")
    if verb == "reload":
        name = next((row.get("file") for row in _tables(net.load())[AD] if row[".id"] == attrs.get(".id")), None)
    return (name, _names({"file": name})) if name and verb in ("add", "set", "reload") else (None, None)


def change(path, verb, attrs):
    name, names = _read(verb, attrs) if path == AD else (None, None)
    with provider.locked("network"):
        if path == CACHE and verb == "flush-cache":
            return _flush(attrs)
        cfg = net.load()
        _moved(cfg)
        tables = cfg.setdefault(KEY, _tables(cfg))
        rows = tables[path]
        values = dict(attrs)
        key = values.pop(".id", None)
        if verb == "add":
            if key is not None:
                raise ValueError("IDs are assigned automatically")
            row = {".id": "*" + secrets.token_hex(4).upper(), "disabled": False}
            rows.append(row)
        else:
            row = next((r for r in rows if r[".id"] == key), None)
            if row is None:
                raise ValueError("Select one DNS policy")
        if verb in ("add", "set"):
            if not values:
                raise ValueError("No changes")
            if verb=="set" and path==FWD and "name" in values:
                for record in cfg.get("dns-static",{}).values():
                    if record.get("forward-to")==row["name"]:
                        record["forward-to"] = values["name"]
            if path==AD and row.get("file") and (values.get("url") or values.get("file",row["file"])!=row["file"]):
                row["_old_file"] = row["file"]
            row.update(values)
        elif verb == "pause" and path == AD and values.keys() <= {"pause-duration"}:
            seconds = net.number(values.get("pause-duration", 0), 0, 7 * 86400)
            row["disabled"] = True
            row.pop("_until", None)
            if seconds:
                row["_until"] = int(time.time()) + seconds
        elif values:
            raise ValueError("Unexpected action arguments")
        elif verb == "remove":
            if path==FWD and any(r.get("forward-to")==row["name"] for r in cfg.get("dns-static",{}).values()):
                raise ValueError("Detach static FWD records before removing their forwarder")
            rows.remove(row)
        elif verb in ("disable", "enable"):
            row["disabled"] = verb != "enable"
        elif verb != "reload":
            raise ValueError("Unknown DNS action")
        if path == AD and (verb in ("disable", "enable") or "disabled" in values):
            row.pop("_until", None)
        if path == AD:
            if values.get("file") and "url" not in values:
                row.pop("url", None)
            if values.get("url") and "file" not in values:
                row.pop("file", None)
            validate(cfg)
            if values.get("url"):
                host = https.endpoint(row["url"])[0]
                if host.replace(".", "").isdecimal():
                    # No later try can download from an address like this one.
                    https.public_address(host)
            _marker(row).unlink(missing_ok=True)
            if name and row.get("file") == name:
                lists.publish(lists.prepare(row, *names), row)
            if verb == "reload":
                # The configuration stays the same. The worker downloads what is not a file of this router.
                if row.get("url"):
                    _note(row, status="waiting", next=0, asked=True)
                schedule(cfg)
                _tell()
                return _public(row)
        _commit(cfg)
        if path == AD and verb == "remove":
            lists.forget(row)
        return {".id": key, "removed": True} if verb == "remove" else _public(row)


if __name__=="__main__" and sys.argv[1:]==["--worker"]:
    _worker()
