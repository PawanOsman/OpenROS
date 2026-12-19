# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""dnsmasq split DNS, private adlist snapshots and local cache administration."""
import hashlib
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
import openros_dns_proxy as proxy
import openros_https as https

AD = "ip/dns/adlist"
FWD = "ip/dns/forwarders"
CACHE = "ip/dns/cache"
SCHEMAS = {
    AD: (provider.EDIT + " pause reload", "file url ?ssl-verify #refresh-interval ?disabled !old-file !last-update !refresh-status !match-count !name-count !digest comment"),
    FWD: (provider.EDIT, "*name dns-servers doh-servers doh-bootstrap ?verify-doh-certificate domains ?disabled comment"),
    CACHE: ("flush-cache", "!name !type !data !ttl !source"),
}
HINTS = {
    AD: "Choose a private text file or verified HTTPS hosts list. Set refresh-interval in seconds (300–604800, 0 for manual updates). Pause suspends filtering and refreshes. Failed downloads retain the last list.",
    FWD: "Comma-separated upstream IPs or HTTPS DoH endpoints. For DoH names set doh-bootstrap to host=public-IP pairs. DNS servers are explicit fallback. Use * for defaults or select a forwarder in a static FWD record.",
    CACHE: "Static and live cached answers including negative SOA lifetimes. NXDOMAIN covers a name and NODATA covers a type. Flush invalidates dynamic entries only."
}
KEY = "dns-policies"


def _domain(value):
    name = value.lower().removesuffix(".")
    if len(name) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s)
                                  for s in name.split(".")):
        raise ValueError("Use an ASCII domain name or its IDNA form")
    return name


def _snapshot(row):
    if row.get("url"):
        from openros_crl import builtin
        if not builtin("fetch"):
            raise ValueError("Enable built-in trust for fetch before downloading a list")
        if row.get("file") or not row.get("ssl-verify", True):
            raise ValueError("Use a verified HTTPS URL or a private text file")
        return _parse(https.fetch(row["url"], limit=2 << 20))
    name = row.get("file") or ""
    from openros_files import _name, _directory, _open, _report, MAX_FILE
    if _report(_name(name)):
        raise ValueError("Select a text block list")
    with _directory() as directory:
        if directory is None:
            raise ValueError("No private files")
        with _open(directory, name) as (fd, _):
            with os.fdopen(os.dup(fd), "rb") as stream:
                raw = stream.read(MAX_FILE + 1)
    if len(raw) > MAX_FILE:
        raise ValueError("List too large")
    return _parse(raw)


def _parse(raw):
    names = set()
    for index, line in enumerate(raw.decode("utf-8-sig").splitlines(), 1):
        parts = line.partition("#")[0].split()
        if not parts:
            continue
        if parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1"):
            parts.pop(0)
        if not parts:
            raise ValueError(f"Missing domain on line {index}")
        for token in parts:
            domain = _domain(token)
            if domain in ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"):
                continue
            if "." not in domain:
                raise ValueError(f"Use a qualified block-list name on line {index}")
            names.add(domain)
    if not names:
        raise ValueError("No block-list names")
    return sorted(names)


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
    if urls and not row.get("verify-doh-certificate", True):
        raise ValueError("DNS over HTTPS always requires certificate verification")
    hosts = {https.endpoint(url)[0] for url in urls}
    bootstrap = {}
    for pair in _split(row["doh-bootstrap"]) if row.get("doh-bootstrap") else ():
        host, _, addr = pair.partition("=")
        if host not in hosts or host in bootstrap:
            raise ValueError("Each bootstrap host must match a single configured DoH name")
        bootstrap[host] = https.public_address(addr)
    for host in hosts - bootstrap.keys():
        try:
            https.public_address(host)
        except ValueError:
            raise ValueError("Set doh-bootstrap to a host=IP pair for each named DoH endpoint") from None
    return {"addresses": addrs, "urls": urls, "bootstrap": bootstrap, "domains": _suffixes(row)}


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
            attrs = {k: v for k, v in row.items() if k not in ((".id", "_names", "_old_file", "_updated") if path == AD else (".id",))}
            if _validate({"fields": fields(SCHEMAS[path][1])}, attrs, creating=True) != attrs:
                raise ValueError("DNS policy types differ")
            if path == AD:
                if "_old_file" in row:
                    _name(row["_old_file"])
                if type(row.get("_updated",0)) is not int or row.get("_updated",0)<0:
                    raise ValueError("Invalid list update time")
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
                names = row.get("_names")
                if not isinstance(names, list) or not names or any(not isinstance(s, str) or "." not in s or _domain(s) != s for s in names):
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
    exact, children = {}, {}
    for attrs in cfg.get("dns-static", {}).values():
        item = net.static_record(attrs)
        if item["type"] != "FWD" or item["disabled"]:
            continue
        target = item["forward-to"]
        if target not in rules or item["name"] in exact:
            raise ValueError("Select one enabled forwarder for each active static FWD name")
        exact[item["name"]] = target
        if item["match-subdomain"]:
            children[item["name"]] = target
    lists = {r[".id"]: r["_names"] for r in tables[AD] if not r["disabled"]}
    defaults = cfg.get("dns", {}).get("servers", ["1.1.1.1", "9.9.9.9"])
    return {"rules": rules, "exact": exact, "children": children, "lists": lists, "dynamic": peer_mode(cfg),
            "explicit": bool(cfg.get("dns", {}).get("servers")),
            "servers": [proxy._unicast(addr) for addr in defaults]}


def options(cfg):
    plan(cfg)
    return True, ["server=%s#%d" % proxy.ENDPOINT]


def _public(row):
    result = dict(row)
    if "_names" in result:
        result["old-file"] = result.pop("_old_file","")
        result["last-update"] = result.pop("_updated",0)
        result.setdefault("refresh-interval",0)
        status = "manual" if not result["refresh-interval"] else "scheduled"
        try:
            state = json.loads(storage._read(_marker(row),1024))
            if state["revision"]==_revision(row):
                status = state["status"]
                result["last-update"] = state["updated"]
        except (OSError, ValueError, KeyError, TypeError):
            pass
        result["refresh-status"] = "paused" if row["disabled"] else status
        result.setdefault("ssl-verify", True)
        names = result.pop("_names")
        result["name-count"] = len(names)
        result["digest"] = hashlib.sha256("\n".join(names).encode()).hexdigest()
    else:
        result.setdefault("verify-doh-certificate", True)
    return result


def read(path):
    cfg = net.load()
    if path == CACHE:
        rows = [{".id": key, "name": r["name"], "type": r["type"], "data": r["address"],
                 "ttl": r["ttl"], "source": "static"}
                for key, row in cfg.get("dns-static", {}).items()
                if not (r := net.static_record(row))["disabled"] and r["type"] != "FWD"]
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


def _revision(row):
    return hashlib.sha256(json.dumps(row,sort_keys=True).encode()).hexdigest()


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


def schedule(cfg):
    if any(r.get("refresh-interval") and not r["disabled"] for r in _tables(cfg)[AD]):
        provider.worker(__file__,"adlist-refresh")


def _refresh(original):
    # Download without holding the network lock and never commit over a concurrent edit.
    try:
        names = _snapshot(original)
    except Exception:
        names = None
    with provider.locked("network"):
        cfg = net.load()
        row = next((r for r in _tables(cfg)[AD] if r==original),None)
        if row is None:
            return
        stamp = int(time.time())
        updated = _public(row)["last-update"]
        revision = _revision(row)
        status = "failed"
        if names is not None:
            try:
                if names!=row["_names"]:
                    row.update(_names=names,_updated=stamp)
                    _commit(cfg)
                    revision = _revision(row)
                updated, status = stamp, "ok"
            except Exception:
                pass
        net.atomic(_marker(row),json.dumps(dict(status=status,updated=updated,revision=revision)))


def _worker():
    pending = {}
    while True:
        try:
            active = {r[".id"]:r for r in _tables(net.load())[AD] if r.get("refresh-interval") and not r["disabled"]}
            pending = {k:v for k,v in pending.items() if k in active}
            for key,row in active.items():
                rev = _revision(row)
                if pending.get(key,(None,))[0]!=rev:
                    age = max(0,time.time()-row.get("_updated",0))
                    pending[key] = (rev,time.monotonic()+max(0,row["refresh-interval"]-age))
                if time.monotonic()>=pending[key][1]:
                    pending[key] = (rev,time.monotonic()+row["refresh-interval"])
                    _refresh(row)
        except Exception:
            pass
        time.sleep(15)


def change(path, verb, attrs):
    with provider.locked("network"):
        if path == CACHE and verb == "flush-cache":
            return _flush(attrs)
        cfg = net.load()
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
        elif values:
            raise ValueError("Unexpected action arguments")
        elif verb == "remove":
            if path==FWD and any(r.get("forward-to")==row["name"] for r in cfg.get("dns-static",{}).values()):
                raise ValueError("Detach static FWD records before removing their forwarder")
            rows.remove(row)
        elif verb in ("pause", "disable", "enable"):
            row["disabled"] = verb != "enable"
        elif verb != "reload":
            raise ValueError("Unknown DNS action")
        if path == AD and (verb in ("add", "reload") or "file" in values or "url" in values):
            if values.get("file") and "url" not in values:
                row.pop("url", None)
            if values.get("url") and "file" not in values:
                row.pop("file", None)
            row["_names"] = _snapshot(row)
            row["_updated"] = int(time.time())
        _commit(cfg)
        if path==AD:
            _marker(row).unlink(missing_ok=True)
        return {".id": key, "removed": True} if verb == "remove" else _public(row)


if __name__=="__main__" and sys.argv[1:]==["--worker"]:
    _worker()
