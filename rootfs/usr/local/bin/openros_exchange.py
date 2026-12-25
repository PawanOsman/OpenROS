# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Explicit LAN TFTP exports and bounded rsync jobs with optional paired peers."""
from contextlib import ExitStack, contextmanager, suppress
from datetime import datetime, timezone
import fcntl
import struct
import threading
import hashlib
import http.client
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

import openros_exchange_store as store
import openros_extras as extras
import openros_provider as provider
import openros_storage as storage

RULE, SERVICE, SYNC, ENGINE = "ip/tftp", "ip/tftp/settings", "file/sync", "file/rsync"
SINGLE = {SERVICE, ENGINE}
SCHEMAS = {
    RULE: (provider.EDIT + " reset-counters", "*ip-addresses *req-filename real-filename ?allow ?read-only "
           "?disabled !hits !failed !denied !matches !status !inbox-name !upload-size !upload-sha256"),
    SERVICE: ("set", "?enabled interface listen-address #max-block-size ?netascii !status !port !requests "
              "#max-upload-size !hits !failed !denied"),
    SYNC: (provider.EDIT + " refresh verify", "connection remote-address user mode *local-path *remote-path "
           "#interval ?disabled comment source-sha256 ~contents ~content-base64 !status !last-run !size !sha256 "
           "destination-sha256 ?manual-only !successes !failures !last-success !peer-id !local-id !inbox-name"),
    ENGINE: ("set", "?enabled !status !jobs !failed-jobs !last-cycle !local-directory !publication-directory "
             "!inbox-directory !~inbox !quota-per-folder !file-limit !staging-bytes !staging-files "
             "!published-bytes !published-files !received-bytes !received-files"),
}
DEFAULTS = {
    SERVICE: {"enabled": False, "interface": "", "listen-address": "", "max-block-size": 4096},
    RULE: {"disabled": True, "read-only": True, "allow": False},
    ENGINE: {"enabled": False},
    SYNC: {"remote-address": "localhost", "mode": "push", "interval": 300, "disabled": True},
}
HINTS = {
    RULE: "First match wins. Use one exact filename and up to eight private sources, hosts, /8–/32 or "
          "first-last. The LAN of the service has to be among them. Write access requires one exact source. TFTP is unauthenticated. "
          "Use an isolated LAN. Uploads replace only this rule's untrusted inbox copy, never the published file.",
    SERVICE: "Use one directly attached RFC 1918 IPv4 interface address including prefix length, e.g. "
             "192.168.88.1/24. UDP 69, block size cap 512–8192. Upload size in bytes (default 65536). "
             "Review uploads under File / Rsync. Publish only with a separately verified checksum.",
    SYNC: "Push staging to published or pull back locally. Select a FigMan connection for peer inbox push or "
          "published file pull. Requires sync-write or sync-read permission for the remote basename. "
          "Stage Contents or Content Base64 separately on a disabled push job. Mode publish requires "
          "an inbox filename and approved Source SHA256. Destination SHA256 accepts missing or an existing "
          "digest to protect replacements. Manual Only disables scheduling. Verify compares without copying.",
    ENGINE: "Local rsync plus optional paired OpenROS transfers. Inbox lists filename, bytes and SHA256. "
            "No remote shell, recursive copies or deletes. Disable TFTP separately to withdraw exports.",
}
STATUS = Path("/run/openros-tftp-status.json")
JOBS = Path("/run/openros-sync-jobs.json")
BASELINE = Path("/run/openros-tftp-baseline.json")
HEARTBEAT = Path("/run/openros-sync-state.json")
COUNTERS = ("hits", "denied", "failed")
PRIVATE = tuple(map(ip.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def _lan(text):
    address = ip.IPv4Interface(text)
    network = address.network
    if (not any(network.subnet_of(n) for n in PRIVATE) or not 8 <= network.prefixlen <= 30
            or address.ip in (network.network_address, network.broadcast_address)):
        raise ValueError("Use a private LAN host address with an explicit prefix up to /30")
    return address


def _sources(row, lan):
    parts = row["ip-addresses"].split(",")
    if not 1 <= len(parts) <= 8:
        raise ValueError("Set at most eight TFTP source hosts or ranges")
    sources = []
    for part in parts:
        start, dash, stop = part.strip().partition("-")
        if dash:
            first, last = ip.IPv4Address(start.strip()), ip.IPv4Address(stop.strip())
            if last < first:
                raise ValueError("Use an IPv4 range from a lower to a higher address")
            found = list(ip.summarize_address_range(first, last))
        else:
            found = [ip.IPv4Network(start)]
        if not all(any(source.subnet_of(net) for net in PRIVATE) for source in found):
            raise ValueError("Use private IPv4 sources from /8 through /32")
        if lan and not any(source.overlaps(lan.network) for source in found):
            raise ValueError("Every TFTP source must have addresses on the selected LAN")
        sources.extend(found)
    if len(sources) > 64:
        raise ValueError("Simplify this TFTP rule to at most 64 address prefixes")
    for source in sources:
        if lan and source.prefixlen == 32 and source.network_address in (
                lan.ip, lan.network.network_address, lan.network.broadcast_address):
            raise ValueError("Use a client address on the selected LAN")
    return [str(n) for n in sources]


def _validate(tables):
    cfg = tables[SERVICE][0]
    if not 1<=cfg.get("max-upload-size",65536)<=store.MAX:
        raise ValueError("Set an upload limit from 1 to 1048576 bytes")
    if not 512 <= cfg["max-block-size"] <= 8192:
        raise ValueError("Unsupported TFTP block size")
    if (cfg["enabled"] or cfg["interface"]) and not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,14}", cfg["interface"]):
        raise ValueError("Choose a LAN interface")
    lan = _lan(cfg["listen-address"]) if cfg["enabled"] or cfg["listen-address"] else None
    if len(tables[RULE]) > 32 or len(tables[SYNC]) > 16:
        raise ValueError("At most 32 TFTP rules and 16 sync jobs")
    for row in tables[RULE]:
        _sources(row, lan if not row["disabled"] else None)
        store.filename(row["req-filename"])
        if row.get("real-filename"):
            store.filename(row["real-filename"])
        if not row["read-only"]:
            sources = _sources(row,None)
            if len(sources)!=1 or not sources[0].endswith("/32") or not row["allow"]:
                raise ValueError("Allow writes only from a single private IPv4 host")
            _inbox(row)
    if cfg["enabled"] and not any(r["allow"] and not r["disabled"] for r in tables[RULE]):
        raise ValueError("Enable an allow rule first. Disable TFTP before withdrawing the last allow rule")
    inputs, outputs = set(), set()
    for row in tables[SYNC]:
        if {"contents", "content-base64"} & row.keys() or row["mode"] not in ("push", "pull", "publish"):
            raise ValueError("Use push, pull or publish. Stage contents separately")
        approved = row.get("source-sha256", "")
        if row.get("destination-sha256") and not re.fullmatch("missing|[a-f0-9]{64}", row["destination-sha256"]):
            raise ValueError("Supply an approved destination SHA256 in lowercase hex or missing")
        if (approved or row["mode"] == "publish") and not re.fullmatch("[a-f0-9]{64}", approved):
            raise ValueError("Supply the approved SHA256 digest in lowercase hex")
        if row.get("connection"):
            provider.label(row["connection"])
            provider.label(row.get("user", ""))
            provider.label(row["remote-path"])
            if row["mode"] == "pull":
                provider.label(row["local-path"])
            if (row["mode"] == "publish" or not any(ip.IPv4Address(row["remote-address"]) in n for n in PRIVATE)
                    or any(not re.fullmatch("[a-f0-9]{64}", row.get(k, "")) for k in ("local-id", "peer-id"))):
                raise ValueError("Select a paired private peer for push or pull")
        elif row["remote-address"] != "localhost" or any(row.get(k) for k in ("peer-id", "local-id", "user")):
            raise ValueError("Select a FigMan connection for a remote job")
        if not 30 <= row["interval"] <= 86400:
            raise ValueError("Use a transfer interval of 30–86400 seconds")
        store.filename(row["local-path"])
        store.filename(row["remote-path"])
        src, dst = store.pair(row)
        if (row["mode"] != "publish" and src in outputs) or dst in inputs or dst in outputs:
            raise ValueError("Choose independent file pairs with a unique destination")
        if row["mode"] != "publish":
            inputs.add(src)
        outputs.add(dst)


INTERNAL = {**SCHEMAS, SYNC: (SCHEMAS[SYNC][0], SCHEMAS[SYNC][1].replace(
    "!peer-id !local-id", "peer-id local-id"))}
DB = provider.Database("exchange", INTERNAL, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _stamp(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def _load(path):
    try:
        return json.loads(storage._read(path, 128 << 10))
    except (ValueError, OSError):
        return {}


def _start(tables, previous=None):
    if previous:
        prior = {row[".id"]: row for row in previous[SYNC]}
        for row in tables[SYNC]:
            if row["disabled"] or prior.get(row[".id"]) == row:
                continue
            if row.get("connection"):
                import openros_figman as peer
                peer._sync_target(row)
    if tables[SERVICE][0]["enabled"] or tables[ENGINE][0]["enabled"]:
        provider.worker(__file__, "exchange")


def boot():
    with provider.locked("exchange"):
        _start(DB.load())


def _copy(tables, row):
    if row["disabled"] or not tables[ENGINE][0]["enabled"]:
        raise ValueError("Enable this job and the local rsync engine")
    try:
        result = store.transfer(row)
    except FileNotFoundError:
        result = {"status": "source missing"}
    except (ValueError, OSError, KeyError, http.client.HTTPException, RecursionError):
        result = {"status": "copy failed or refused"}
    records = _load(JOBS)
    ids = {r[".id"] for r in tables[SYNC]}
    records = {k: v for k, v in records.items() if k in ids}
    result["last-run"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    old = records.get(row[".id"], {})
    prior = old["result"] if old.get("signature") == _stamp(row) else {}
    succeeded = "sha256" in result
    result.update({"successes": prior.get("successes", 0) + int(succeeded),
                   "failures": prior.get("failures", 0) + int(not succeeded),
                   "last-success": result["last-run"] if succeeded else prior.get("last-success", "")})
    records[row[".id"]] = {"signature": _stamp(row), "at": time.monotonic(), "result": result}
    storage._write(JOBS, json.dumps(records).encode())
    return {".id": row[".id"], **result}


def _configure_job(ref, changes):
    if {"peer-id", "local-id"} & changes.keys():
        raise ValueError("Select a connection to pin its identities")
    prior = next((r for r in DB.load()[SYNC] if r[".id"] == ref), {})
    if prior and not prior["disabled"] and set(changes) - {"disabled", "comment"}:
        raise ValueError("Disable this job before changing its source or destination")
    name = changes.get("connection", prior.get("connection", ""))
    if not name or name == "none":
        if prior.get("connection") or name == "none":
            changes.update({"connection": "", "remote-address": "localhost", "user": "",
                            "peer-id": "", "local-id": ""})
        return
    if name == prior.get("connection"):
        if any(changes.get(k, prior[k]) != prior[k] for k in ("remote-address", "user")):
            raise ValueError("Clear the connection before selecting another address or user")
        return
    import openros_figman as peer
    tables = peer.DB.load()
    link = peer._find(tables[peer.CONNECT], name=provider.label(name))
    if not link["connect-to"]:
        raise ValueError("Select an outgoing connection")
    alias = next(p["name"] for p in tables[peer.PEER] if peer._fingerprint(p["certificate"]) == link["peer-id"])
    if (changes.get("remote-address") not in (None, "", "localhost", link["connect-to"])
            or changes.get("user") not in (None, "", alias)):
        raise ValueError("Use the paired address and peer name")
    changes.update({"remote-address": link["connect-to"], "user": alias,
                    "peer-id": link["peer-id"], "local-id": link["local-id"]})


def _counts(state, baseline, row):
    ref = row[".id"]
    saved = baseline.get(ref, {})
    if saved.get("epoch") != state.get("epoch") or saved.get("signature") != _stamp(row):
        saved = {}
    return {key: max(0, state.get(key, {}).get(ref, 0) - saved.get(key, 0)) for key in COUNTERS}


def change(path, verb, attrs):
    if path == RULE and verb == "reset-counters":
        with provider.locked("exchange"):
            tables = DB.load()
            row = next((r for r in tables[RULE] if r[".id"] == attrs.get(".id")), None)
            if not row or set(attrs) != {".id"}:
                raise ValueError("Select a TFTP rule")
            state = _load(STATUS)
            if state.get("signature") != _stamp([tables[SERVICE], tables[RULE]]) or not state.get("epoch"):
                raise ValueError("Wait for the TFTP listener to report its counters")
            refs = {r[".id"] for r in tables[RULE]}
            baseline = {k:v for k,v in _load(BASELINE).items() if k in refs}
            baseline[row[".id"]] = {"epoch": state["epoch"], "signature": _stamp(row),
                                    **_counts(state, {}, row)}
            storage._write(BASELINE, json.dumps(baseline).encode())
            return {".id": row[".id"]}
    staging = {"contents", "content-base64"} & attrs.keys()
    if path == SYNC and (staging or verb in ("refresh", "verify")):
        with provider.locked("exchange"):
            tables = DB.load()
            row = next((r for r in tables[SYNC] if r[".id"] == attrs.get(".id")), None)
            if not row:
                raise ValueError("Select a sync job")
            if verb == "refresh" and attrs.keys() == {".id"}:
                return _copy(tables, row)
            if verb == "verify" and attrs.keys() == {".id"}:
                if row["disabled"] or not tables[ENGINE][0]["enabled"]:
                    raise ValueError("Enable the job and local rsync engine before verifying")
                try:
                    return {".id": row[".id"], **store.verify(row)}
                except (OSError, http.client.HTTPException, RecursionError):
                    raise ValueError("A verified source and destination are both required") from None
            if verb == "set" and len(staging) == 1 and set(attrs) == {".id", *staging}:
                if any(r[".id"] != row[".id"] and not r["disabled"] and r["mode"] == "push"
                       and r["local-path"] == row["local-path"] for r in tables[SYNC]):
                    raise ValueError("Disable all jobs using this staging file before replacing it")
                key = next(iter(staging))
                return store.stage(row, attrs[key], binary=key == "content-base64")
            raise ValueError("Set only Contents or Content Base64 on an existing disabled push job")
    def prepare(section, changes):
        if section == SYNC:
            _configure_job(attrs.get(".id"), changes)
    # Acquire the publication lock after the database lock so a lengthy
    # peer sync cannot delay acknowledgment of a completed TFTP upload.
    return DB.change(path, verb, attrs, apply=_start, prepare=prepare,
                     commit_lock="tftp-publication" if path in (RULE,SERVICE) else None)


def _scheduled(tables):
    if not tables[ENGINE][0]["enabled"]:
        return
    records = _load(JOBS)
    for row in sorted(tables[SYNC], key=lambda r: records.get(r[".id"], {}).get("at", 0)):
        record = records.get(row[".id"], {})
        if not row["disabled"] and not row.get("manual-only") and (record.get("signature") != _stamp(row)
                or time.monotonic() - record.get("at", 0) >= row["interval"]):
            _copy(tables, row)
            return  # Release the shared lock between jobs.


def _check_address(interface, lan):
    links = json.loads(extras._run("ip", "-4", "-j", "address", "show", "dev", interface))
    for link in links:
        if ("UP" in link.get("flags", []) and "BROADCAST" in link["flags"]
                and any(a["local"] == str(lan.ip) and a["prefixlen"] == lan.network.prefixlen
                        for a in link.get("addr_info", []))):
            return
    raise ValueError("The requested interface address is unavailable")


def _inbox(row):
    return store.filename("tftp-"+row[".id"][1:]+"-"+(row.get("real-filename") or row["req-filename"]))


def _source(name):
    """The published file, or else the router's own file, which a TFTP rule gives out by its exact name."""
    return store.opened(store.PUBLISHED, name) if (store.PUBLISHED / store.filename(name)).exists() else _own(name)


@contextmanager
def _own(name):
    import openros_files
    with openros_files._directory() as directory:
        if directory is None:
            raise FileNotFoundError(name)
        with openros_files._open(directory, store.filename(name)) as (fd, info):
            if info.st_size > store.MAX:
                raise ValueError("TFTP serves files up to one MiB")
            with os.fdopen(os.dup(fd), "rb") as handle:
                yield handle


def _listener(cfg, rules, files):
    lan = _lan(cfg["listen-address"])
    _check_address(cfg["interface"], lan)
    user = store.account()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, cfg["interface"].encode())
        sock.bind((str(lan.ip), 69))
        settings = {"parent": os.getpid(), "socket": sock.fileno(), "interface": cfg["interface"],
                    "address": str(lan.ip), "max-block-size": cfg["max-block-size"],
                    "netascii": cfg.get("netascii", False),
                    "reserved": [str(a) for a in (lan.ip, lan.network.network_address, lan.network.broadcast_address)],
                    "rules": [{"request": r["req-filename"], "sources": _sources(r, lan),
                               "fd": files[r[".id"]].fileno() if r[".id"] in files else -1} for r in rules]}
        script = Path(__file__).with_name("openros_exchange_tftp.py")
        with ExitStack() as cleanup:
            parent, child = socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM)
            cleanup.callback(child.close)
            try:
                # The unprivileged child has no path or directory access. It can
                # stage at most one bounded transfer into an anonymous descriptor.
                stage = os.memfd_create("tftp",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
                try:
                    limit = cfg.get("max-upload-size",65536)
                    os.ftruncate(stage,limit)
                    fcntl.fcntl(stage,fcntl.F_ADD_SEALS,fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SEAL)
                    settings.update(stage=stage,control=child.fileno(),limit=limit)
                    for source, opts in zip(rules,settings["rules"]):
                        opts["write"] = source["allow"] and not source["read-only"]
                    return _launch(script,sock,files,settings,user,parent,child,stage)
                finally:
                    os.close(stage)
            except Exception:
                parent.close()
                raise


def _launch(script,sock,files,settings,user,parent,child,stage):
    proc = subprocess.Popen([sys.executable, "-I", "-B", "-S", str(script), "--listener"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            pass_fds=(sock.fileno(),stage,child.fileno(), *(fd.fileno() for fd in files.values())),
                            user=user.pw_uid, group=user.pw_gid, extra_groups=(), umask=0o077,
                            cwd="/", env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
    try:
        proc.control = parent
        proc.stage = os.dup(stage)
        with proc.stdin:
            proc.stdin.write(json.dumps(settings).encode())
        os.set_blocking(proc.stdout.fileno(), False)
        return proc
    except Exception:
        _close(proc)
        raise


def _close(proc):
    if proc is None:
        return
    if proc.poll() is None:
        with suppress(ProcessLookupError):
            proc.terminate()
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    proc.stdout.close()
    if hasattr(proc,"control"):
        proc.control.close()
    if hasattr(proc,"stage"):
        os.close(proc.stage)


class Server:
    def __init__(self):
        self.child = None
        self.revision = None
        self.epoch = os.urandom(8).hex()
        self.counters = {k: {} for k in COUNTERS}
        self.versions = {}
        self.rules = []
        self.check_at = 0

    def stop(self):
        _close(self.child)
        self.child = self.revision = None

    def receive(self,cfg,rules):
        child = self.child
        try:
            packet = child.control.recv(64,socket.MSG_DONTWAIT)
        except BlockingIOError:
            return
        if len(packet)!=53:
            return
        index,size,expires,nonce,digest = struct.unpack("!BId8s32s",packet)
        ok = False
        if (0<expires-time.monotonic()<=5 and cfg["enabled"] and self.settings==cfg and self.rules==rules and index<len(rules)
                and 0<size<=cfg.get("max-upload-size",65536)):
            row = rules[index]
            if row["allow"] and not row["read-only"]:
                try:
                    data = os.pread(child.stage,size,0)
                    if len(data)==size and hashlib.sha256(data).digest()==digest:
                        with provider.locked("exchange-inbox"):
                            if time.monotonic()<expires:
                                store._save(store.INBOX,_inbox(row),data)
                                ok = True
                except (OSError,ValueError):
                    pass
        child.control.send(nonce+bytes([ok]),socket.MSG_DONTWAIT)

    def update(self, tables):
        if self.child is not None:
            if self.child.poll() is not None:
                self.stop()
                raise ValueError("Listener unavailable")
            for event in (self.child.stdout.read(512) or b""):
                kind, n = divmod(event, 32)
                if n < len(self.rules) and kind < len(COUNTERS):
                    ref = self.rules[n][".id"]
                    counts = self.counters[COUNTERS[kind]]
                    counts[ref] = counts.get(ref, 0) + 1
        versions = {r[".id"]: _stamp(r) for r in tables[RULE]}
        if self.versions != versions:
            for key, counts in self.counters.items():
                self.counters[key] = {k: counts.get(k, 0) if self.versions.get(k) == v else 0
                                      for k, v in versions.items()}
            self.versions = versions
        cfg = tables[SERVICE][0]
        if not cfg["enabled"]:
            self.stop()
            return
        rules = [r for r in tables[RULE] if not r["disabled"]]
        if self.child is not None:
            self.receive(cfg,rules)
        with ExitStack() as stack:
            files = {}
            versions = {}
            for row in rules:
                if row["allow"]:
                    try:
                        name = row.get("real-filename") or row["req-filename"]
                        handle = stack.enter_context(_source(name))
                        info = os.fstat(handle.fileno())
                        versions[row[".id"]] = info.st_ino, info.st_mtime_ns, info.st_size
                        files[row[".id"]] = handle
                    except (OSError, ValueError):
                        pass  # Keep an explicit deny in the rule's place.
            revision = _stamp([cfg, rules, versions])
            if revision != self.revision:
                self.stop()
                self.rules = rules
                self.settings = cfg
                if files or any(not r["read-only"] for r in rules):
                    self.child = _listener(cfg, rules, files)
                self.revision = revision
                self.check_at = time.monotonic() + 10
            elif self.child and time.monotonic() >= self.check_at:
                _check_address(cfg["interface"], _lan(cfg["listen-address"]))
                self.check_at = time.monotonic() + 10
            state = {"status": "listening" if self.child else "no published files",
                     "available": list(files), "epoch": self.epoch, **self.counters}
            self.save(tables, state)

    @staticmethod
    def save(tables, state):
        state.update({"at": time.monotonic(), "signature": _stamp([tables[SERVICE], tables[RULE]])})
        storage._write(STATUS, json.dumps(state).encode())


def _listener_loop():
    server = Server()
    try:
        while True:
            try:
                with provider.locked("tftp-publication"):
                    tables = DB.load()
                    try:
                        server.update(tables)
                    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                        server.stop()
                        server.save(tables, {"status": "listener unavailable"})
            except (OSError, ValueError, KeyError):
                server.stop()
            time.sleep(1)
    finally:
        server.stop()


def _worker():
    listener = threading.Thread(target=_listener_loop,daemon=True)
    listener.start()
    while listener.is_alive():
        try:
            with provider.locked("exchange"):
                tables = DB.load()
                _scheduled(tables)
                if tables[ENGINE][0]["enabled"]:
                    storage._write(HEARTBEAT,json.dumps({"at":time.monotonic(),
                        "cycle":datetime.now(timezone.utc).isoformat(timespec="seconds")}).encode())
        except (OSError,ValueError,KeyError):
            pass
        time.sleep(1)


def read(path):
    with provider.locked("exchange"):
        tables = DB.load()
        if path == ENGINE:
            with provider.locked("exchange-inbox"):
                listing = store.incoming()
                quotas = store.quotas()
    engine = tables[ENGINE][0]
    if path == ENGINE:
        pulse, records = _load(HEARTBEAT), _load(JOBS)
        jobs = [r for r in tables[SYNC] if not r["disabled"]]
        failures = sum(record.get("signature") == _stamp(row) and record["result"]["status"] in (
                       "source missing", "copy failed or refused")
                       for row in jobs for record in [records.get(row[".id"], {})])
        status = ("disabled" if not engine["enabled"] else "waiting" if not pulse else
                  "stale" if time.monotonic() - pulse["at"] > 30 else "running")
        return [{**engine, **quotas, "status": status, "last-cycle": pulse.get("cycle", ""),
                 "jobs": len(jobs), "failed-jobs": failures,
                 "inbox-directory": str(store.INBOX), "inbox": listing,
                 "local-directory": str(store.STAGING), "publication-directory": str(store.PUBLISHED)}]
    if path == SYNC:
        result = []
        records = _load(JOBS)
        for row in tables[path]:
            saved = records.get(row[".id"], {})
            details = saved["result"] if saved.get("signature") == _stamp(row) else {"status": "waiting"}
            if row.get("manual-only") and details["status"] == "waiting":
                details = {"status": "manual refresh required"}
            if row["disabled"] or not engine["enabled"]:
                details = {**details, "status": "disabled" if row["disabled"] else "paused"}
            if row.get("connection") and row["mode"] == "pull":
                details = {**details, "inbox-name": store.pair(row)[1][1]}
            result.append({**row, **details})
        return result
    state = _load(STATUS)
    if state.get("signature") != _stamp([tables[SERVICE], tables[RULE]]):
        state = {}
    cfg = tables[SERVICE][0]
    status = ("disabled" if not cfg["enabled"] else "waiting" if not state else
              "stale" if time.monotonic() - state.get("at", 0) > 15 else state["status"])
    baseline = _load(BASELINE)
    counts = {r[".id"]: _counts(state, baseline, r) for r in tables[RULE]}
    if path == SERVICE:
        totals = {key: sum(v[key] for v in counts.values()) for key in COUNTERS}
        return [{"netascii": False, "max-upload-size":65536, **cfg, **totals, "status": status, "port": 69, "requests": sum(totals.values())}]
    for r in tables[RULE]:
        if not r["read-only"]:
            r["inbox-name"] = _inbox(r)
            with suppress(FileNotFoundError):
                data = store._read(store.INBOX,r["inbox-name"])
                r.update({"upload-size":len(data),"upload-sha256":hashlib.sha256(data).hexdigest()})
    return [{**r, **counts[r[".id"]], "matches": sum(counts[r[".id"]].values()),
             "status": "disabled" if r["disabled"] else status if status != "listening" else
             "deny" if not r["allow"] else "available" if r[".id"] in state["available"] else
             "upload only" if not r["read-only"] else "file unavailable"}
            for r in tables[RULE]]


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    _worker()
