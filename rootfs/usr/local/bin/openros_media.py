# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""One opt-in ReadyMedia instance, publishing a bounded public snapshot."""
from contextlib import suppress
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import tempfile

import openros_network as net
import openros_provider as provider
import openros_storage as storage

MEDIA = "ip/media"
OPTIONS = MEDIA + "/settings"
SCHEMAS = {
    MEDIA: (provider.EDIT+" refresh", "*interface *path *friendly-name *allowed-ip allowed-hostname ?disabled comment "
                           "!status !running !files !published-bytes !published-at !client-prefix !hostname-status !album-covers"),
    OPTIONS: ("set", "#port #max-connections #notify-interval ?strict-dlna thumbnails !active-publication !cover-filenames"),
}
SINGLE = {OPTIONS}
HINTS = {
    MEDIA: "One dedicated private LAN. Multiple folders may share the same server name, interface and access policy. Supply a folder name under /rw/public-media with root-owned "
           "public media. Optional allowed hostname pins a single local static DNS A record within the prefix at startup. "
           "Up to 256 files and 64 MiB total. Refresh republishes the server and updates its pinned address.",
    OPTIONS: "ReadyMedia HTTP port 1024–65535, client limit and SSDP announcement interval in seconds. "
             "Thumbnails selects automatic, cover or folder JPEG sidecar naming. Embedded artwork remains automatic. "
             "Strict DLNA enables large JPEG downscaling. Changes restart the server.",
}
DEFAULTS = {MEDIA: {"disabled": True}, OPTIONS: {"port": 8200, "max-connections": 12,
                                             "notify-interval": 895, "strict-dlna": False}}
BASE = Path("/rw/public-media")
ROOT = Path("/run/openros-media")
OWNER = ROOT / "owner.json"
BINARY = Path("/usr/sbin/minidlnad")
LAN = [ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
FORMATS = {".mp3", ".flac", ".wav", ".m4a", ".mp4", ".mkv", ".webm", ".jpeg", ".jpg", ".png"}
COVERS = {"automatic": (), "cover": ("Cover.jpg", "cover.jpg", "Cover.jpeg", "cover.jpeg"),
          "folder": ("Folder.jpg", "folder.jpg", "Folder.jpeg", "folder.jpeg")}


def _active(tables):
    return next((row for row in tables[MEDIA] if not row["disabled"]), None)


def _validate(tables):
    enabled = [r for r in tables[MEDIA] if not r["disabled"]]
    if len(tables[MEDIA]) > 16 or len({r["path"] for r in enabled})!=len(enabled):
        raise ValueError("Use up to sixteen distinct publications")
    if len({tuple(r.get(k,"") for k in ("interface","allowed-ip","allowed-hostname","friendly-name"))
            for r in enabled})>1:
        raise ValueError("Folders on the same server must share its interface, client policy and friendly name")
    opts = tables[OPTIONS][0]
    if opts.get("thumbnails", "automatic") not in COVERS:
        raise ValueError("Choose automatic, cover or folder for ReadyMedia artwork")
    if (not 1024 <= opts["port"] <= 65535 or not 1 <= opts["max-connections"] <= 32
            or not 60 <= opts["notify-interval"] <= 3600):
        raise ValueError("Invalid media service settings")
    for row in tables[MEDIA]:
        provider.label(row["path"])
        host = row.get("allowed-hostname", "").lower().removesuffix(".")
        if row.get("allowed-hostname") and (len(host) > 253 or any(not re.fullmatch(
                r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split("."))):
            raise ValueError("Use one explicit client hostname from OpenROS static DNS")
        if (not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", row["interface"])
                or row["interface"] == "lo" or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,62}", row["friendly-name"])):
            raise ValueError("Use a simple LAN interface and media server name")
        prefix = ipaddress.IPv4Network(row["allowed-ip"])
        if prefix.prefixlen < 16 or not any(prefix.subnet_of(n) for n in LAN):
            raise ValueError("Select a private client prefix /16 or narrower")


DB = provider.Database("media", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def check_detach(devices):
    if DB.path.exists():
        row = _active(DB.load())
        if row and row["interface"] in devices:
            raise ValueError("Disable Media before detaching this interface")


def _snapshot(row, folder, remaining, slots):
    if not storage.status()["persistent"]:
        raise ValueError("Media publication requires the trusted persistent volume")
    source = BASE / row["path"]
    volume = Path("/rw").stat().st_dev
    for parent in (Path("/rw"), BASE, source):
        entry = parent.lstat()
        if (not stat.S_ISDIR(entry.st_mode) or entry.st_uid or entry.st_mode & 0o022
                or entry.st_dev != volume or os.path.ismount(parent) and parent != Path("/rw")):
            raise ValueError("Use a dedicated root-owned media directory on the trusted volume")
    folder.mkdir(mode=0o755)
    folder.chmod(0o755)
    count = 0
    for item in source.iterdir():
        info = item.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_dev != volume
                or info.st_uid or info.st_mode & 0o022 or not info.st_mode & 0o004
                or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_. -]{0,125}", item.name)
                or item.suffix.lower() not in FORMATS):
            raise ValueError("Only dedicated, publicly readable root-owned media files may be published")
        count += 1
        if count > slots or info.st_size > remaining:
            raise ValueError("Public media exceeds 256 files or 64 MiB")
        with os.fdopen(os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
            if not os.path.samestat(info, os.fstat(src.fileno())):
                raise ValueError("Media changed during publication")
            target = folder / item.name
            with target.open("xb") as out:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    if remaining < 0:
                        raise ValueError("Media exceeds the snapshot limit")
                    out.write(chunk)
            target.chmod(0o644)
    if not count:
        raise ValueError("Select at least one public media file")
    return count


def _clients(row):
    allowed = ipaddress.IPv4Network(row["allowed-ip"])
    host = row.get("allowed-hostname", "").lower().removesuffix(".")
    if not host:
        return allowed
    entries = (net.static_record(item) for item in net.load().get("dns-static", {}).values())
    addresses = {r["address"] for r in entries if not r["disabled"] and r["type"] == "A" and r["name"] == host}
    if len(addresses) != 1:
        raise ValueError("Select one hostname with exactly one enabled local IPv4 address")
    address = ipaddress.IPv4Address(addresses.pop())
    if address not in allowed:
        raise ValueError("The selected media client is outside the allowed prefix")
    return ipaddress.IPv4Network((address, 32))


def _guard(row, port, uid):
    dev = row["interface"]
    prefix = _clients(row)
    links = json.loads(net.command("ip", "-j", "-4", "address", "show", "dev", dev))
    addresses = [ipaddress.IPv4Interface(f"{a['local']}/{a['prefixlen']}")
                 for link in links for a in link.get("addr_info", [])]
    if (len(addresses) != 1 or not prefix.subnet_of(addresses[0].network)
            or not any(addresses[0].ip in n and prefix.subnet_of(n) for n in LAN)):
        raise ValueError("Select a dedicated interface with one directly connected private IPv4 subnet")
    ip = addresses[0].ip
    # A wildcard filter must never appropriate another service's socket.
    for kind, number in ((socket.SOCK_STREAM, port), (socket.SOCK_DGRAM, 1900)):
        try:
            with socket.socket(socket.AF_INET, kind) as check:
                check.bind(("0.0.0.0", number))
        except OSError:
            raise ValueError("Media needs exclusive HTTP and SSDP ports") from None
    # The service opens wildcard sockets. Install both guards before it runs.
    # Limit outbound connections too, including event subscriber callbacks.
    net.command("nft", "-f", "-", stdin=f"""create table inet openros_media
add chain inet openros_media rx {{ type filter hook input priority -60; policy accept; }}
add chain inet openros_media tx {{ type filter hook output priority -60; policy accept; }}
add rule inet openros_media rx iifname "{dev}" ip saddr {prefix} ip daddr {ip} tcp dport {port} accept
add rule inet openros_media rx tcp dport {port} drop
add rule inet openros_media rx iifname "{dev}" ip saddr {prefix} ip daddr {{ {ip}, 239.255.255.250 }} udp dport 1900 accept
add rule inet openros_media rx udp dport 1900 drop
add rule inet openros_media tx meta skuid {uid} oifname "{dev}" ip daddr {prefix} tcp sport {port} ct state established accept
add rule inet openros_media tx meta skuid {uid} oifname "{dev}" ip daddr {prefix} udp accept
add rule inet openros_media tx meta skuid {uid} oifname "{dev}" ip daddr 239.255.255.250 udp dport 1900 accept
add rule inet openros_media tx meta skuid {uid} drop
""")
    return str(prefix)


def _owned(marker):
    pid = marker["pid"]
    try:
        fd = os.pidfd_open(pid)
    except ProcessLookupError:
        return None
    proc = Path("/proc") / str(pid)
    try:
        if ((proc / "exe").samefile(BINARY) and os.getpgid(pid) == pid
                and (proc / "stat").read_text().rsplit(")", 1)[1].split()[19] == marker["birth"]
                and os.fsencode(ROOT / marker["dir"] / "server.conf") in (proc / "cmdline").read_bytes()):
            return fd
    except (ProcessLookupError, FileNotFoundError):
        pass
    except Exception:
        os.close(fd)
        raise
    os.close(fd)
    return None


def _marker():
    try:
        return json.loads(storage._read(OWNER, 16384))
    except FileNotFoundError:
        return {}


def _remove_guard(pid):
    # Auxiliary scanner or streaming processes can outlive their parent
    # briefly. Never unfilter live children, even after a failed start.
    if pid:
        with suppress(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)
        try:
            os.killpg(pid, 0)
        except ProcessLookupError:
            pass
        else:
            raise ValueError("Media workers are still stopping. Retry disable after they exit")
    net.command("nft", "delete", "table", "inet", "openros_media")


def _stop():
    marker = _marker()
    if not marker:
        return
    fd = _owned(marker)
    if fd is not None:
        try:
            with suppress(ProcessLookupError):
                signal.pidfd_send_signal(fd, signal.SIGTERM)
            if not select.select([fd], [], [], 8)[0]:
                raise ValueError("Media service is still stopping")
        finally:
            os.close(fd)
    _remove_guard(marker["pid"])
    OWNER.unlink()
    if re.fullmatch(r"session-[a-z0-9_]{8}", marker["dir"]):
        shutil.rmtree(ROOT / marker["dir"])


def _start(rows, opts):
    row = rows[0]
    try:
        user = pwd.getpwnam("minidlna")
    except KeyError:
        raise ValueError("ReadyMedia account unavailable") from None
    if not user.pw_uid or not user.pw_gid:
        raise ValueError("A dedicated unprivileged ReadyMedia account is required")
    ROOT.mkdir(mode=0o711, exist_ok=True)
    folder = ROOT.lstat()
    if not stat.S_ISDIR(folder.st_mode) or folder.st_uid or folder.st_mode & 0o022:
        raise ValueError("Invalid media runtime directory")
    ROOT.chmod(0o711)
    stage = Path(tempfile.mkdtemp(prefix="session-", dir=ROOT))
    proc, guarded = None, False
    try:
        stage.chmod(0o711)
        public, db, conf = stage / "public", stage / "db", stage / "server.conf"
        db.mkdir(mode=0o700)
        os.chown(db, user.pw_uid, user.pw_gid)
        covers = COVERS[opts.get("thumbnails", "automatic")]
        count = total = 0
        shares = {}
        public.mkdir(mode=0o755)
        public.chmod(0o755)
        for item in rows:
            dest = public/item["path"]
            files = _snapshot(item,dest,(64<<20)-total,256-count)
            sizes = {p.name:p.stat().st_size for p in dest.iterdir()}
            shares[item[".id"]] = {"files":files,"published-bytes":sum(sizes.values()),
                                   "album-covers":",".join(name for name in covers if name in sizes)}
            count += files
            total += sum(sizes.values())
        settings = ["media_dir=" + str(public), "db_dir=" + str(db), "log_dir=" + str(db),
                    "network_interface=" + row["interface"], "friendly_name=" + row["friendly-name"],
                    "port=" + str(opts["port"]), "max_connections=" + str(opts["max-connections"]),
                    "notify_interval=" + str(opts["notify-interval"]), "enable_tivo=no",
                    "strict_dlna=" + ("yes" if opts["strict-dlna"] else "no"),
                    "inotify=no", "wide_links=no", "serial=OpenROS", "log_level=general,http,ssdp=off"]
        if covers:
            settings.append("album_art_names=" + "/".join(covers))
        storage._write(conf, ("\n".join(settings) + "\n").encode())
        os.chown(conf, 0, user.pw_gid)
        conf.chmod(0o640)
        client = _guard(row, opts["port"], user.pw_uid)
        guarded = True
        proc = subprocess.Popen([str(BINARY), "-S", "-f", str(conf), "-P", str(db / "pid")],
                                user=user.pw_uid, group=user.pw_gid, extra_groups=[], start_new_session=True,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                cwd=db, umask=0o077, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
        birth = Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        marker = {"pid": proc.pid, "birth": birth, "dir": stage.name, "files": count,
                  "published-bytes": total, "client-prefix": client,
                  "published-at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  "shares":shares}
        storage._write(OWNER, json.dumps(marker).encode())
        try:
            proc.wait(timeout=.8)
        except subprocess.TimeoutExpired:
            return
        raise ValueError("ReadyMedia could not start")
    except Exception:
        if proc and proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=8)
        if guarded:
            _remove_guard(proc.pid if proc else None)
        OWNER.unlink(missing_ok=True)
        shutil.rmtree(stage)
        raise


def _apply(tables, previous, force=False):
    new, old = ([r for r in t[MEDIA] if not r["disabled"]] for t in (tables,previous))
    if new and old:
        if not force and new==old and tables[OPTIONS]==previous[OPTIONS]:
            return
        _stop()
        try:
            _start(new,tables[OPTIONS][0])
        except Exception:
            _start(old,previous[OPTIONS][0])
            raise
        return
    if old:
        _stop()
    elif new:
        import openros_gateway as gateway
        if gateway.DB.path.exists() and gateway.DB.load()[gateway.UPNP][0]["enabled"]:
            raise ValueError("UPnP already owns SSDP. Stop UPnP before enabling Media")
        if _marker():
            _stop()
        _start(new, tables[OPTIONS][0])


def read(path):
    with provider.locked(DB.name):
        tables = DB.load()
        rows = tables[path]
        if path == OPTIONS:
            mode = rows[0].get("thumbnails", "automatic")
            return [{**rows[0], "thumbnails": mode, "cover-filenames": ",".join(COVERS[mode]),
                     "active-publication": (_active(tables) or {}).get("friendly-name", "")}]
        marker = _marker()
        fd = _owned(marker) if marker else None
        running = fd is not None
        if running:
            os.close(fd)
        result = []
        for row in rows:
            active = running and not row["disabled"]
            live = {key:marker[key] for key in ("published-at", "published-bytes", "client-prefix", "album-covers")
                    if active and key in marker}
            if row.get("allowed-hostname"):
                try:
                    current = str(_clients(row))
                    live["hostname-status"] = ("resolved" if not active else
                                               "pinned" if live.get("client-prefix") == current else "changed, republish")
                except (OSError, ValueError):
                    live["hostname-status"] = "unresolved, republish" if active else "unresolved"
            if active:
                live.update(marker.get("shares",{}).get(row[".id"],{}))
            result.append({**row, **live, "running": active, "files": live.get("files",marker.get("files",0)) if active else 0,
                           "status": "disabled" if row["disabled"] else "running" if active else "stopped"})
        return result


def change(path, verb, attrs):
    if path == MEDIA and verb == "add" and attrs.get("disabled", True) is not True:
        raise ValueError("Create disabled, then enable a publication separately")
    with provider.locked("network"):
        if path==MEDIA and verb=="refresh":
            with provider.locked(DB.name):
                tables = DB.load()
                if set(attrs)!={".id"} or not any(r[".id"]==attrs[".id"] and not r["disabled"] for r in tables[MEDIA]):
                    raise ValueError("Select one enabled publication")
                _apply(tables,tables,force=True)
                return {**attrs,"status":"republished"}
        return DB.change(path, verb, attrs, apply=_apply)


def boot():
    with provider.locked("network"), provider.locked(DB.name):
        if not _marker():
            _apply(DB.load(), {MEDIA: [], OPTIONS: []})
