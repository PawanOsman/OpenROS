# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Offline ext4 files, local Btrfs send and encrypted configuration slots."""
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time

import openros_provider as provider
import openros_storage as storage

FORMAT, CHECK, REPAIR, COPY = ["disk/" + k for k in ("format-drive", "check-file-system", "repair-file-system", "copy")]
SEND = "disk/btrfs/transfer"
RESET = "system/reset-configuration/settings"
SLOTS = "partition"
MEDIA = Path("/rw/volumes")
SAVED = Path("/rw/.config-slots")
DEFAULTS = Path("/run/openros-image-defaults")
PENDING = storage.RW / ".restore"
SINGLE = {FORMAT, CHECK, REPAIR, COPY, RESET}
RESULT = "!~output !status !time !bytes !sha256 !uuid !volume-label !block-size-bytes !available !verified-at"
SCHEMAS = {
    FORMAT: ("set verify", "name #size label #block-size #reserved-percent " + RESULT),
    CHECK: ("set verify", "name source-sha256 " + RESULT),
    REPAIR: ("set verify", "source destination source-sha256 " + RESULT),
    COPY: ("set verify", "source destination source-sha256 " + RESULT),
    SEND: ("add set remove verify", "*fs *send-subvolumes send-parent *file type ?protected comment !bytes !status !created !sha256 !verified-at"),
    RESET: ("set cancel verify preview", "confirmation ?keep-network ?keep-certificates !required-confirmation !backup !pending !status "
            "!~preview !retained !replaced !created !removed !pending-files !staged-at"),
    SLOTS: ("add set remove save-config-to restore-config-from copy-to activate restore-previous verify",
            "*+name fallback-to comment destination !size !version !created !status !backup !previous !previous-date "
            "!generation !previous-size !manifest !verified-at !current-status !previous-status !~preview !staged-generation"),
}
HINTS = {
    FORMAT: "Create and check a new offline ext4 image in /rw/volumes. Size is MiB, 16 to 1024. "
            "Optional block size 1024, 2048 or 4096 bytes. No existing volume or block device is overwritten.",
    CHECK: "Check an offline OpenROS ext4 volume by name. Read-only. A report can include uncorrected errors.",
    REPAIR: "Repair a new copy using e2fsck preen mode. Keep the original unchanged. A failed repair produces no destination.",
    COPY: "Copy an offline ext4 volume to a new name on the persistent data disk. No raw block device writes.",
    SEND: "Send up to 16 local read-only Btrfs snapshots on one /mnt/openros-btrfs/<fs> mount, separated by commas. "
          "Optional read-only parent on the same mount. Verify checks the digest and parses the stream without "
          "writing a receiver. Protected blocks removal.",
    RESET: "Review the reset plan before entering the displayed confirmation. Network access may change after reboot. "
           "Accounts, SSH keys and management certificates are retained. Preview accepts Keep Network and "
           "Keep Certificates. Use the same options with Set. Verify checks the staged configuration "
           "and recovery snapshot. Cancel only removes this provider's own pending restore.",
    SLOTS: "Configuration slots on one OpenROS image. Add saves the current configuration. Save Config To keeps one previous generation. "
           "Copy To requires a new destination. Activate stages the selected configuration for reboot. If the archive "
           "fails authentication or validation, Activate can stage a named fallback. Restore Previous stages the "
           "previous generation. Verify checks both generations and compares them to current settings. "
           "Set fallback-to explicitly to trust an older unsigned fallback. A recovery copy is saved first. "
           "No physical disk is repartitioned.",
}
LIMIT = 1 << 30
RESERVE = 64 << 20
MARK = Path("/run/openros-staged-change")


def _folder(root):
    if not storage.status()["persistent"]:
        raise ValueError("Attach a persistent OpenROS data disk")
    root.mkdir(mode=0o700, exist_ok=True)
    st = root.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode & 0o077 or st.st_dev != storage.RW.stat().st_dev:
        raise ValueError("Untrusted volume directory")


def _token(name):
    return "*" + hashlib.sha256(name.encode()).hexdigest()[:8].upper()


def _safe(path):
    st = path.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid or st.st_mode & 0o077
            or st.st_size > LIMIT or st.st_dev != storage.RW.stat().st_dev):
        raise ValueError("Choose a private offline volume")
    return st


def _space(n):
    if shutil.disk_usage(storage.RW).free < n + RESERVE:
        raise ValueError("Insufficient space on the data volume")


def _result(path):
    return Path("/run/openros-volume-" + path.split("/")[-1])


def _stored(file):
    try:
        return json.loads(storage._read(file, 65536))
    except FileNotFoundError:
        return {}


def _run(args, allowed=(0,)):
    with tempfile.TemporaryFile(dir="/run") as log:
        proc = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                              timeout=90, env={"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/bin:/sbin"})
        log.seek(0)
        output = log.read(4096).decode(errors="replace")
    if proc.returncode not in allowed:
        raise ValueError("Filesystem utility could not complete the operation")
    return proc.returncode, "".join(ch for ch in output if ch.isprintable() or ch == "\n")


def _sha256(path):
    before = _safe(path)
    digest = hashlib.sha256()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        fcntl.flock(stream, fcntl.LOCK_SH | fcntl.LOCK_NB)
        if not os.path.samestat(before, os.fstat(stream.fileno())):
            raise ValueError("Volume changed before reading")
        while chunk := stream.read(1 << 20):
            digest.update(chunk)
        after = _safe(path)
        if (not os.path.samestat(before, after) or stream.tell() != before.st_size
                or before.st_mtime_ns != after.st_mtime_ns):
            raise ValueError("Volume changed while computing its digest")
    return digest.hexdigest()


def _superblock(path):
    import uuid
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        stream.seek(1024)
        block = stream.read(1024)
    if len(block) != 1024 or block[56:58] != b"\x53\xef":
        return {}
    shift = int.from_bytes(block[24:28], "little")
    label = block[120:136].partition(b"\x00")[0].decode("utf-8", "replace")
    return {"uuid": str(uuid.UUID(bytes=block[104:120])), "volume-label": label if label.isprintable() else "",
            "block-size-bytes": 1024 << shift if shift <= 6 else ""}


def _available():
    if not storage.status()["persistent"] or not MEDIA.is_dir() or MEDIA.is_symlink():
        return ""
    names = []
    for path in MEDIA.glob("*.img"):
        if not re.fullmatch("[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", path.stem):
            continue
        try:
            _safe(path)
        except (OSError, ValueError):
            continue
        names.append(path.stem)
        if len(names) >= 128:
            break
    return ",".join(sorted(names))


def _image(path, args):
    approved = args.pop("source-sha256", "") if path != FORMAT else ""
    if approved and not re.fullmatch("[a-f0-9]{64}", approved):
        raise ValueError("Supply a lowercase SHA256 digest of the source volume")
    if path == FORMAT:
        if args.keys() - {"name", "label", "size", "block-size", "reserved-percent"} or not 16 <= args.get("size", 0) <= 1024:
            raise ValueError("Specify a new name and size of 16–1024 MiB")
        if not 0 <= args.get("reserved-percent", 0) <= 20:
            raise ValueError("Use a reserved block percentage of 0–20")
        if args.get("block-size", 4096) not in (1024, 2048, 4096):
            raise ValueError("Use blocks of 1024, 2048 or 4096 bytes")
        name = provider.label(args.get("name"))
        label = provider.label(args.get("label") or name)
        if len(label) > 16:
            raise ValueError("Specify an ext4 label of at most 16 characters")
        length = args["size"] << 20
    else:
        if args.keys() != ({"name"} if path == CHECK else {"source", "destination"}):
            raise ValueError("Specify exact volume names")
        src = MEDIA / (provider.label(args.get("name", args.get("source"))) + ".img")
        length = _safe(src).st_size
        for backing in Path("/sys/block").glob("loop*/loop/backing_file"):
            try:
                if backing.read_text().strip() == str(src):
                    raise ValueError("Detach this volume from its loop device first")
            except FileNotFoundError:
                continue
        if path == CHECK:
            digest = _sha256(src)
            if approved and digest != approved:
                raise ValueError("Source volume differs from the approved image")
            rc, output = _run(["e2fsck", "-fn", str(src)], (0, 4))
            if _sha256(src) != digest:
                raise ValueError("Source volume changed during the check")
            return {"status": "uncorrected errors" if rc else "clean", "bytes": length, "output": output,
                    "sha256": digest, "source-sha256": digest, **_superblock(src), "name": args["name"]}
        name = provider.label(args["destination"])
    target = MEDIA / (name + ".img")
    if target.exists() or target.is_symlink():
        raise ValueError("Use a new destination name")
    _space(length)
    with tempfile.NamedTemporaryFile(dir=MEDIA) as tmp:
        if path == FORMAT:
            tmp.truncate(length)
            tmp.flush()
            _, output = _run(["mke2fs", "-q", "-t", "ext4", "-L", label, "-m", str(args.get("reserved-percent", 0)),
                              "-b", str(args.get("block-size", 4096)), "-F", tmp.name])
        else:
            source_hash = hashlib.sha256()
            with os.fdopen(os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
                fcntl.flock(stream, fcntl.LOCK_SH | fcntl.LOCK_NB)
                original = _safe(src)
                if not os.path.samestat(original, os.fstat(stream.fileno())) or original.st_size != length:
                    raise ValueError("Source volume changed before copy")
                while chunk := stream.read(1 << 20):
                    if tmp.tell() + len(chunk) > length:
                        raise ValueError("Source volume grew during copy")
                    source_hash.update(chunk)
                    tmp.write(chunk)
                current = _safe(src)
                if not os.path.samestat(original, current) or original.st_mtime_ns != current.st_mtime_ns:
                    raise ValueError("Source volume changed during copy")
            tmp.flush()
            if tmp.tell() != length or _sha256(Path(tmp.name)) != source_hash.hexdigest():
                raise ValueError("Destination differs from the source volume")
            if approved and source_hash.hexdigest() != approved:
                raise ValueError("Source volume differs from the approved image")
            args["source-sha256"] = source_hash.hexdigest()
            if path == REPAIR:
                _, output = _run(["e2fsck", "-fp", tmp.name], (0, 1))
            else:
                output = "Copied " + src.name
        if path != COPY:
            _, report = _run(["e2fsck", "-fn", tmp.name])
            output = output + "\n" + report
        os.fsync(tmp.fileno())
        digest = source_hash.hexdigest() if path == COPY else _sha256(Path(tmp.name))
        properties = _superblock(Path(tmp.name))
        os.link(tmp.name, target)
    storage._flush(MEDIA)
    return {"status": "complete", "output": target.name + "\n" + output, "bytes": length, **args,
            "sha256": digest, **properties}


def _verify_image(path):
    item = _stored(_result(path))
    name = item.get("destination", item.get("name"))
    if not name or not item.get("sha256"):
        raise ValueError("No recent image result is available")
    result = _image(CHECK, {"name": name, "source-sha256": item["sha256"]})
    if result["status"] != "clean":
        raise ValueError("Image digest matches but filesystem errors remain")
    item["verified-at"] = int(time.time())
    storage._write(_result(path), json.dumps(item).encode())
    return {"status": "digest and filesystem verified", "sha256": result["sha256"], "verified-at": item["verified-at"]}


def _streams():
    result = []
    for path in sorted(MEDIA.glob("*.send")):
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}", path.stem):
            continue
        st = _safe(path)
        meta = _stored(MEDIA / (path.stem + ".meta"))
        result.append({".id": _token(path.name), "file": path.stem, "bytes": st.st_size, "type": "send",
                       "created": int(st.st_mtime), "status": "stored", "protected": meta.get("protected", False),
                       "comment": meta.get("comment", ""), "verified-at": meta.get("verified-at", ""),
                       **{k: meta.get(k, "") for k in ("fs", "send-subvolumes", "send-parent", "sha256")}})
    return result


def _stream_flags(attrs):
    if (type(attrs.get("protected", False)) is not bool or len(attrs.get("comment", "")) > 255
            or attrs.get("comment") and not attrs["comment"].isprintable()):
        raise ValueError("Choose a protection flag and printable comment up to 255 characters")


def _send(attrs):
    _stream_flags(attrs)
    if (attrs.keys() - {"fs", "file", "send-parent", "send-subvolumes", "type", "protected", "comment"}
            or attrs.get("type", "send") != "send"):
        raise ValueError("Only local Btrfs send is supported")
    root = Path("/mnt/openros-btrfs") / provider.label(attrs["fs"])
    if root.resolve(strict=True) != root or not os.path.ismount(root):
        raise ValueError("Mount the source Btrfs filesystem at the configured local path first")
    if _run(["findmnt", "-n", "-M", str(root), "-o", "FSTYPE"])[1].strip() != "btrfs":
        raise ValueError("The source mount must be Btrfs")
    def subvolume(value):
        path = root / provider.label(value)
        st = path.lstat()
        if (not stat.S_ISDIR(st.st_mode) or st.st_ino != 256 or path.resolve(strict=True) != path
                or _run(["findmnt", "-n", "-T", str(path), "-o", "TARGET"])[1].strip() != str(root)
                or _run(["btrfs", "property", "get", "-ts", str(path), "ro"])[1].strip() != "ro=true"):
            raise ValueError("Use the name of a local read-only snapshot")
        return str(path)
    name = provider.label(attrs["file"])
    target = MEDIA / (name + ".send")
    if target.exists() or target.is_symlink():
        raise ValueError("Choose a new stream name")
    args = ["btrfs", "send"]
    children = [provider.label(s.strip()) for s in attrs["send-subvolumes"].split(",")]
    if not 1 <= len(children) <= 16 or len(children) != len(set(children)) or attrs.get("send-parent") in children:
        raise ValueError("Select 1–16 distinct snapshots and a separate optional parent")
    if attrs.get("send-parent"):
        args += ["-p", subvolume(attrs["send-parent"])]
    args.extend(subvolume(child) for child in children)
    # prlimit constrains the child before btrfs reads any snapshot data.
    limit = min(LIMIT, shutil.disk_usage(MEDIA).free - RESERVE)
    if limit < 1 << 20:
        raise ValueError("Insufficient space for the stream")
    with tempfile.NamedTemporaryFile(dir=MEDIA) as tmp:
        p = subprocess.run(["prlimit", "--fsize=" + str(limit), "--", *args], timeout=180, stdin=subprocess.DEVNULL,
                           stdout=tmp, stderr=subprocess.DEVNULL)
        if p.returncode or not tmp.tell():
            raise ValueError("Btrfs send failed. Check read-only snapshots, parent and size limit")
        os.fsync(tmp.fileno())
        attrs.update({"sha256": _sha256(Path(tmp.name)), "send-subvolumes": ",".join(children)})
        storage._write(MEDIA / (name + ".meta"), json.dumps(attrs).encode())
        os.link(tmp.name, target)
    storage._flush(MEDIA)
    return {".id": _token(target.name), "file": name, "bytes": target.stat().st_size, "sha256": attrs["sha256"]}


def _current():
    return {**storage._collect(storage.ETC), "auth.json": storage._accounts()}


def _digest(file):
    return hashlib.sha256(storage._read(file, storage.LIMIT + 128)).hexdigest()


def _challenge(saved, base, options):
    # A same-size edit in a single module must invalidate the preview too.
    key_path = Path("/run/openros-reset-preview-key")
    if not key_path.exists():
        storage._write(key_path, os.urandom(32))
    mac = hmac.new(storage._read(key_path, 32), b"reset-preview-v1", hashlib.sha256)
    mac.update(json.dumps(options, sort_keys=True).encode())
    for files in (saved, base):
        mac.update(len(files).to_bytes(4, "big"))
        for name in sorted(files):
            mac.update(name.encode() + b"\0" + hashlib.sha256(files[name]).digest())
    return "RESET-" + mac.hexdigest()[:16].upper()


def _pending():
    record = _stored(MARK)
    if not PENDING.exists():
        return {}
    if record.get("digest") != _digest(PENDING):
        return {"operation": "external restore"}
    return record


def _stage(files, operation, generation=None):
    if PENDING.exists() or (storage.RW / ".safe-mode").exists():
        raise ValueError("Resolve the pending restore or Safe Mode first")
    sealed = storage._seal(files, None)
    _space(2 * storage.LIMIT + len(sealed))
    recovery = "before-" + str(int(time.time())) + "-" + os.urandom(4).hex()
    storage.backup("save", recovery)
    storage.backup("verify", recovery)
    note = {"backup": recovery + ".backup", "operation": operation, "digest": hashlib.sha256(sealed).hexdigest(),
            "pending-files": len(files), "staged-at": int(time.time())}
    note["recovery-digest"] = _digest(storage.RW / note["backup"])
    if generation is not None:
        note["generation"] = generation
    storage._write(MARK, json.dumps(note).encode())
    # Never overwrite a restore staged by another management session.
    with tempfile.NamedTemporaryFile(dir=storage.RW) as tmp:
        tmp.write(sealed)
        tmp.flush()
        os.fsync(tmp.fileno())
        os.link(tmp.name, PENDING)
    storage._flush(storage.RW)
    return {"backup": note["backup"], "status": "staged for next boot"}


def _reset_plan(keep_network=False, keep_certificates=False):
    if (not storage.status()["persistent"] or not DEFAULTS.is_dir() or DEFAULTS.is_symlink()
            or DEFAULTS.lstat().st_uid or DEFAULTS.lstat().st_mode & 0o077):
        raise ValueError("Image defaults unavailable")
    saved = _current()
    base = storage._collect(DEFAULTS)
    if not base:
        raise ValueError("Empty image defaults")
    for k, v in saved.items():
        if (keep_network and k == "openros/network.json" or keep_certificates
                and (k.startswith("openros/certs/") or k == "openros/crl.json")):
            base[k] = v
        if (k.startswith("ssh/") or k in ("auth.json", "openros/authorized_keys", "openros/winbox-users.json",
                                         "openros/management.conf", "openros/certs/web.crt", "openros/certs/web.key",
                                         "openros/certs/api.crt", "openros/certs/api.key")):
            base[k] = v
    totals, summary = _preview(saved, base)
    options = {"keep-network": keep_network, "keep-certificates": keep_certificates}
    return base, {**totals, **options, "preview": summary, "required-confirmation": _challenge(saved, base, options)}


def _preview(saved, base):
    # Report only affected configuration families. Do not disclose key
    # names, account values, file contents or hashes of private material.
    totals = dict.fromkeys(("retained", "replaced", "created", "removed"), 0)
    modules = {}
    for key in saved.keys() | base.keys():
        group = ("accounts" if key == "auth.json" else key if key.startswith("openros/") and key.count("/") == 1
                 else key.rsplit("/", 1)[0])
        status = ("created" if key not in saved else "removed" if key not in base else
                  "retained" if saved[key] == base[key] else "replaced")
        totals[status] += 1
        counts = modules.setdefault(group, {})
        counts[status] = counts.get(status, 0) + 1
    summary = "\n".join(name + "  " + ", ".join(f"{counts[k]} {k}" for k in sorted(counts))
                        for name, counts in sorted(modules.items()))
    return totals, summary


def _reset(verb, attrs):
    if verb in ("cancel", "verify"):
        pending = _pending()
        if attrs or "digest" not in pending:
            raise ValueError("No locally staged change")
        if verb == "verify":
            data = storage._read(PENDING, storage.LIMIT + 128)
            if hashlib.sha256(data).hexdigest() != pending["digest"]:
                raise ValueError("Staged configuration changed")
            contents = storage._open(data, None)
            storage.backup("verify", pending["backup"])
            if pending.get("recovery-digest") and _digest(storage.RW / pending["backup"]) != pending["recovery-digest"]:
                raise ValueError("The recovery snapshot was replaced after staging")
            return {"pending": True, "pending-files": len(contents), "backup": pending["backup"],
                    "status": "staged configuration and recovery verified"}
        PENDING.unlink()
        MARK.unlink(missing_ok=True)
        storage._flush(storage.RW)
        return {"pending": False}
    options = [attrs.pop(k, False) for k in ("keep-network", "keep-certificates")]
    if any(type(value) is not bool for value in options):
        raise ValueError("Use boolean retention settings")
    base, plan = _reset_plan(*options)
    if verb == "preview":
        if attrs or PENDING.exists() or (storage.RW / ".safe-mode").exists():
            raise ValueError("Preview retention options without confirmation after resolving pending changes")
        return plan
    if attrs != {"confirmation": plan["required-confirmation"]}:
        raise ValueError("Review the current reset plan and enter the displayed confirmation")
    return _stage(base, "reset")


SLOT_MAGIC = b"OpenROS-slot\x02"
HEADER_LIMIT = 4096
GENERATION_LIMIT = storage.LIMIT + 128


def _tag(header):
    # Bind metadata to this device and a slot-specific domain, separate
    # from AES-GCM archive encryption. Each archive is independently sealed.
    key = hmac.digest(storage._device_key(False), b"OpenROS slot manifest key v2", "sha256")
    return hmac.digest(key, SLOT_MAGIC + header, "sha256")


def _stamp(path):
    info = _safe(path)
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def _verification_file(path):
    return Path("/run/openros-slot-verify-" + _token(path.name)[1:])


def _slot_manifest(file):
    info = _safe(file)
    with os.fdopen(os.open(file, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("Configuration slot changed during read")
        prefix = stream.read(len(storage.MAGIC))
        if prefix == storage.MAGIC or (not prefix.startswith(SLOT_MAGIC) and file.with_suffix(".previous").exists()):
            # Legacy sidecar files are descriptive. They cannot authorize
            # a fallback without an explicit administrator selection.
            meta = _stored(file.with_suffix(".meta"))
            prior = file.with_suffix(".previous")
            old = _safe(prior) if prior.exists() else None
            if not isinstance(meta, dict):
                raise ValueError("Invalid legacy slot metadata")
            fallback, comment = meta.get("fallback-to", ""), meta.get("comment", "")
            if fallback:
                provider.label(fallback)
            if not isinstance(comment, str) or not comment.isprintable() or len(comment) > 256:
                raise ValueError("Invalid legacy slot comment")
            return {"name": file.stem, "fallback-to": fallback, "comment": comment,
                    "generation": 2 if old else 1, "created": int(info.st_mtime), "size": info.st_size,
                    "previous-size": old.st_size if old else 0, "previous-date": int(old.st_mtime) if old else 0,
                    "manifest": "legacy unsigned", "_offset": 0}
        stream.seek(0)
        if stream.read(len(SLOT_MAGIC)) != SLOT_MAGIC:
            raise ValueError("Unknown slot format")
        length = int.from_bytes(stream.read(2), "big")
        if not 1 <= length <= HEADER_LIMIT:
            raise ValueError("Invalid slot manifest length")
        header, signature = stream.read(length), stream.read(32)
        if len(header) != length or not hmac.compare_digest(signature, _tag(header)):
            raise ValueError("Slot manifest authentication failed")
        meta = json.loads(header)
        if not isinstance(meta, dict) or meta.get("name") != file.stem:
            raise ValueError("Slot name or manifest changed")
        for field in ("generation", "created", "size", "previous-size", "previous-date"):
            if type(meta.get(field)) is not int or meta[field] < 0:
                raise ValueError("Invalid slot generation descriptor")
        if (not meta["generation"] or not 0 < meta["size"] <= GENERATION_LIMIT
                or meta["previous-size"] > GENERATION_LIMIT
                or meta["previous-date"] and not meta["previous-size"]
                or not re.fullmatch(r"[0-9a-f]{64}", meta.get("sha256", ""))
                or meta["previous-size"] and not re.fullmatch(r"[0-9a-f]{64}", meta.get("previous-sha256", ""))):
            raise ValueError("Invalid authenticated slot dimensions")
        return {**meta, "manifest": "authenticated", "_offset": stream.tell()}


def _slot_bytes(file, previous=False):
    before = _stamp(file)
    meta = _slot_manifest(file)
    prefix = "previous-" if previous else ""
    length = meta[prefix + "size"]
    if not length or length > GENERATION_LIMIT:
        raise ValueError("Missing or oversized configuration generation")
    if meta["_offset"]:
        with os.fdopen(os.open(file, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
            stream.seek(meta["_offset"] + (meta["size"] if previous else 0))
            data = stream.read(length)
        if len(data) != length or not hmac.compare_digest(hashlib.sha256(data).hexdigest(), meta[prefix + "sha256"]):
            raise ValueError("The selected slot generation has changed")
    else:
        data = storage._read(file.with_suffix(".previous") if previous else file, GENERATION_LIMIT)
    if _stamp(file) != before:
        raise ValueError("Configuration slot changed during read")
    return data, storage._open(data, None)


def _fingerprint(file):
    result = [_stamp(file)]
    for suffix in (".meta", ".previous"):
        entry = file.with_suffix(suffix)
        if entry.exists():
            result.append(_stamp(entry))
    return result


def _slots():
    pending = _pending()
    result = []
    for path in sorted(SAVED.glob("*.slot")):
        name = provider.label(path.stem)
        staging = pending.get("operation") == "slot/" + name
        item = {".id": _token(path.name), "name": name, "status": "staged" if staging else "saved",
                "backup": pending.get("backup", "") if staging else "", "fallback-to": "", "comment": "",
                "staged-generation": pending.get("generation", "") if staging else ""}
        try:
            meta = _slot_manifest(path)
            item.update({k: meta[k] for k in ("created", "fallback-to", "comment", "generation", "manifest",
                                                "previous-size", "previous-date")})
            item.update({"size": _safe(path).st_size, "previous": bool(meta["previous-size"]),
                         "previous-date": meta["previous-date"] or "",
                         "version": "OpenROS configuration v2" if meta["_offset"] else "OpenROS configuration v1"})
            verified = _stored(_verification_file(path))
            if verified.get("_stamp") == _fingerprint(path):
                item.update({k: verified[k] for k in ("verified-at", "current-status", "previous-status", "preview")})
        except (OSError, ValueError):
            # Keep unrelated slots usable even if one manifest is damaged.
            item.update({"manifest": "unavailable", "current-status": "unavailable", "previous": False})
        result.append(item)
    return result


def _verify_slot(file, item):
    stamp, live = _fingerprint(file), _current()
    summary, checks = [], {"verified-at": int(time.time())}
    response = {".id": item[".id"], "verified": True}
    for which in ("current", "previous"):
        if which == "previous" and not item.get("previous"):
            checks["previous-status"] = "absent"
            continue
        try:
            data, contents = _slot_bytes(file, which == "previous")
        except (OSError, ValueError):
            response["verified"] = False
            checks[which + "-status"] = "invalid or unavailable"
            continue
        checks[which + "-status"] = "verified"
        if which == "current":
            response.update({"files": len(contents), "sha256": hashlib.sha256(data).hexdigest()})
        totals, report = _preview(live, contents)
        summary.extend([which.capitalize() + " generation compared with live settings",
                        ", ".join(f"{value} {k}" for k, value in totals.items()), report])
    if _fingerprint(file) != stamp:
        raise ValueError("Slot changed during verification")
    checks["preview"] = "\n".join(summary)[:30000]
    storage._write(_verification_file(file), json.dumps({**checks, "_stamp": stamp}).encode())
    return {**response, **checks}


def _slot_metadata(rows, name, attrs):
    if attrs.keys() - {"comment", "fallback-to"}:
        raise ValueError("Only comment and fallback-to may be changed")
    by_name = {r["name"]: r for r in rows}
    current = by_name.get(name, {})
    fallback = attrs.get("fallback-to", current.get("fallback-to", ""))
    note = attrs.get("comment", current.get("comment", ""))
    if not isinstance(note, str) or len(note) > 256 or not note.isprintable():
        raise ValueError("Use a one-line slot comment")
    if fallback == "none":
        fallback = ""
    seen, target = {name}, fallback
    while target:
        if target in seen or target not in by_name or by_name[target].get("manifest") != "authenticated":
            raise ValueError("Choose an authenticated fallback slot without a cycle. Update legacy target metadata first")
        seen.add(target)
        target = by_name[target]["fallback-to"]
    return {"comment": note, "fallback-to": fallback}


def _publish_slot(file, metadata, data, *, generation=1, created=None, previous=b"", previous_date=0, create=False):
    """Publish current, previous and routing metadata as one durable rename."""
    if not 0 < len(data) <= GENERATION_LIMIT or len(previous) > GENERATION_LIMIT:
        raise ValueError("Invalid slot generation size")
    desc = {**metadata, "name": file.stem, "generation": generation,
            "created": int(time.time()) if created is None else created, "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(), "previous-size": len(previous),
            "previous-date": previous_date or 0,
            "previous-sha256": hashlib.sha256(previous).hexdigest() if previous else ""}
    header = json.dumps(desc, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    if len(header) > HEADER_LIMIT:
        raise ValueError("Slot descriptor is too large")
    _space(len(data) + len(previous) + 8192)
    fd, temporary = tempfile.mkstemp(dir=SAVED)
    try:
        with os.fdopen(fd, "wb") as stream:
            for part in (SLOT_MAGIC, len(header).to_bytes(2, "big"), header, _tag(header), data, previous):
                stream.write(part)
            stream.flush()
            os.fsync(stream.fileno())
        if create:
            os.link(temporary, file)
            os.unlink(temporary)
        else:
            _safe(file)
            os.replace(temporary, file)
        storage._flush(SAVED)
    finally:
        Path(temporary).unlink(missing_ok=True)
    # Legacy files are no longer authoritative. Remove only prior regular
    # files after the complete replacement and its directory are durable.
    for suffix in (".previous", ".meta"):
        old = file.with_suffix(suffix)
        if old.exists() and not old.is_symlink():
            _safe(old)
            old.unlink()
    storage._flush(SAVED)
    return {".id": _token(file.name), "name": file.stem, "size": _safe(file).st_size,
            "generation": generation, "previous": bool(previous), "manifest": "authenticated", **metadata}


def _new_slot(rows, name, attrs, payload, *, previous=b"", previous_date=0, generation=1):
    name = provider.label(name)
    if name == "none" or len(rows) >= 16:
        raise ValueError("Choose an available slot name. Up to 16 slots are supported")
    file = SAVED / (name + ".slot")
    if (any(r[".id"] == _token(file.name) for r in rows)
            or any(p.exists() or p.is_symlink() for p in (file, file.with_suffix(".previous"), file.with_suffix(".meta")))):
        raise ValueError("Use a new slot name")
    meta = _slot_metadata(rows, name, attrs)
    return _publish_slot(file, meta, payload, previous=previous, previous_date=previous_date,
                         generation=generation, create=True)


def _rewrite_slot(rows, item, attrs, rotate=False):
    file = SAVED / (item["name"] + ".slot")
    if item["manifest"] == "legacy unsigned" and item["fallback-to"] and "fallback-to" not in attrs:
        raise ValueError("Set the legacy fallback explicitly or select none before saving")
    metadata = _slot_metadata(rows, item["name"], attrs)
    current, _ = _slot_bytes(file)
    if rotate:
        return _publish_slot(file, metadata, storage._seal(_current(), None), generation=item["generation"] + 1,
                             previous=current, previous_date=item["created"])
    prior = _slot_bytes(file, True)[0] if item["previous"] else b""
    return _publish_slot(file, metadata, current, generation=item["generation"], created=item["created"],
                         previous=prior, previous_date=item["previous-date"])


def _activate_slot(rows, item):
    index = {r["name"]: r for r in rows}
    seen = set()
    current = item
    while current["name"] not in seen:
        name = current["name"]
        if name != item["name"] and current.get("manifest") != "authenticated":
            break
        seen.add(name)
        try:
            files = _slot_bytes(SAVED / (provider.label(name) + ".slot"))[1]
        except (ValueError, OSError):
            if current.get("manifest") != "authenticated":
                break
            current = index.get(current.get("fallback-to"))
            if current is None:
                break
            continue
        return {".id": item[".id"], "selected": name, "fallback-used": name != item["name"],
                **_stage(files, "slot/" + name, current["generation"])}
    raise ValueError("No usable configuration in this slot or its selected fallbacks")


def read(path):
    with provider.locked("volumes"):
        if path == RESET:
            pending = _pending()
            result = {".id": "*1", "pending": bool(pending), "status": pending.get("operation", "idle"),
                      **{k: pending.get(k, "") for k in ("backup", "pending-files", "staged-at")}}
            if not pending:
                try:
                    result.update(_reset_plan()[1])
                    if (storage.RW / ".safe-mode").exists():
                        result.update({"status": "finish Safe Mode", "required-confirmation": ""})
                except (ValueError, OSError):
                    result.update({"status": "reset plan unavailable", "required-confirmation": ""})
            return [result]
        if path in (SLOTS, SEND):
            if not storage.status()["persistent"]:
                return []
            _folder(SAVED if path == SLOTS else MEDIA)
            return _slots() if path == SLOTS else _streams()
        return [{".id": "*1", "status": "idle", **_stored(_result(path)), "available": _available()}]


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported operation")
    args = dict(attrs)
    ref = args.pop(".id", None)
    with provider.locked("volumes", wait=False):
        _folder(SAVED if path in (SLOTS, RESET) else MEDIA)
        if path in SINGLE:
            if ref not in (None, "*1"):
                raise ValueError("Invalid selector")
            if path == RESET:
                return _reset(verb, args)
            if verb == "verify":
                if args:
                    raise ValueError("Verify uses the last completed operation")
                return _verify_image(path)
            try:
                response = {**_image(path, args), "time": int(time.time())}
            except (OSError, ValueError, subprocess.SubprocessError):
                storage._write(_result(path), json.dumps({"status": "failed", "time": int(time.time()),
                               "output": "Operation failed. Check volume, free space and utility availability."}).encode())
                raise
            storage._write(_result(path), json.dumps(response).encode())
            return response
        rows = _slots() if path == SLOTS else _streams()
        if verb == "add":
            if ref is not None or len(rows) >= 16:
                raise ValueError("Object ID supplied or storage limit reached")
            if path == SEND:
                return _send(args)
            name = provider.label(args.pop("name", None))
            return _new_slot(rows, name, args, storage._seal(_current(), None))
        else:
            selected = [r for r in rows if r[".id"] == ref]
            if (args and verb != "set" and (path != SLOTS or verb != "copy-to")) or len(selected) != 1:
                raise ValueError("Select one stored object")
            item = selected[0]
            if path == SEND:
                file = MEDIA / (item["file"] + ".send")
                if verb in ("set", "verify"):
                    if not item["sha256"] or _sha256(file) != item["sha256"]:
                        raise ValueError("Stream has no recorded digest or differs from its recorded digest")
                    meta = _stored(file.with_suffix(".meta"))
                    if verb == "set":
                        if not args or args.keys() - {"protected", "comment"}:
                            raise ValueError("Only comment and protection can change on a stored stream")
                        _stream_flags(args)
                        meta.update(args)
                    else:
                        with file.open("rb") as stream:
                            cp = subprocess.run(["btrfs", "receive", "--dump"], stdin=stream, timeout=120,
                                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        if cp.returncode or _sha256(file) != item["sha256"]:
                            raise ValueError("Stream did not pass Btrfs validation")
                        meta["verified-at"] = int(time.time())
                    storage._write(file.with_suffix(".meta"), json.dumps(meta).encode())
                    return {".id": ref, "status": "digest and stream verified" if verb == "verify" else "updated"}
                if item.get("protected"):
                    raise ValueError("Clear protection before removing this stream")
                file.unlink()
                file.with_suffix(".meta").unlink(missing_ok=True)
                storage._flush(MEDIA)
                return {".id": ref, "removed": True}
            name = item["name"]
            file = SAVED / (name + ".slot")
            if verb == "verify":
                return _verify_slot(file, item)
            if item["manifest"] == "unavailable" and verb != "remove":
                raise ValueError("The configuration slot manifest could not be authenticated")
            if verb == "copy-to":
                if args.keys() != {"destination"}:
                    raise ValueError("Choose a new destination slot")
                data = _slot_bytes(file)[0]
                prior = _slot_bytes(file, True)[0] if item["previous"] else b""
                return _new_slot(rows, args["destination"], {"comment": item["comment"]}, data,
                                 previous=prior, previous_date=item["previous-date"], generation=item["generation"])
            if item["status"] == "staged":
                raise ValueError("Cancel the staged change before editing this slot")
            if verb == "set":
                return _rewrite_slot(rows, item, args)
            if verb == "remove":
                if any(r["fallback-to"] == name for r in rows):
                    raise ValueError("Remove fallback references before deleting this slot")
                file.unlink()
                file.with_suffix(".previous").unlink(missing_ok=True)
                file.with_suffix(".meta").unlink(missing_ok=True)
                _verification_file(file).unlink(missing_ok=True)
                storage._flush(SAVED)
                return {".id": ref, "removed": True}
            if verb == "activate":
                return _activate_slot(rows, item)
            if verb in ("restore-config-from", "restore-previous"):
                if verb == "restore-previous" and not item["previous"]:
                    raise ValueError("This slot has no earlier generation")
                previous = verb == "restore-previous"
                contents = _slot_bytes(file, previous)[1]
                return {".id": ref, **_stage(contents, "slot/" + name, item["generation"] - int(previous))}
        if verb == "save-config-to":
            return _rewrite_slot(rows, item, {}, rotate=True)
        raise ValueError("Unsupported configuration slot operation")
