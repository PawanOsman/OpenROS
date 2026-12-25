# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The files a WinBox client sees: private files, their directories and configuration backups in one list."""
from datetime import datetime
from pathlib import Path
import re

import openros_files as store
import openros_storage as storage
import openros_system_accounts as accounts

FLAT = "OpenROS keeps all backups in one directory"
TEXT, PACKAGE, BACKUP, SCRIPT, REPORT, DIRECTORY, KEY, SHELF = 0, 1, 2, 3, 4, 5, 6, 9
KINDS = {".backup": (BACKUP, "backup"), ".rsc": (SCRIPT, "script"), ".rif": (REPORT, "rif"), ".pub": (KEY, "ssh key")}


def kind(name):
    """(number of the file type, what the list says about it)."""
    suffix = Path(name).suffix
    return KINDS.get(suffix.lower(), (TEXT, suffix + " file" if suffix else "file"))


def private(name):
    """Files that tell more than the settings a reader may see: backups, reports and files with a private key."""
    return name.lower().endswith((".backup", ".rif", ".ovpn", ".conf", ".key", ".pem", ".p12", ".pfx"))


def _backup(name):
    return name.lower().endswith(".backup")


def tree():
    """The files with what each list says about them, a directory before the files in it."""
    result = store.tree()
    for item in storage.backup("print"):
        result.append({".id": store._id("file", item["name"]), "name": item["name"], "size": item["size"],
                       "type": "backup", "last-modified": datetime.fromtimestamp(item["modified"]).strftime("%Y-%m-%d %H:%M:%S")})
    for row in result:
        above, _, base = row["name"].rpartition("/")
        number, label = (DIRECTORY, "directory") if row["type"] == "directory" else kind(base)
        row.update({"type-number": number, "type": label, "family": 2 if number == DIRECTORY else 1, "base": base,
                    "directory": above, **({"container": store._id("file", above)} if above else {})})
    return sorted(result, key=lambda row: (row["name"].count("/"), row["directory"].lower(), row["base"].lower()))


def rows():
    return tree()


def container(row):
    """The number of the directory a file is in, for the older table."""
    from openros_winbox_objects import number
    return number(row["container"]) if "container" in row else None


def check(name):
    """Refuse a name before its contents travel."""
    name = store.sanitized(name)
    if _backup(name):
        if "/" in name:
            raise ValueError(FLAT)
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}", name[:-7]):
            raise ValueError("Use a simple name for the backup")
    elif store._report("/".join(store._path(name))):
        raise ValueError("The .rif suffix is reserved for support reports")


def limit(name):
    return storage.LIMIT + 128 if _backup(name) else store.MAX_UPLOAD


def load(name):
    if _backup(name):
        check(name)
        path = storage.RW / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("cannot open source file")
        return storage._read(path, limit(name))
    try:
        return store.load(name)
    except OSError:
        raise ValueError("cannot open source file") from None


def save(name, data):
    """An upload replaces a file of the same name."""
    name = store.sanitized(name)
    check(name)
    if not _backup(name):
        return store.save(name, data)
    if not data.startswith(storage.MAGIC):
        raise ValueError("This is not an OpenROS backup")
    storage._write(storage.RW / name, data)


def make(name):
    """A new directory, with the ones it is in."""
    if _backup(name):
        raise ValueError("A directory cannot have the suffix of a backup")
    return store.change("file", "add", {"name": name, "type": "directory"})


def change(verb, attrs, row):
    if verb == "add":
        # A window sends the directory it is open in and the name in there.
        if attrs.get("directory"):
            attrs = {**attrs, "name": attrs["directory"] + "/" + attrs.get("name", "")}
        attrs = {**attrs, "name": store.sanitized(attrs.get("name", ""))}
        check(attrs["name"])
        if _backup(attrs["name"]):
            raise ValueError("Make a backup with the Backup button")
        return store.change("file", "add", {key: attrs[key] for key in ("name", "contents") if key in attrs})
    name = row["name"]
    if verb == "remove":
        if not _backup(name):
            return store.change("file", "remove", {"name": name})
        check(name)
        (storage.RW / name).unlink()
        return None
    new = attrs.get("name", name)
    if new != name:
        new = store.sanitized(new)
        check(new)
        # Another suffix must not open a private file to users who may not download it.
        if private(name) and not accounts.trusted():
            raise ValueError("To rename this file your group needs the policy \"policy\"")
        if _backup(name) != _backup(new):
            raise ValueError("Keep the suffix of a backup")
        if _backup(name):
            if (storage.RW / new).exists():
                raise ValueError("File already exists")
            (storage.RW / name).rename(storage.RW / new)
        else:
            store.change("file", "set", {"name": name, "new-name": new})
    if "contents" in attrs:
        if _backup(new):
            raise ValueError("A backup cannot be edited")
        store.change("file", "set", {"name": new, "contents": attrs["contents"]})
    return None


def change_directory(verb, attrs, row):
    if verb == "add":
        return make("/".join(filter(None, (attrs.get("directory"), attrs.get("name", "")))))
    return change(verb, {key: value for key, value in attrs.items() if key != "contents"}, row)


# ---- backups on a paired router ----
AWAY, LINKS = "file/cloud-backup", "system/figman/connect"
NO_LINK = "Backups away from this router go to a paired one. Add an outgoing connection in System/Figman first"


def _execute(path, attrs):
    from openros_management import execute
    return execute(path, attrs, encrypted=True)


def _slots():
    return _execute(AWAY + "/print", {})[0]


def away():
    return [{**row, "date": datetime.fromtimestamp(int(row["date"])).strftime("%Y-%m-%d %H:%M:%S") if row.get("date") else ""}
            for row in _slots()]


def _slot(ident):
    from openros_winbox_objects import number
    row = next((row for row in _slots() if str(number(row[".id"])) == str(ident)), None)
    if row is None:
        raise ValueError("Select a backup")
    return row


def send_away(task):
    """Upload a backup file, or make one and upload it."""
    attrs = task.attrs
    link = next((row["name"] for row in _execute(LINKS + "/print", {})[0]
                 if row.get("connect-to") and str(row.get("disabled")).lower() != "true"), None)
    if link is None:
        raise ValueError(NO_LINK)
    password = attrs.get("password") or None
    replaced = next((row for row in _slots() if row["name"] == attrs["replace"]), None) if attrs.get("replace") else None
    if attrs.get("action") == "upload":
        stem = attrs.get("file", "").removesuffix(".backup")
        if not stem:
            raise ValueError("Choose a backup file")
    else:
        if password is None:
            raise ValueError("A backup for another router needs a password")
        stem = attrs.get("name") or (replaced or {}).get("name") or datetime.now().strftime("cloud-%Y%m%d-%H%M")
        task.answer = {"status": "making the backup"}
        storage.backup("save", stem, password)
    known = next((row for row in _slots() if row["name"] == stem), None)
    slot = known or _execute(AWAY + "/add", {"name": stem, "connection": link})[1]
    task.answer = {"status": "uploading"}
    try:
        _execute(AWAY + "/upload", {".id": slot[".id"], **({"secret-download-key": password} if password else {})})
    except BaseException:
        if known is None:
            _execute(AWAY + "/remove", {".id": slot[".id"]})
        raise
    if replaced and replaced[".id"] != slot[".id"]:
        _execute(AWAY + "/remove", {".id": replaced[".id"]})
        task.answer = {"status": "uploaded. The other router keeps its copy of the replaced backup"}
    else:
        task.answer = {"status": "uploaded"}


def fetch_back(task):
    """Download a backup. True when it is also staged, so that a restart loads it."""
    attrs, slot = task.attrs, _slot(task.attrs.get("id"))
    apply, password = attrs.get("action") == "download-and-apply", attrs.get("password") or None
    target = attrs.get("file", "")
    if target:
        target = target.removesuffix(".backup") + ".backup"
        check(target)
        if (storage.RW / target).exists():
            raise ValueError("File already exists")
    if apply and not storage.status()["persistent"]:
        raise ValueError("A restore needs a data disk. Without one the restart would undo it")
    task.answer = {"status": "downloading"}
    _execute(AWAY + "/download", {".id": slot[".id"], **({"secret-download-key": password} if password else {})})
    name = _slot(attrs.get("id"))["download-name"]
    if target:
        (storage.RW / name).rename(storage.RW / target)
        name = target
    if apply:
        storage.backup("load", name, password)
    task.answer = {"status": "restarting" if apply else "saved as " + name}
    return apply


def drop_away(task):
    _execute(AWAY + "/remove", {".id": _slot(task.attrs.get("id"))[".id"]})
    task.answer = {"status": "removed from this list. The other router keeps its copy"}
