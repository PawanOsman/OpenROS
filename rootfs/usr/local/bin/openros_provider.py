# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Small common database for opt-in services with typed, private records."""
from contextlib import contextmanager, nullcontext
import copy
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys

import openros_storage as storage
import openros_workers as workers

EDIT = "add set remove enable disable"
LABEL = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,62}")
# Saved tables and their boot-scoped lock files. Tests point both at a private folder.
ETC = Path("/etc/openros")
RUN = Path("/run")
workers.begin()


def label(value):
    if not isinstance(value, str) or not LABEL.fullmatch(value):
        raise ValueError("Expected a simple name of up to 63 characters")
    return value


def title(value):
    """A name that is shown and compared, and is never part of a path or a command."""
    if not isinstance(value, str) or not 1 <= len(value) <= 128 or value != value.strip() or not value.isprintable():
        raise ValueError("Expected a name of up to 128 printable characters")
    return value


@contextmanager
def locked(name, wait=True):
    fd = os.open(RUN / ("openros-" + label(name) + ".lock"), os.O_CREAT | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        yield
    finally:
        os.close(fd)


def worker(script, service):
    """Launch a single serialized worker, passing ownership of the lock. openros_workers starts it again if it dies."""
    fd = os.open(RUN / ("openros-" + label(service) + "-worker.lock"),
                 os.O_CREAT | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        os.ftruncate(fd, 0)
        os.write(fd, service.encode() + b"\n")
        subprocess.Popen([sys.executable, "-B", str(Path(script).resolve()), "--worker"],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         env={"PATH": "/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", workers.VARIABLE: str(fd)},
                         pass_fds=(fd,), start_new_session=True)
    except OSError:
        os.ftruncate(fd, 0)
        raise
    finally:
        os.close(fd)


class Database:
    def __init__(self, name, schemas, defaults, singles, validate, *, secrets_map=None, initial=None, named=label, retired=None):
        self.name = label(name)
        # The properties by table that an earlier release had. A file may still hold them, and nothing uses them.
        self.retired = retired or {}
        # What the names of the entries may look like.
        self.named = named
        self.schemas, self.defaults, self.singles = schemas, defaults, singles
        self.validate = validate
        self.private = secrets_map or {}
        self.initial = initial or {}

    @property
    def path(self):
        return ETC / (self.name + ".json")

    def empty(self):
        tables = {}
        for key, default in self.defaults.items():
            rows = self.initial.get(key, [{}] if key in self.singles else [])
            tables[key] = [{".id": "*" + format(i+1, "X"), **default, **r} for i, r in enumerate(rows)]
        return {"schema": 1, "tables": tables}

    def validate_settings(self, data):
        from openros_sections import fields, _validate
        if (not isinstance(data, dict) or data.keys() != {"schema", "tables"} or data["schema"] != 1
                or not isinstance(data["tables"], dict) or data["tables"].keys() != self.defaults.keys()
                or len(json.dumps(data).encode()) > 2 << 20):
            raise ValueError("Invalid " + self.name + " settings")
        for path, rows in data["tables"].items():
            if not isinstance(rows, list) or len(rows) > 1024 or path in self.singles and len(rows) != 1:
                raise ValueError("Invalid table in " + self.name)
            schema = {"fields": fields(self.schemas[path][1])}
            seen, names = set(), set()
            for row in rows:
                if not isinstance(row, dict) or not isinstance(row.get(".id"), str) or not re.fullmatch(r"\*[0-9A-F]{1,8}", row[".id"]):
                    raise ValueError("Invalid record identifier")
                attrs = {k:v for k,v in row.items() if k != ".id" and k not in self.retired.get(path, ())}
                norm = _validate(schema, attrs, creating=True)
                if any(type(v) != type(attrs[k]) for k,v in norm.items()) or self.defaults[path].keys() - attrs.keys():
                    raise ValueError("Invalid or missing property in " + path)
                if row[".id"] in seen or "name" in row and row["name"] in names:
                    raise ValueError("Duplicate name or record ID")
                seen.add(row[".id"])
                if "name" in row:
                    names.add(self.named(row["name"]))
            if rows and path in self.singles and rows[0][".id"] != "*1":
                raise ValueError("Invalid settings identifier")
        self.validate(data["tables"])

    def load(self):
        try:
            data = json.loads(storage._read(self.path))
        except FileNotFoundError:
            data = self.empty()
        self.validate_settings(data)
        for path, keys in self.retired.items():
            for row in data["tables"][path]:
                for key in keys:
                    row.pop(key, None)
        return data["tables"]

    def public(self, path, row):
        return {k:v for k,v in row.items() if k not in self.private.get(path, ())}

    def read(self, path):
        with locked(self.name):
            return [self.public(path, row) for row in self.load()[path]]

    def change(self, path, verb, values, *, apply=None, prepare=None, linked=None, commit_lock=None):
        if path not in self.defaults or verb not in self.schemas[path][0].split():
            raise ValueError("Unsupported change")
        attrs = dict(values)
        ref = attrs.pop(".id", None)
        with locked(self.name), (locked(commit_lock) if commit_lock else nullcontext()):
            previous = self.load()
            tables = copy.deepcopy(previous)
            rows = tables[path]
            if path in self.singles:
                ref = ref or "*1"
            row = next((r for r in rows if r[".id"] == ref), None)
            if verb == "add":
                if ref is not None:
                    raise ValueError("Record IDs are assigned on creation")
                row = {".id": "*" + secrets.token_hex(4).upper(), **self.defaults[path]}
                rows.append(row)
            elif row is None:
                raise ValueError("No such entry")
            if verb in ("add", "set"):
                if not attrs and (verb == "set" or any(field.startswith("*") for field in self.schemas[path][1].split())):
                    raise ValueError("Specify at least one change")
                if prepare:
                    prepare(path, attrs)
                row.update(attrs)
            elif attrs:
                raise ValueError("Unexpected properties")
            elif verb == "remove":
                rows.remove(row)
            elif verb in ("disable", "enable"):
                row["disabled"] = verb == "disable"
            else:
                raise ValueError("Unsupported service action")
            if linked:
                linked(tables,previous,row)
            data = {"schema": 1, "tables": tables}
            self.validate_settings(data)
            if apply:
                apply(tables, previous)
            try:
                storage._write(self.path, (json.dumps(data, sort_keys=True) + "\n").encode())
            except OSError:
                if apply:
                    apply(self.load(), tables)
                raise
            return {".id": ref, "removed": True} if verb == "remove" else self.public(path, row)
