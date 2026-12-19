# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Menu visibility and Linux console preferences. Visibility never grants access."""
import os
import re
import subprocess
from pathlib import Path

import openros_provider as provider
import openros_storage as storage

SKIN, SCREEN = "user/skin", "system/console/screen"
SCHEMAS = {
    SKIN: (provider.EDIT, "*name hidden-menus client ?compact ?disabled comment !active !hidden-count !visible-count"),
    SCREEN: ("set", "#line-count #blank-interval ?fit-terminal !pagination !virtual-console !blank-status !applied-blank-interval"),
}
SINGLE = {SCREEN}
DEFAULTS = {
    SKIN: {"hidden-menus": "", "compact": False, "disabled": True, "comment": ""},
    SCREEN: {"line-count": 0, "blank-interval": 0},
}
HINTS = {
    SKIN: "Choose a default skin for all clients and optional overrides for WebFig or WinBox. Comma-separated paths or subtree masks like ip/dhcp-server/* hide menu entries. "
          "Recovery menus remain visible. Reload WebFig or reconnect WinBox. Permissions are unchanged.",
    SCREEN: "Local print pagination (8–1000, zero for continuous output). Fit Terminal uses terminal height minus two "
            "rows and honors any configured cap. Virtual console blanking uses minutes (0–60).",
}
PROTECTED = {SKIN, "system/sections", "system/package", "terminal", "tool/telnet", "user", "user/group"}
APPLIED = Path("/run/openros-blank-interval")


def _hidden(item):
    from openros_sections import registry
    entries = registry()
    paths = item["hidden-menus"].split(",") if item["hidden-menus"] else []
    hidden = set()
    if len(paths) > 128 or len(set(paths)) != len(paths):
        raise ValueError("Choose up to 128 distinct menu selectors")
    for p in paths:
        if p.endswith("/*"):
            if not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*/\*", p):
                raise ValueError("Choose a menu subtree such as ip/dhcp-server/*")
            matched = {key for key in entries if key.startswith(p[:-1])} - PROTECTED
            if not matched:
                raise ValueError("Menu mask selects no hideable entries")
            hidden.update(matched)
        elif p in PROTECTED or p not in entries:
            raise ValueError("Use non-protected menu paths without leading slashes")
        else:
            hidden.add(p)
    return hidden


def _validate(tables):
    selected = set()
    for item in tables[SKIN]:
        client = item.get("client","all")
        if client not in ("all","webfig","winbox"):
            raise ValueError("Choose all, webfig or winbox")
        if not item["disabled"]:
            if client in selected:
                raise ValueError("Disable the current skin for this client first")
            selected.add(client)
        _hidden(item)
    cfg = tables[SCREEN][0]
    if cfg["line-count"] and not 8 <= cfg["line-count"] <= 1000:
        raise ValueError("Line count must be zero or 8–1000")
    if not 0 <= cfg["blank-interval"] <= 60:
        raise ValueError("Blank interval must be 0–60 minutes")


DB = provider.Database("presentation", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def read(path):
    from openros_sections import registry
    rows = DB.read(path)
    if path == SKIN:
        for row in rows:
            row.setdefault("client","all")
            count = len(_hidden(row))
            row.update({"active": not row["disabled"], "hidden-count": count, "visible-count": len(registry())-count})
        return rows
    cfg = rows[0]
    console = Path("/sys/class/tty/tty0").exists()
    try:
        applied = int(storage._read(APPLIED, 8))
    except (ValueError, OSError):
        applied = None
    return [{**cfg, "fit-terminal": cfg.get("fit-terminal", False), "virtual-console": console,
             "pagination": "automatic" if cfg.get("fit-terminal") else "fixed" if cfg["line-count"] else "continuous",
             "blank-status": "unavailable" if not console else "applied" if applied == cfg["blank-interval"] else
                             "system default" if applied is None else "pending",
             "applied-blank-interval": applied if applied is not None else ""}]


def revision():
    try:
        s = DB.path.stat()
        return s.st_ino, s.st_mtime_ns
    except OSError:
        return None


def preferences(client="all"):
    try:
        active = {r.get("client","all"):r for r in DB.load()[SKIN] if not r["disabled"]}
        row = active.get(client,active.get("all"))
        if row:
            return _hidden(row), row["compact"]
    except (ValueError, OSError):
        pass
    return set(), False


def page_size():
    try:
        cfg = DB.load()[SCREEN][0]
        if cfg.get("fit-terminal"):
            try:
                available = os.get_terminal_size(1).lines - 2
                if available > 0:
                    return max(1,min(cfg["line-count"] or 1000, available))
            except OSError:
                pass
        return cfg["line-count"]
    except (ValueError, OSError):
        return 0


def _blank(minutes):
    if not Path("/sys/class/tty/tty0").exists():
        raise ValueError("Screen blanking requires a Linux virtual console")
    try:
        fd = os.open("/dev/tty1", os.O_RDWR | os.O_NOCTTY | os.O_NOFOLLOW)
        try:
            subprocess.run(["setterm", "--blank", str(minutes)], stdin=fd, stdout=fd,
                           stderr=subprocess.DEVNULL, env={"TERM": "linux", "PATH": "/usr/bin:/bin"},
                           timeout=3, check=True)
        finally:
            os.close(fd)
        try:
            storage._write(APPLIED, str(minutes).encode())
        except OSError:
            APPLIED.unlink(missing_ok=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("Linux virtual console rejected the blank interval") from exc


def _apply(tables, previous):
    interval = tables[SCREEN][0]["blank-interval"]
    if interval != previous[SCREEN][0]["blank-interval"]:
        _blank(interval)


def boot():
    interval = DB.load()[SCREEN][0]["blank-interval"]
    if interval and Path("/sys/class/tty/tty0").exists():
        _blank(interval)


def change(path, verb, attrs):
    return DB.change(path, verb, attrs, apply=_apply)
