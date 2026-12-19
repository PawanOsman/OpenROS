# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Portable, non-secret command exports for the supported RouterOS CLI subset."""
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys

import openros_firewall
from openros_network import atomic, load, STATE, KINDS


def path_for(name):
    stem = name.removeprefix("/rw/").removesuffix(".rsc")
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}", stem):
        raise ValueError("use a simple .rsc filename under /rw")
    return Path("/rw") / (stem + ".rsc")


def line(menu, **data):
    fields = ["/" + menu]
    for key, value in data.items():
        if value is None or key in (".id", "numbers", "private-key", "psk", "password",
                                    "preshared-key", "passphrase", "secret", "script", "on-event",
                                    "on-alert", "lease-script", "on-up", "on-down"):
            continue
        if isinstance(value, bool):
            value = "yes" if value else "no"
        if "\n" in str(value) or "\r" in str(value):
            raise ValueError("cannot export a multiline property")
        val = str(value)
        if not re.fullmatch(r"[a-zA-Z0-9+./_:=,-]+", val):
            val = '"' + val.replace("\\", "\\\\").replace('"', '\\"') + '"'
        fields.append(key + "=" + val)
    return " ".join(fields)


def export_lines():
    c = load()
    yield "# OpenROS configuration. Private keys and account credentials are excluded."
    cfg = STATE.with_name("config.json")
    if cfg.exists():
        identity = json.loads(cfg.read_text()).get("identity")
        if identity:
            yield line("system identity set", name=identity)
    for d in c["links"].values():
        opts = d.copy()
        kind = opts.pop("kind")
        if "link" in opts:
            opts["interface"] = opts.pop("link")
        if kind == "vxlan" and "local" in opts:
            opts["local-address"] = opts.pop("local")
        yield line("interface " + kind + " add", **opts)
    for dev, opts in c["settings"].items():
        yield line("interface set", name=dev, **opts)
    for dev, bridge in c["ports"].items():
        yield line("interface bridge port add", interface=dev, bridge=bridge)
    from openros_sections import _load
    tables = _load()["tables"]
    for path in EXPORTED_SECTIONS:
        for row in tables.get(path, []):
            yield line(path.replace("/", " ") + " add", **row)
    for dev, addr in c["addresses"]:
        family = "ipv6" if ipaddress.ip_interface(addr).version == 6 else "ip"
        yield line(family + " address add", interface=dev, address=addr)
    for r in c["routes"]:
        family = "ipv6" if ":" in r["dst-address"] else "ip"
        yield line(family + " route add", **r)
    for p in c["peers"].values():
        yield line("interface wireguard peers add", **p)
    for n, span in c["pools"].items():
        yield line("ip pool add", name=n, ranges=span.replace(",", "-"))
    for table, sub in (("dhcp-options", "option"), ("dhcp-option-sets", "option sets")):
        for opts in c.get(table, {}).values():
            yield line("ip dhcp-server " + sub + " add", **opts)
    for opts in c["networks"].values():
        yield line("ip dhcp-server network add", **opts)
    for opts in c["servers"].values():
        yield line("ip dhcp-server add", **opts)
    for opts in c["leases"].values():
        yield line("ip dhcp-server lease add", **opts)
    for table, sub in (("dhcp-matchers", "matcher"), ("dhcp-alerts", "alert")):
        for opts in c.get(table, {}).values():
            # Named scripts are deliberately excluded from network-only exports.
            yield line("ip dhcp-server " + sub + " add", **{k: v for k, v in opts.items() if k != "on-alert"})
    from openros_dhcp_client import configured
    for option in c.get("dhcp-client-options", {}).values():
        yield line("ip dhcp-client option add", **option)
    for client in configured(c):
        yield line("ip dhcp-client add", **client)
    for dev in c.get("dhcp-client-removed", []):
        yield line("ip dhcp-client remove", interface=dev)
    if c.get("dhcp-config"):
        yield line("ip dhcp-server config set", **c["dhcp-config"])
    if c["dns"]:
        dns = c["dns"].copy()
        if "servers" in dns:
            dns["servers"] = ",".join(dns["servers"])
        yield line("ip dns set", **dns)
    for record in c.get("dns-static", {}).values():
        yield line("ip dns static add", **record)
    for q in c["queues"].values():
        yield line("queue simple add", **q)
    fw = openros_firewall._load()
    for item in fw.get("address-list", []):
        yield line("ip firewall address-list add", **item)
    for r in fw["rules"]:
        kind = "nat" if r["chain"] in openros_firewall.NAT else "filter"
        yield line("ip firewall " + kind + " add", **r)


EXPORTED_SECTIONS = ("interface/list", "interface/list/member", "interface/vxlan/vteps",
                     "interface/bridge/vlan", "interface/bridge/settings", "routing/table",
                     "routing/rule", "ip/arp", "ipv6/neighbor")
ALLOWED = {
    "system identity set", "interface set", "interface bridge port add",
    "interface wireguard peers add", "ip address add", "ipv6 address add",
    "ip route add", "ipv6 route add", "ip pool add", "ip dhcp-server add",
    "ip dhcp-server network add", "ip dhcp-server lease add", "ip dhcp-client add", "ip dhcp-client disable",
    "ip dhcp-server option add", "ip dhcp-server option sets add", "ip dhcp-server matcher add",
    "ip dhcp-server alert add", "ip dhcp-client option add", "ip dhcp-client remove", "ip dns static add",
    "ip dhcp-server config set",
    "ip dns set", "queue simple add", "ip firewall nat add", "ip firewall filter add",
    "ip firewall address-list add",
} | {"interface " + kind + " add" for kind in KINDS} | {path.replace("/", " ") + " add" for path in EXPORTED_SECTIONS}


def parse(text):
    """Reject arbitrary scripts and unknown menus before applying any line."""
    scope = []
    for n, raw in enumerate(text.splitlines(), 1):
        raw = raw.strip()
        if not raw or raw.startswith("#"):
            continue
        words = shlex.split(raw)
        if not words:
            continue
        if raw.startswith("/"):
            words = words[0].strip("/").split("/") + words[1:]
            if any(command.startswith(" ".join(words) + " ") for command in ALLOWED):
                scope = words
                continue
            scope = []
        words = scope + words
        count = next((i for i, word in enumerate(words) if "=" in word), len(words))
        if (" ".join(words[:count]) not in ALLOWED or count == len(words)
                or any(not re.match(r"^[a-zA-Z][a-zA-Z0-9_-]*=", field) for field in words[count:])):
            raise ValueError(f"line {n}: unsupported configuration statement")
        yield n, words


def _legacy_source(path):
    """Read one admin-owned /rw export using the same descriptor throughout."""
    limit = 1024 * 1024
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_size > limit or info.st_uid != os.geteuid()
                or info.st_mode & 0o022 or info.st_nlink != 1):
            raise ValueError("expected a protected administrator .rsc file of at most 1 MiB")
        data = stream.read(limit + 1)
        if len(data) != info.st_size:
            raise ValueError("file changed during import")
    return data.decode("utf-8-sig")


def _import(args):
    from openros_scripts import evaluate, file_job, import_options
    name, controls = import_options(args)
    if not name.startswith("/rw/"):
        from openros_files import read
        private = name if name.lower().endswith(".rsc") else name + ".rsc"
        if any(row["name"] == private and row["type"] == "text" for row in read("file")):
            try:
                legacy = path_for(name)
            except ValueError:
                legacy = None
            if legacy is not None and (legacy.is_symlink() or legacy.exists()):
                raise ValueError("ambiguous import, select /rw/name.rsc or system script run-file")
            evaluate(file_job(private, controls))
            return
    path = path_for(name)
    source = _legacy_source(path)
    # A literal network export may contain script punctuation in a quoted
    # comment. Recognize complete declarative input before considering code.
    try:
        statements = list(parse(source))
    except ValueError:
        if not re.search(r"(?m)^[ \t]*(?:[:{$\[]|/(?:system[ /](?:script|scheduler)|import|file)\b)|\[find\b", source):
            raise
        evaluate(file_job(path.name, controls, source))
        return
    if controls["permissions"] is not None:
        # A requested lower policy must never fall through to privileged
        # declarative replay. Select a private file for policy-bound scripts.
        raise ValueError("use a private script for policy-restricted declarative commands")
    dry = controls["dry"]
    statements = [(n, words) for n, words in statements if n >= controls["start"]]
    if controls["start"] > 1 and not statements:
        raise ValueError("from-line is past the last configuration statement")
    for index, (n, words) in enumerate(statements):
        if controls["verbose"] == "yes" or (controls["verbose"] == "progress" and index % 25 == 0):
            print(f"#line {n}")
        if dry:
            continue
        cp = subprocess.run(["/usr/local/bin/openros", *words], capture_output=True, text=True)
        if cp.returncode:
            raise ValueError(f"line {n}: {cp.stderr.strip()}. Earlier changes remain applied.")
    print("syntax checked" if dry else "imported", len(statements), "statements")


def dispatch(args):
    fields = [arg for arg in args[1:] if arg not in ("--json", "terse")]
    if args[0] == "import":
        return _import(fields)
    if args[0] != "export" or len(fields) > 1:
        raise ValueError("expected export and an optional filename")
    text = "\n".join(export_lines()) + "\n"
    if fields:
        path = path_for(fields[0].removeprefix("file-name=").removeprefix("file="))
        atomic(path, text)
        print(f"exported to {path}")
    else:
        sys.stdout.write(text)
