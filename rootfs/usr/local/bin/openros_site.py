# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Local account policy, independent web entry points and one-shot LAN wake."""
from pathlib import Path
import json
import re
import socket
import stat
import time

import openros_provider as provider
import openros_network as net
import openros_storage as storage

USER = "user/settings"
WEB = "ip/service/web-server"
WOL = "tool/wol"
ENDPOINTS = ("home-page", "webfig", "rest-api")
BASE_FLAGS = tuple(prefix + key for prefix in ("", "secure-") for key in ENDPOINTS)
ADDED = {"graphs": True, "secure-graphs": True, "scep": True, "crl": False, "acme-challenge": False}
FLAGS = (*BASE_FLAGS, *ADDED)
SCHEMAS = {
    USER: ("set", "#minimum-categories #minimum-length"),
    WEB: ("set", " ".join("?" + key for key in FLAGS)),
    WOL: ("set wake-on-lan", "interface mac-address !interface-selection !status !time"),
}
SINGLE = set(SCHEMAS)
HINTS = {
    WEB: "Independent HTTP and HTTPS controls. Graphs require authentication. CRL and ACME expose public downloads only when explicitly enabled. SCEP gates the servers of certificate/scep-server, at their paths and on a listener of their own. Keep console access.",
    USER: "Choose a minimum of 12–128 characters and up to four categories among lowercase, uppercase, digits and other characters. Passwords also have a 128-byte limit. Existing credentials are unchanged.",
    WOL: "Send one local wake frame to one unicast MAC. Omit interface only for an unambiguous neighbor. Delivery and power state are unknown.",
}
LAST = Path("/run/openros-last-wake.json")


def _validate(tables):
    net.number(tables[USER][0]["minimum-categories"], 0, 4)
    net.number(tables[USER][0].get("minimum-length",12), 12, 128)
    row = tables[WEB][0]
    for prefix in ("", "secure-"):
        if row[prefix + "webfig"] and not row[prefix + "rest-api"]:
            raise ValueError("Disable WebFig on that transport before disabling its REST API")


DB = provider.Database("site", SCHEMAS, {
    USER: {"minimum-categories": 0},
    WEB: dict.fromkeys(BASE_FLAGS, True),
}, SINGLE, _validate)
validate_settings = DB.validate_settings


def check_password(password):
    row = DB.load()[USER][0]
    if len(password)<row.get("minimum-length",12):
        raise ValueError("Password does not meet the configured minimum length")
    groups = (str.islower, str.isupper, str.isdecimal, lambda c: not c.isalnum())
    if sum(any(test(c) for c in password) for test in groups) < row["minimum-categories"]:
        raise ValueError("Password does not satisfy the minimum number of character categories")


def web_allowed(path, secure):
    row = {**ADDED, **DB.load()[WEB][0]}
    if path.startswith("/.well-known/acme-challenge/"):
        return row["acme-challenge"] and not secure
    if path.startswith("/crl/"):
        return row["crl"]
    if path == "/scep" or path.startswith("/scep/"):
        return row["scep"]
    prefix = "secure-" if secure else ""
    if path in ("/graphs", "/graphs/", "/api/graphs"):
        return row[prefix + "graphs"]
    if path.startswith(("/rest/tool/graphing/","/api/tool/graphing/")) and "-graphs" in path and not row[prefix + "graphs"]:
        return False
    endpoint = ("home-page" if path in ("/", "/index.html") else
                "rest-api" if path.startswith("/rest/") else "webfig")
    return row[prefix + endpoint]


def public_file(path):
    if path.startswith("/crl/"):
        from openros_crl import public_der
        hit = re.fullmatch(r"/crl/([a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63})\.crl", path)
        if not hit:
            raise ValueError("Unknown issuer")
        return public_der(hit[1]), "application/pkix-crl"
    folder = Path("/run/openros-acme")
    token = path.removeprefix("/.well-known/acme-challenge/")
    if not re.fullmatch(r"[A-Za-z0-9_-]{22,128}", token):
        raise ValueError("Unknown challenge")
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o022:
        raise ValueError("Unsafe ACME directory")
    item = folder / token
    info = item.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid or info.st_mode & 0o022
            or not 0 <= time.time() - info.st_mtime <= 3600):
        raise ValueError("Expired or invalid challenge")
    body = storage._read(item, 256).strip()
    if not re.fullmatch(token.encode() + rb"\.[A-Za-z0-9_-]{43}", body):
        raise ValueError("Invalid key authorization")
    return body, "application/octet-stream"


def read(path):
    if path == WOL:
        try:
            return [json.loads(storage._read(LAST, 1024))]
        except FileNotFoundError:
            return [{".id": "*1", "status": "idle"}]
    rows = DB.read(path)
    if path == USER:
        rows[0].setdefault("minimum-length",12)
    if path == WEB:
        rows[0] = {**ADDED, **rows[0]}
    return rows


def change(path, verb, attrs):
    if path == WEB and "scep" in attrs:
        import openros_scep as scep
        with provider.locked(scep.DB.name):
            old = read(WEB)[0]["scep"]
            result = DB.change(path, verb, attrs)
            try:
                if old and not attrs["scep"]:
                    scep._save([])
                    scep.STATUS.unlink(missing_ok=True)
                elif not old and attrs["scep"]:
                    scep._start(scep.DB.load())
            except Exception:
                # Keep a requested closure in force even if cleaning up fails.
                if not old:
                    DB.change(WEB,"set",{"scep":False})
                raise
            return result
    if path != WOL:
        return DB.change(path, verb, attrs)
    row = dict(attrs)
    if row.pop(".id", "*1") != "*1" or verb not in ("wake-on-lan", "set"):
        raise ValueError("Expected a single wake operation")
    if not row and verb == "wake-on-lan":
        previous = read(WOL)[0]
        row = {k: previous.get(k, "") for k in ("interface", "mac-address")}
        if previous.get("interface-selection") in ("neighbor","bridge"):
            row.pop("interface",None)
    if "mac-address" not in row or row.keys() - {"interface", "mac-address"}:
        raise ValueError("Specify a MAC address and optionally a local interface")
    if not re.fullmatch(r"(?i)(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", row["mac-address"]):
        raise ValueError("Expected a unicast Ethernet address")
    mac = bytes.fromhex(row["mac-address"].replace(":", ""))
    automatic = not row.get("interface")
    selection = "explicit"
    if automatic:
        selection = "neighbor"
        matches = {item["dev"] for item in json.loads(net.command("ip", "-j", "neigh", "show"))
                   if item.get("lladdr", "").lower() == row["mac-address"].lower() and item.get("dev")
                   and not {"FAILED", "INCOMPLETE"} & set(item.get("state", []))}
        if not matches:
            entries = json.loads(net.command("bridge","-j","fdb","show"))
            matches = {e["ifname"] if "ifname" in e else e["dev"] for e in entries
                       if (e.get("ifname") or e.get("dev")) and e.get("mac","").lower()==row["mac-address"].lower()
                       and e.get("master") and not e.get("dst") and not e.get("vlan") and e.get("state") not in ("permanent","static")
                       and not {"self","extern_learn","offload"} & set(e.get("flags",[]))}
            selection = "bridge"
        if len(matches) != 1:
            raise ValueError("Select an interface because this address has no unique neighbor entry")
        row["interface"] = matches.pop()
    dev = net.name(row["interface"])
    if not any(mac) or mac[0] & 1 or dev == "lo" or (Path("/sys/class/net") / dev / "type").read_text().strip() != "1":
        raise ValueError("Expected an Ethernet interface and unicast MAC")
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0842)) as sock:
        sock.settimeout(1)
        data = b"\xff" * 6 + mac * 16
        if sock.sendto(data, (dev, 0x0842, 0, 0, b"\xff" * 6)) != len(data):
            raise ValueError("Incomplete wake frame")
    result = {".id": "*1", **row, "status": "sent", "time": int(time.time()),
              "interface-selection": selection}
    storage._write(LAST, json.dumps(result).encode())
    return result
