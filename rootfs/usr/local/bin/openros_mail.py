# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Authenticated TLS submissions to a configured administrative mailbox."""
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import smtplib
import socket
import ssl
import subprocess
import sys
import time

import openros_provider as provider
import openros_storage as storage

MAIL = "tool/e-mail"
SINGLE = {MAIL}
SECRET_FIELDS = {MAIL: {"password"}}
SCHEMAS = {MAIL: ("set send-email",
                  "?enabled server #port tls from to user password ?notify-netwatch ?notify-cooling subject ~body "
                  "certificate-verification ca-certificate vrf !password-set !last-status !last-address "
                  "!last-attempt !accepted !failed !suppressed")}
HINTS = {MAIL: "One authenticated SMTP account and one administrator address. Use tls=yes on 465 "
               "or start-tls on 587 or 25. A valid server certificate is mandatory. "
               "Use verification yes with a local issuing CA and signed CRL, or yes without crl for normal TLS. "
               "VRF applies to the SMTP connection. DNS uses the router resolver. "
               "Send a status check or a plain-text notice. Netwatch and cooling notifications are opt-in. "
               "Limit one attempt per minute and ten per hour including failures."}
DEFAULTS = {MAIL: {"enabled": False, "server": "", "port": 465, "tls": "yes", "from": "", "to": "",
                   "user": "", "password": "", "notify-netwatch": False}}
STATE = Path("/run/openros-mail.json")
OUTCOMES = {0: "accepted by SMTP server", 1: "delivery failed", 2: "TLS verification failed",
            3: "authentication rejected", 4: "STARTTLS required", 5: "recipient refused",
            6: "sender refused", 7: "message refused", 8: "VRF unavailable"}


def _hostname(value):
    if len(value) > 253 or "%" in value:
        raise ValueError("Use an SMTP host name or IP")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        parts = value.split(".")
        if (len(parts) < 2 or parts[-1].isdigit()
                or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", p) for p in parts)):
            raise ValueError("Expected a fully qualified DNS name")
        return
    if address.is_multicast or address.is_unspecified or address == ipaddress.IPv4Address("255.255.255.255"):
        raise ValueError("Use a unicast SMTP destination")


def _mailbox(value):
    local, _, domain = value.partition("@")
    if (len(value) > 254 or not re.fullmatch(r"[A-Za-z0-9_+-][A-Za-z0-9_+.-]{0,63}", local)
            or local.endswith(".") or ".." in local or not re.fullmatch(r"[A-Za-z0-9.-]+", domain)):
        raise ValueError("Use one plain email address without a display name")
    _hostname(domain)


def _validate(tables):
    cfg = tables[MAIL][0]
    if {"subject","body"} & cfg.keys():
        raise ValueError("Subject and body are only accepted by Send Email")
    mode = cfg.get("certificate-verification", "yes without crl")
    if mode not in ("yes", "yes without crl"):
        raise ValueError("SMTP requires certificate verification")
    if cfg.get("ca-certificate"):
        from openros_crl import _name
        _name(cfg["ca-certificate"])
    elif mode == "yes":
        raise ValueError("Select the local issuing CA for CRL verification")
    if cfg.get("vrf", "main") != "main":
        from openros_network import name
        name(cfg["vrf"])
    if cfg["tls"] == "yes":
        ports = (465,)
    elif cfg["tls"] in ("start-tls", "start tls"):
        ports = (25, 587)
    else:
        raise ValueError("Select implicit TLS or mandatory STARTTLS")
    if cfg["port"] not in ports:
        raise ValueError("Use TCP 465 for implicit TLS or 25/587 for mandatory STARTTLS")
    if cfg["server"]:
        _hostname(cfg["server"])
    for key in ("from", "to"):
        if cfg[key]:
            _mailbox(cfg[key])
    if cfg["user"] and not re.fullmatch(r"[!-~]{1,128}", cfg["user"]):
        raise ValueError("Use a printable ASCII SMTP user without spaces")
    if cfg["password"] and not re.fullmatch(r"[ -~]{1,512}", cfg["password"]):
        raise ValueError("Use a printable ASCII SMTP password or app password")
    if (cfg["enabled"] or cfg["password"]) and not all(cfg[k] for k in ("user", "server", "password")):
        raise ValueError("Configure the SMTP endpoint and credentials together")
    if cfg["enabled"] and not (cfg["from"] and cfg["to"]):
        raise ValueError("Set the sender and fixed administrative recipient")


DB = provider.Database("mail", SCHEMAS, DEFAULTS, SINGLE, _validate, secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def _state():
    try:
        return json.loads(storage._read(STATE, 32768))
    except FileNotFoundError:
        return {"attempts": [], "accepted": 0, "failed": 0, "suppressed": 0}


def _save(state):
    storage._write(STATE, json.dumps(state).encode())


def _revision():
    st = DB.path.stat()
    return [st.st_ino, st.st_mtime_ns]


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _start(tables):
    cfg = tables[MAIL][0]
    if cfg["enabled"] and cfg["notify-netwatch"]:
        provider.worker(__file__, "mail")


def boot():
    with provider.locked("mail"):
        _start(DB.load())


def read(path):
    if path != MAIL:
        raise ValueError("Unknown mail section")
    with provider.locked("mail"):
        cfg, state = DB.load()[MAIL][0], _state()
    status = state.get("last-status", "idle")
    if "busy" in state and time.monotonic() - state["busy"] > 30:
        status = "delivery unconfirmed"
    return [{"vrf": "main", "certificate-verification": "yes without crl",
             **DB.public(path, cfg), "password-set": bool(cfg["password"]), "last-status": status,
             "last-address": state.get("last-address", ""), "last-attempt": state.get("last-attempt", ""),
             **{key: state[key] for key in ("accepted", "failed", "suppressed")}}]


def _enqueue(event):
    # Only the short-lived private queue contains the pending notice.
    now = time.monotonic()
    state = _state()
    recent = [t for t in state["attempts"] if now - t < 3600]
    if (state.get("pending") and now - state["pending"]["at"] < 30 or len(recent) >= 10
            or recent and now - recent[-1] < 60 or "busy" in state and now - state["busy"] < 30):
        state["suppressed"] += 1
        _save(state)
        return False
    provider.worker(__file__, "mail")
    state["pending"] = {"event": event, "at": now, "revision": _revision()}
    state["last-status"] = "queued"
    _save(state)
    return True


def netwatch(host, status):
    """Best effort. Never block monitoring on mail service work or delivery."""
    if status not in ("up", "down", "error") or not DB.path.is_file():
        return
    try:
        with provider.locked("mail", wait=False):
            cfg = DB.load()[MAIL][0]
            if cfg["enabled"] and cfg["notify-netwatch"]:
                _hostname(host)
                _enqueue({"host": host, "status": status})
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return


def cooling(level):
    if level not in ("critical","fan alarm","normal") or not DB.path.exists():
        return
    try:
        with provider.locked("mail",wait=False):
            cfg = DB.load()[MAIL][0]
            if cfg["enabled"] and cfg.get("notify-cooling"):
                _enqueue({"cooling":level})
    except (OSError,ValueError,KeyError,subprocess.SubprocessError):
        pass


def _notice(subject,body):
    if not subject.strip() or len(subject.encode())>160 or not subject.isprintable():
        raise ValueError("Enter a one-line subject of up to 160 bytes")
    if not body.strip() or len(body.encode())>2048 or any(not c.isprintable() and c not in "\r\n\t" for c in body):
        raise ValueError("Use plain text up to 2048 bytes")
    return {"subject":subject,"body":body}


def change(path, verb, attrs):
    if path != MAIL:
        raise ValueError("Unknown mail section")
    if verb == "send-email":
        if attrs.keys() - {".id","subject","body"} or attrs.get(".id", "*1") != "*1":
            raise ValueError("Use the configured administrative recipient")
        notice = _notice(attrs.get("subject","OpenROS notification"),attrs.get("body","")) if {"subject","body"} & attrs.keys() else {}
        with provider.locked("mail"):
            if not DB.load()[MAIL][0]["enabled"]:
                raise ValueError("Enable mail first")
            if not _enqueue(notice):
                raise ValueError("Delivery pending or hourly/minute limit reached")
        return {".id": "*1", "last-status": "queued"}
    if verb != "set":
        raise ValueError("Unsupported mail operation")

    def apply(tables, previous):
        old, new = previous[MAIL][0], tables[MAIL][0]
        if old["password"] and "password" not in attrs and any(
                old.get(k) != new.get(k) for k in ("server", "port", "user", "tls", "from", "to",
                                                     "ca-certificate", "certificate-verification", "vrf")):
            raise ValueError("Re-enter or clear the SMTP password when changing the endpoint or addresses")
        state = _state()
        if "busy" in state and time.monotonic() - state["busy"] < 30:
            raise ValueError("Wait for the current delivery attempt to finish")
        _start(tables)

    return DB.change(path, verb, attrs, apply=apply)


def _vrf(cfg):
    vrf = cfg.get("vrf", "main")
    if vrf == "main":
        return
    import openros_network as net
    managed = net.load()["links"].get(net.name(vrf), {})
    if managed.get("kind") != "vrf" or managed.get("disabled"):
        raise ValueError("Select an active managed VRF")
    live = json.loads(net.command("ip", "-j", "-d", "link", "show", "dev", vrf))
    info = live[0].get("linkinfo", {}) if len(live) == 1 else {}
    if (info.get("info_kind") != "vrf" or "UP" not in live[0].get("flags", ())
            or str(info.get("info_data", {}).get("table")) != str(managed.get("table"))):
        raise ValueError("The SMTP VRF changed")


class _Submission(smtplib.SMTP):
    def __init__(self, cfg, context, **args):
        self.vrf = cfg.get("vrf", "main")
        self.implicit = context if cfg["tls"] == "yes" else None
        super().__init__(**args)

    def _get_socket(self, host, port, timeout):
        for family, kind, proto, _, endpoint in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
            sock = socket.socket(family, kind, proto)
            try:
                sock.settimeout(timeout)
                if self.vrf != "main":
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.vrf.encode() + b"\0")
                sock.connect(endpoint)
            except OSError:
                sock.close()
                continue
            return self.implicit.wrap_socket(sock, server_hostname=host) if self.implicit else sock
        raise OSError("No SMTP endpoint reachable through the selected routing table")


def _deliver(cfg, event, bundle):
    _validate({MAIL: [cfg]})
    if not cfg["enabled"]:
        return 1
    message = EmailMessage()
    message["From"] = cfg["from"]
    message["To"] = cfg["to"]
    message["Date"] = format_datetime(datetime.now(timezone.utc))
    message["Message-ID"] = make_msgid(domain=cfg["from"].partition("@")[2])
    if "subject" in event:
        notice = _notice(event["subject"],event["body"])
        message["Subject"] = notice["subject"]
        message.set_content(notice["body"])
    elif "cooling" in event:
        if event["cooling"] not in ("normal","critical","fan alarm"):
            return 1
        message["Subject"] = "OpenROS cooling "+event["cooling"]
        message.set_content("The router cooling monitor reported "+event["cooling"]+" at "+_now()+".")
    elif event:
        status = event["status"]
        if status not in ("up", "down", "error"):
            return 1
        address = event["host"]
        _hostname(address)
        message["Subject"] = "OpenROS Netwatch " + status
        message.set_content(f"Netwatch changed the status of {address} to {status} at {_now()}.")
    else:
        message["Subject"] = "OpenROS mail delivery check"
        message.set_content(f"An administrator requested an OpenROS delivery check at {_now()}.")
    if bundle:
        # OpenSSL loads CRLs from cafile. Use an anonymous fd to avoid a named temporary file.
        with os.fdopen(os.memfd_create("openros-smtp-ca"), "wb") as pem:
            pem.write(bundle.encode("ascii"))
            pem.flush()
            context = ssl.create_default_context(cafile="/proc/self/fd/" + str(pem.fileno()))
        if cfg.get("certificate-verification") == "yes":
            context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    elif cfg.get("ca-certificate") or cfg.get("certificate-verification") == "yes":
        return 2
    else:
        context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    # No initial cleartext AUTH and no fallback when STARTTLS is unavailable.
    args = {"host": cfg["server"], "port": cfg["port"], "timeout": 5, "local_hostname": "[127.0.0.1]"}
    client = None
    try:
        client = _Submission(cfg, context, **args)
        if cfg["tls"] != "yes":
            if client.ehlo()[0] != 250 or not client.has_extn("starttls"):
                return 4
            client.starttls(context=context)
        if client.ehlo()[0] != 250:
            return 1
        client.login(cfg["user"], cfg["password"])
        refused = client.send_message(message, from_addr=cfg["from"], to_addrs=[cfg["to"]])
        return 5 if refused else 0
    except ssl.SSLError:
        return 2
    except smtplib.SMTPAuthenticationError:
        return 3
    except smtplib.SMTPRecipientsRefused:
        return 5
    except smtplib.SMTPSenderRefused:
        return 6
    except smtplib.SMTPDataError:
        return 7
    except (OSError, ValueError, smtplib.SMTPException):
        return 1
    finally:
        if client is not None:
            client.close()


def _dispatch(cfg, event):
    # An isolated subprocess bounds DNS, TLS and SMTP time together. No
    # secrets in process arguments, environment variables or diagnostics.
    try:
        from openros_crl import builtin, client_bundle
        try:
            _vrf(cfg)
        except (OSError, ValueError, subprocess.SubprocessError):
            return 8
        bundle = ""
        if cfg.get("ca-certificate"):
            try:
                bundle = client_bundle(cfg["ca-certificate"], cfg.get("certificate-verification") == "yes")
            except (OSError, ValueError):
                return 2
        elif not builtin("email"):
            return 2
        user = pwd.getpwnam("nobody")
        if not user.pw_uid or not user.pw_gid:
            return 1
        proc = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), "--deliver"],
                              input=json.dumps([cfg, event, bundle]).encode(), timeout=20, cwd="/",
                              env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              user=user.pw_uid, group=user.pw_gid, extra_groups=(), umask=0o077)
        return proc.returncode
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return 1


def _work():
    with provider.locked("mail"):
        state = _state()
        pending = state.pop("pending", None)
        if not pending:
            return
        cfg = DB.load()[MAIL][0]
        now = time.monotonic()
        if (not cfg["enabled"] or pending["revision"] != _revision() or now - pending["at"] >= 30
                or "host" in pending["event"] and not cfg["notify-netwatch"]
                or "cooling" in pending["event"] and not cfg.get("notify-cooling")):
            state["last-status"] = "cancelled"
            _save(state)
            return
        state["attempts"] = [t for t in state["attempts"] if now - t < 3600] + [now]
        state.update({"busy": now, "last-address": cfg["server"], "last-attempt": _now(), "last-status": "sending"})
        _save(state)
    code = _dispatch(cfg, pending["event"])
    with provider.locked("mail"):
        state = _state()
        state.pop("busy", None)
        state["last-status"] = OUTCOMES.get(code, "delivery failed")
        state["failed" if code else "accepted"] += 1
        _save(state)


if __name__ == "__main__":
    if sys.argv[1:] == ["--deliver"]:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        config, notice, bundle = json.loads(sys.stdin.buffer.read(256 << 10))
        raise SystemExit(_deliver(config, notice, bundle))
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit("Expected --worker")
    while True:
        try:
            _work()
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            pass
        time.sleep(1)
