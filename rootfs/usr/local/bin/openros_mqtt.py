# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Opt-in MQTT broker connections, inert subscription data and one-shot publishing."""
from __future__ import annotations

import collections
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import secrets
import ssl
import subprocess
import sys
import time

import openros_packages as packages
import openros_provider as provider
from openros_network import atomic, number

BASE = "iot/mqtt"
BROKER, SUB = BASE + "/brokers", BASE + "/subscriptions"
DATA = SUB + "/data"
RUN = Path("/run/openros-mqtt")
INBOX = RUN / "inbox.json"
CERTS = Path("/etc/openros/certs")
SINGLE = set()
SECRET_FIELDS = {BROKER: {"password"}}
ACTION_FIELDS = {"broker", "topic", "message", "qos", "retain"}
SCHEMAS = {
    BROKER: ("add set remove connect disconnect publish",
             "*name *address #port ?ssl username password client-id certificate ca-certificate "
             "?auto-connect #keep-alive will-topic ~will-message #will-message-qos ?retain-will-message #parallel-script-limit "
             "comment !status !connected !subscriptions broker topic ~message #qos ?retain"),
    SUB: (provider.EDIT, "*broker *topic #qos ~on-message ?disabled comment !status !granted-qos"),
    DATA: ("clear", "!time !broker !topic !data !qos !retain !encoding !truncated"),
}
HINTS = {
    BROKER: "MQTT 3.1.1. TLS verifies the broker name. Credentials require TLS. "
            "Keep-alive is 10 to 3600 seconds, or 0 to send none. Connect manually or enable auto-connect. Publish sends one message in a separate clean session.",
    SUB: "Use a broker name and a topic filter. A plus sign matches one level. A final # matches the rest. "
         "Responses are stored as data only. On Message names a saved script or holds its source. It gets the "
         "local variables msgTopic and msgData and never sees a message as code. "
         "Up to parallel-script-limit scripts of one broker run at once, 3 or 4.",
    DATA: "The most recent 128 messages are kept in memory-backed storage. Each payload preview is limited to "
          "512 bytes. Binary data is displayed in hex. Clear empties this history.",
}
DEFAULTS = {
    BROKER: {"port": 8883, "ssl": True, "auto-connect": False, "keep-alive": 60, "username": "",
             "password": "", "certificate": "", "ca-certificate": "", "client-id": "",
             "will-topic": "", "will-message": "", "will-message-qos": 0, "retain-will-message": False, "parallel-script-limit": 3},
    SUB: {"qos": 0, "on-message": "", "disabled": False},
}


def _topic(text, *, subscription=False):
    if not isinstance(text, str) or not text or not text.isprintable() or len(text.encode()) > 256:
        raise ValueError("Expected an MQTT topic of 1 to 256 printable bytes")
    parts = text.split("/")
    for index, part in enumerate(parts):
        if "+" in part and not (subscription and part == "+"):
            raise ValueError("Use + only as an entire subscription level")
        if "#" in part and not (subscription and part == "#" and index == len(parts) - 1):
            raise ValueError("Use # only as the final subscription level")
    if subscription and text.startswith("$share/"):
        raise ValueError("Shared subscriptions are unavailable")
    return text


def _host(value):
    if "%" in value:
        raise ValueError("Expected an unscoped MQTT broker address")
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        if (len(value) > 253 or re.fullmatch(r"[0-9.]+", value)
                or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
                       for part in value.split("."))):
            raise ValueError("Expected a DNS hostname or IP address") from None
    else:
        if addr.is_unspecified or addr.is_multicast or addr.is_link_local or getattr(addr, "ipv4_mapped", None):
            raise ValueError("Expected a unicast broker address")


def _validate(tables):
    if len(tables[BROKER]) > 8 or len(tables[SUB]) > 128:
        raise ValueError("MQTT supports up to eight brokers and 128 subscriptions")
    clients, names, filters = set(), set(), set()
    for row in tables[BROKER]:
        if row.keys() & ACTION_FIELDS:
            raise ValueError("Use publish to send a message")
        names.add(row["name"])
        _host(row["address"])
        number(row["port"], 1, 65535)
        if row["keep-alive"]:
            number(row["keep-alive"], 10, 3600)
        if row["parallel-script-limit"] not in (3, 4):
            raise ValueError("OpenROS runs three or four message scripts at once")
        number(row["will-message-qos"], 0, 2)
        if row["will-topic"]:
            _topic(row["will-topic"])
        elif row["will-message"] or row["will-message-qos"] or row["retain-will-message"]:
            raise ValueError("Specify a last-will topic first")
        for field, size in (("client-id", 128), ("username", 128), ("password", 512), ("will-message", 4096)):
            if len(row[field].encode()) > size:
                raise ValueError("Excessive MQTT " + field + " length")
        for key in ("certificate", "ca-certificate"):
            if row[key]:
                provider.label(row[key])
        if (row["password"] or row["username"] or row["certificate"] or row["ca-certificate"]) and not row["ssl"]:
            raise ValueError("Use TLS for MQTT credentials or certificates")
        if row["password"] and not row["username"]:
            raise ValueError("An MQTT username is required with a password")
        if row["client-id"]:
            identity = (row["address"].lower(), row["port"], row["client-id"])
            if identity in clients:
                raise ValueError("Duplicate client ID on one broker")
            clients.add(identity)
    for row in tables[SUB]:
        if row["broker"] not in names:
            raise ValueError("Unknown or referenced MQTT broker")
        number(row["qos"], 0, 2)
        if row["on-message"]:
            from openros_script_events import validate_lease_script
            validate_lease_script(row["on-message"])
        key = (row["broker"], _topic(row["topic"], subscription=True))
        if key in filters:
            raise ValueError("Duplicate MQTT subscription")
        filters.add(key)


class _Database(provider.Database):
    def validate_settings(self, data):
        # Settings saved before these properties existed.
        tables = data.get("tables") if isinstance(data, dict) else None
        for path, key in ((BROKER, "parallel-script-limit"), (SUB, "on-message")):
            for row in tables.get(path) or () if isinstance(tables, dict) else ():
                if isinstance(row, dict):
                    row.setdefault(key, DEFAULTS[path][key])
        super().validate_settings(data)


DB = _Database("mqtt", SCHEMAS, DEFAULTS, SINGLE, _validate, secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def _read(path, default):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return default


def _file(rid, suffix):
    if not re.fullmatch(r"\*[0-9A-F]{1,8}", rid):
        raise ValueError("Invalid broker identifier")
    return RUN / (rid[1:] + "." + suffix)


def _enabled(row):
    return _read(_file(row[".id"], "connect"), row["auto-connect"])


def _status(row):
    if not _enabled(row):
        return {"status": "disconnected"}
    info = _read(_file(row[".id"], "status"), {})
    if abs(time.monotonic() - info.get("seen", -100)) > 20:
        return {"status": "offline"}
    return info


def read(path):
    if path == DATA:
        return _read(INBOX, {}).get("rows", [])
    if path not in DEFAULTS:
        raise ValueError("Unknown MQTT menu")
    with provider.locked("mqtt"):
        tables = DB.load()
        states = {r["name"]: _status(r) for r in tables[BROKER]}
        result = []
        for row in tables[path]:
            state = states[row["name"] if path == BROKER else row["broker"]]
            granted, status = state.get("granted", {}), state["status"]
            if path == BROKER:
                result.append({**DB.public(path, row), "status": status, "connected": status == "connected",
                               "subscriptions": sum(qos <= 2 for qos in granted.values())})
            else:
                qos = granted.get(row[".id"])
                if row["disabled"]:
                    status, qos = "disabled", None
                elif status == "connected":
                    status = "pending" if qos is None else "rejected" if qos > 2 else "subscribed"
                result.append({**row, "status": status, "granted-qos": qos if qos in (0, 1, 2) else ""})
        return result


def _inbox(messages=(), clear=False):
    with provider.locked("mqtt-inbox"):
        data = {"rows": [], "since": time.monotonic()} if clear else _read(INBOX, {"rows": [], "since": 0})
        rows = data["rows"]
        rows.extend(record for timestamp, record in messages if timestamp >= data["since"])
        data["rows"] = rows[-128:]
        atomic(INBOX, json.dumps(data, ensure_ascii=False, separators=(",", ":")))


def _resolve(tables, values):
    refs = [values.pop(key) for key in (".id", "broker", "numbers") if key in values]
    if len(refs) != 1:
        raise ValueError("Select one broker")
    for row in tables[BROKER]:
        if refs[0] in (row[".id"], row["name"]):
            return row
    raise ValueError("Unknown broker")


def _launch(rid):
    # No credentials, endpoints, topics or payloads in the argument vector.
    with provider.locked("mqtt-start-" + rid[1:]):
        path = _file(rid, "worker")
        fd = os.open(path, os.O_CREAT | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
        try:
            import fcntl
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return
            subprocess.Popen([sys.executable, "-BEs", str(Path(__file__).resolve()), "--session", rid],
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
                             pass_fds=(fd,), start_new_session=True)
        finally:
            os.close(fd)


def _publication(row, data):
    if data.keys() - {"topic", "message", "qos", "retain"} or "message" not in data:
        raise ValueError("Specify topic and message, optionally qos and retain")
    _topic(data.get("topic"))
    number(data.get("qos", 0), 0, 2)
    if (not isinstance(data["message"], str) or len(data["message"].encode()) > 4096
            or not isinstance(data.get("retain", False), bool)):
        raise ValueError("Expected a text message of at most 4096 bytes and a boolean retain setting")
    data["qos"] = int(data.get("qos", 0))
    try:
        child = subprocess.run([sys.executable, "-BEs", str(Path(__file__).resolve()), "--publish", row[".id"]],
                               input=json.dumps(data).encode(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}, timeout=15)
    except subprocess.TimeoutExpired:
        raise ValueError("MQTT publish timed out. Delivery is unknown") from None
    if child.returncode:
        raise ValueError("MQTT delivery was not confirmed")
    return {".id": row[".id"], "broker": row["name"], "qos": data["qos"], "status": "sent"}


def change(path, verb, attrs):
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported MQTT action")
    RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    attrs = attrs.copy()
    if path == DATA:
        if attrs:
            raise ValueError("Clear operates on the entire MQTT message history")
        _inbox(clear=True)
        return {"cleared": True}
    if path == BROKER and verb in ("connect", "disconnect", "publish"):
        with provider.locked("mqtt"):
            row = _resolve(DB.load(), attrs)
            if verb == "publish":
                return _publication(row, attrs)
            if attrs:
                raise ValueError("Only the broker selector is needed")
            rid = row[".id"]
            atomic(_file(rid, "connect"), json.dumps(verb == "connect"))
            if verb == "connect":
                _launch(rid)
            return {".id": rid, "requested": verb}
    if path == BROKER and verb == "add" and attrs.get("ssl") is False:
        attrs.setdefault("port", 1883)

    def protect(tables, previous):
        if path != BROKER or verb != "set":
            return
        before = next(r for r in previous[BROKER] if r[".id"] == attrs[".id"])
        after = next(r for r in tables[BROKER] if r[".id"] == attrs[".id"])
        if (before["password"] and "password" not in attrs
                and any(before[key] != after[key] for key in ("address", "port", "username", "ca-certificate"))):
            raise ValueError("Re-enter or clear the broker password when changing its destination or trust settings")

    result = DB.change(path, verb, attrs, apply=protect)
    if path == BROKER and (verb == "remove" or "auto-connect" in attrs):
        _file(result[".id"], "connect").unlink(missing_ok=True)
    boot()
    return result


def boot():
    if not DB.path.is_file():
        return
    RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    with provider.locked("mqtt"):
        for row in DB.load()[BROKER]:
            if _enabled(row):
                _launch(row[".id"])


def _context(row):
    ca = row["ca-certificate"]
    from openros_crl import context
    ctx = context("mqtt", CERTS / (ca + ".crt") if ca else None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if row["certificate"]:
        cert = str(CERTS / row["certificate"])
        ctx.load_cert_chain(cert + ".crt", cert + ".key", password=lambda: b"")
    return ctx


def _client(row, publishing=False):
    import paho.mqtt.client as mqtt
    cid = ("opub-" + secrets.token_hex(8) if publishing else
           row["client-id"] or "openros-" + row[".id"][1:])
    client = mqtt.Client(client_id=cid, clean_session=True, protocol=mqtt.MQTTv311)
    client.max_inflight_messages_set(8)
    client.max_queued_messages_set(16)
    if row["ssl"]:
        client.tls_set_context(_context(row))
    if row["username"]:
        client.username_pw_set(row["username"], row["password"])
    if row["will-topic"] and not publishing:
        client.will_set(row["will-topic"], row["will-message"], row["will-message-qos"], row["retain-will-message"])
    return client


def _config(rid):
    if not packages.enabled("iot"):
        return None
    tables = DB.load()
    row = next((r for r in tables[BROKER] if r[".id"] == rid), None)
    if not row:
        return None
    return row, [s for s in tables[SUB] if s["broker"] == row["name"] and not s["disabled"]]


def _publish(rid):
    row, _ = _config(rid)
    data = json.loads(sys.stdin.buffer.read(32768))
    client = _client(row, publishing=True)
    client.connect(row["address"], row["port"], row["keep-alive"])
    try:
        deadline = time.monotonic() + 9
        while not client.is_connected():
            if time.monotonic() >= deadline or client.loop(timeout=0.25) != 0:
                return 1
        pending = client.publish(data["topic"], data["message"], qos=data["qos"], retain=data.get("retain", False))
        if pending.rc != 0:
            return 1
        while not pending.is_published():
            if time.monotonic() >= deadline or client.loop(timeout=0.25) != 0:
                return 1
        return 0
    finally:
        client.disconnect()


def _preview(row, msg):
    payload = msg.payload[:512]
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    binary = text is None or any(not c.isprintable() for c in text)
    return {".id": "*" + secrets.token_hex(4).upper(), "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "broker": row["name"], "topic": msg.topic, "data": payload.hex() if binary else text,
            "qos": msg.qos, "retain": bool(msg.retain), "encoding": "hex" if binary else "utf-8",
            "truncated": len(msg.payload) > 512}


class _Scripts:
    """Run the scripts of received messages, each in its own process."""
    def __init__(self, limit):
        self.limit, self.running, self.waiting = limit, [], collections.deque(maxlen=64)

    def add(self, sub, msg):
        data = msg.payload[:4096].decode("utf-8", "replace")
        self.waiting.append({"id": sub[".id"], "script": sub["on-message"], "topic": msg.topic, "data": data})

    def tick(self):
        self.running = [child for child in self.running if child.poll() is None]
        while self.waiting and len(self.running) < self.limit:
            child = subprocess.Popen([sys.executable, "-BEs", str(Path(__file__).resolve()), "--script", self.waiting[0]["id"]],
                                     stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
            # The message goes through the pipe, never through the argument list.
            with child.stdin as pipe:
                pipe.write(json.dumps(self.waiting.popleft()).encode())
            self.running.append(child)


def _script(rid):
    from openros_script_hooks import run
    data = json.loads(sys.stdin.buffer.read(256 << 10))
    sub = next((row for row in DB.load()[SUB] if row[".id"] == rid and not row["disabled"]), None)
    if not sub or not sub["on-message"] or sub["on-message"] != data["script"] or not packages.enabled("iot"):
        return 1
    # The broker takes no more messages than this subscription has scripts to run, so this process is the job.
    run("mqtt", sub["broker"], sub["on-message"], {"msgTopic": data["topic"], "msgData": data["data"]})
    return 0


def _report(rid, status, granted=None):
    atomic(_file(rid, "status"), json.dumps({"status": status, "granted": granted or {}, "seen": time.monotonic()}))


def _session(rid, config):
    import paho.mqtt.client as mqtt
    row, subscriptions = config
    client = _client(row)
    granted, pending = {}, {}
    buffer = collections.deque(maxlen=64)
    scripts = _Scripts(row["parallel-script-limit"])

    def connected(connection, userdata, flags, rc):
        if rc != 0:
            raise ValueError("broker refused connection")
        if subscriptions:
            result, mid = connection.subscribe([(s["topic"], s["qos"]) for s in subscriptions])
            if result != 0:
                raise ValueError("MQTT subscription failed")
            pending[mid] = [s[".id"] for s in subscriptions]

    def subscribed(connection, userdata, mid, qos):
        ids = pending.pop(mid, [])
        if len(ids) == len(qos):
            granted.update(zip(ids, qos))

    def received(connection, userdata, msg):
        try:
            _topic(msg.topic)
        except (ValueError, UnicodeError):
            return
        matching = [s for s in subscriptions if mqtt.topic_matches_sub(s["topic"], msg.topic)]
        if matching:
            buffer.append((time.monotonic(), _preview(row, msg)))
        for sub in matching:
            if sub["on-message"]:
                scripts.add(sub, msg)

    client.on_connect, client.on_subscribe, client.on_message = connected, subscribed, received
    _report(rid, "connecting")
    client.connect(row["address"], row["port"], row["keep-alive"])
    start = time.monotonic()
    check = start
    try:
        while True:
            if client.loop(timeout=0.25) != 0:
                raise OSError("MQTT connection closed")
            scripts.tick()
            now = time.monotonic()
            if now >= check:
                if buffer:
                    _inbox(buffer)
                    buffer.clear()
                if not _enabled(row) or _config(rid) != config:
                    return
                if now - start > 12 and (not client.is_connected() or pending):
                    raise TimeoutError("broker response timeout")
                _report(rid, "connected" if client.is_connected() else "connecting", granted)
                check = now + 1
    finally:
        client.disconnect()


def _worker(rid):
    delay = 1
    while (config := _config(rid)) and _enabled(config[0]):
        start = time.monotonic()
        try:
            _session(rid, config)
            delay = 1
            continue
        except (ValueError, OSError, RuntimeError, ImportError) as exc:
            _report(rid, "TLS verification failed" if isinstance(exc, ssl.SSLError) else "connection failed")
        if time.monotonic() - start > 60:
            delay = 1
        for _ in range(delay):
            time.sleep(1)
            if not _enabled(config[0]) or _config(rid) != config:
                break
        delay = min(delay * 2, 60)
    _file(rid, "status").unlink(missing_ok=True)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("--session", "--publish", "--script"):
        raise SystemExit("Expected a managed MQTT worker")
    # Limit the memory cost of even a maliciously large incoming MQTT frame.
    if sys.argv[1] == "--script":
        from openros_tasks import MEMORY
        resource.setrlimit(resource.RLIMIT_DATA, (MEMORY, MEMORY))
    else:
        resource.setrlimit(resource.RLIMIT_AS, (96 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    _file(sys.argv[2], "worker")
    if sys.argv[1] == "--script":
        raise SystemExit(_script(sys.argv[2]))
    if sys.argv[1] == "--publish":
        raise SystemExit(_publish(sys.argv[2]))
    _worker(sys.argv[2])
