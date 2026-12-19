# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Selected Wiliot BLE service data to an administrator's verified MQTT endpoint."""
from collections import deque
import fcntl
import json
import re
import resource
import socket
import ssl
import struct
import sys
import time

import openros_iot as iot
import openros_iot_bluetooth as ble
import openros_iot_events as events
import openros_mqtt as mqtt
import openros_packages as packages
import openros_provider as provider

BASE = "iot/wiliot"
BLE, MQTT, OPTIONS, SERVERS = (BASE + "/" + part for part in (
    "bluetooth-traffic", "mqtt-traffic", "options", "servers"))
SINGLE = {BASE, OPTIONS}
SECRET_FIELDS = {SERVERS: {"password"}}
LIMITS = {BLE: "bluetooth-traffic-log-packet-limit", MQTT: "mqtt-traffic-log-packet-limit"}
SCHEMAS = {
    BASE: ("set enable disable clear", "gateway-id owner mqtt-server topic scanner sensors advertiser wifi ?disabled "
           "!type !features !status !received !published !dropped !in-flight !last-ack !queued !expired !last-error "
           "!source-address !filtered !bluetooth-overwrites !mqtt-overwrites"),
    BLE: ("clear", "!device !time !rssi-dbm !address !address-type !service !length !payload !event-id !epoch-ms"),
    MQTT: ("clear", "!time !topic !service !qos !bytes !data !event-id !ack-ms !queue-ms !server !source-address"),
    OPTIONS: ("set", "#" + LIMITS[BLE] + " #" + LIMITS[MQTT] + " ?show-payload #queue-limit #queue-lifetime "
              "services minimum-rssi"),
    SERVERS: ("add set remove reset", "*name *address #port ?ssl certificate ca-certificate "
              "username password #keep-alive #ack-timeout #max-in-flight comment !status !published "
              "!last-ack !last-error !in-flight !queued !ack-timeouts !connects !last-connected !last-ack-ms"),
}
DEFAULTS = {
    BASE: {"gateway-id": "", "mqtt-server": "", "topic": "", "scanner": "", "sensors": "", "disabled": True},
    OPTIONS: {LIMITS[BLE]: 128, LIMITS[MQTT]: 128, "show-payload": False},
    SERVERS: {"port": 8883, "ssl": True, "certificate": "", "ca-certificate": "", "username": "", "password": ""},
}
HINTS = {
    BASE: "Opt-in Wiliot service-data bridge to your own MQTT consumer. Set a local gateway ID, scanner "
          "such as hci0 and comma-separated public/MAC or random/MAC sensors also enabled under Bluetooth "
          "whitelist. Set mqtt-server and one concrete topic. WiFi binds publishing to an assigned, authorized "
          "station with IPv4. Advertiser requires an independent configured Bluetooth lease. "
          "Use none to clear either choice. Clear restarts the session and clears history.",
    BLE: "Recent selected FDAF and FCC6 service records. No discovery or pairing. Clear resets this view.",
    MQTT: "Only QoS 1 messages acknowledged by the selected broker. Clear resets this view.",
    OPTIONS: "Keep 0–1024 entries in each volatile log. Zero disables that history. "
             "Choose services FDAF, FCC6 or both. Minimum RSSI accepts -127 to 0 dBm or none. "
             "Show-payload exposes service data and MQTT event bodies. "
             "Optional queue limit 0–128 buffers unsent messages in RAM for 1–60 seconds during brief outages.",
    SERVERS: "MQTT 3.1.1 with verified TLS. Use a broker you administer. Optional CA and client certificate "
             "names refer to OpenROS certificate files. Keep-alive is 10–3600 seconds. "
             "Allow 1–8 outstanding messages and 2–60 seconds for each broker acknowledgement. "
             "Reset restarts the selected gateway's broker session and clears its volatile history.",
}
SERVICES = {b"\xaf\xfd": "FDAF", b"\xc6\xfc": "FCC6"}


def _sensors(row):
    result = set()
    for item in row["sensors"].split(",") if row["sensors"] else []:
        kind, _, address = item.strip().partition("/")
        address = address.upper()
        key = (row["scanner"], kind, address)
        if (kind not in ("public", "random") or not ble.MAC.fullmatch(address)
                or address in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF") or key in result):
            raise ValueError("Use distinct sensors such as public/AA:BB:CC:DD:EE:01")
        result.add(key)
    return result


def _broker(row):
    return {**mqtt.DEFAULTS[mqtt.BROKER], "ack-timeout": 12, "max-in-flight": 8, **row}


def _validate(tables):
    row = tables[BASE][0]
    if row.get("wifi"):
        from openros_wifi_ports import _device
        _device(row["wifi"])
    if row.get("advertiser") and not re.fullmatch(r"hci(?:0|[1-9]\d{0,3})", row["advertiser"]):
        raise ValueError("Select a configured Bluetooth advertiser by controller name")
    if row["scanner"] and not re.fullmatch(r"hci(?:0|[1-9]\d{0,3})", row["scanner"]):
        raise ValueError("Select a local Bluetooth controller such as hci0")
    if row["gateway-id"]:
        provider.label(row["gateway-id"])
    if row.get("owner"):
        provider.label(row["owner"])
    if row["topic"]:
        mqtt._topic(row["topic"])
        if row["topic"].startswith("$"):
            raise ValueError("Use a dedicated application topic")
    if row["mqtt-server"] and row["mqtt-server"] not in {s["name"] for s in tables[SERVERS]}:
        raise ValueError("Unknown or referenced Wiliot MQTT server")
    sensors = _sensors(row)
    if not row["disabled"] and (not sensors or any(not row[key] for key in (
            "gateway-id", "scanner", "mqtt-server", "topic"))):
        raise ValueError("Select the gateway ID, scanner, sensors, server and MQTT topic before enabling")
    if any(not 0 <= tables[OPTIONS][0][key] <= 1024 for key in LIMITS.values()):
        raise ValueError("Use a Wiliot log size between 0 and 1024")
    options = tables[OPTIONS][0]
    services = options.get("services", "FDAF,FCC6").split(",")
    if len(services) != len(set(services)) or set(services) - set(SERVICES.values()):
        raise ValueError("Select FDAF, FCC6 or both as a comma-separated list")
    floor = options.get("minimum-rssi", "none")
    if floor != "none" and (not re.fullmatch(r"0|-[1-9][0-9]{0,2}", floor) or int(floor) < -127):
        raise ValueError("Use minimum-rssi=none or a signal in -127..0 dBm")
    if options.get("queue-limit", 0) > 128 or not 1 <= options.get("queue-lifetime", 15) <= 60:
        raise ValueError("Use a queue of 0–128 messages and a 1–60 second lifetime")
    if any(not s["ssl"] for s in tables[SERVERS]):
        raise ValueError("Wiliot publication requires verified TLS")
    if any(not 2 <= s.get("ack-timeout", 12) <= 60 or not 1 <= s.get("max-in-flight", 8) <= 8
           for s in tables[SERVERS]):
        raise ValueError("Allow 2–60 seconds for broker acknowledgements and 1–8 messages in flight")
    mqtt._validate({mqtt.BROKER: [_broker(s) for s in tables[SERVERS]], mqtt.SUB: []})


DB = provider.Database("iot-wiliot", SCHEMAS, DEFAULTS, SINGLE, _validate, secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def _active(tables):
    return not tables[BASE][0]["disabled"]


def _start(tables):
    if _active(tables):
        provider.worker(__file__, DB.name)


def boot():
    if packages.enabled("iot") and DB.path.is_file():
        with provider.locked(DB.name):
            _start(DB.load())


def _allowed(row, tables):
    scanner = row["scanner"]
    if row.get("advertiser") and not any(r["device"] == row["advertiser"] and not r["disabled"]
                                         for r in tables[ble.ADS]):
        return False
    if not any(r["device"] == scanner and not r["disabled"] for r in tables[ble.SCANNERS]):
        return False
    allowed = {ble.key(r) for r in tables[ble.ALLOW] if not r["disabled"]}
    return _sensors(row) <= allowed


def _uplink(row, require_live=True):
    """Restrict exports to one already-enrolled station. Never initiate association."""
    if not row.get("wifi"):
        return ""
    import openros_wifi as wireless
    import openros_wifi_ports as ports
    dev = ports._device(row["wifi"])
    with wireless._locked() as settings:
        links = [r for r in settings.get("ports", {}).get(ports.CONNECT, [])
                 if r["interface"] == dev and not r["disabled"] and r.get("mode", "station") == "station"
                 and not r.get("bridge")]
        if len(links) != 1:
            raise ValueError("Choose one enabled OpenROS station outside a bridge")
        if not require_live:
            return ""
        link = links[0]
        if (ports._text(ports.NET / dev / "address").lower() != link.get("local-mac")
                or ports._status(link, ports.CONNECT)[1] != "authorized"):
            raise ValueError("The assigned station is not authorized")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            # SIOCGIFADDR on the selected Linux netdev, no peer connection.
            reply = fcntl.ioctl(sock.fileno(), 0x8915, struct.pack("256s", dev.encode("ascii")))
            return socket.inet_ntoa(reply[20:24])


def change(path, verb, attrs):
    packages.require("iot")
    attrs = dict(attrs)
    if path == BASE:
        for key in ("wifi", "advertiser"):
            if attrs.get(key) == "none":
                attrs[key] = ""
    if (verb == "clear" and path in (BASE, BLE, MQTT)) or (verb == "reset" and path == SERVERS):
        if attrs.keys() - {".id"}:
            raise ValueError("Unexpected properties")
        if path == SERVERS:
            def selected(tables):
                server = next((r for r in tables[SERVERS] if r[".id"] == attrs.get(".id")), None)
                if not server or server["name"] != tables[BASE][0]["mqtt-server"]:
                    raise ValueError("Select the server assigned to this gateway")
                _start(tables)
            return events.clear(DB, approve=selected)
        if path == BASE:
            boot()
        return events.clear(DB, path if path in LIMITS else None)

    def apply(tables, previous):
        if path == SERVERS and verb == "set":
            old = next(s for s in previous[SERVERS] if s[".id"] == attrs[".id"])
            new = next(s for s in tables[SERVERS] if s[".id"] == attrs[".id"])
            if (old["password"] and "password" not in attrs
                    and any(old[k] != new[k] for k in ("address", "port", "username", "certificate", "ca-certificate"))):
                raise ValueError("Re-enter or clear the password to change its destination or trust settings")
        if _active(tables) and (not _active(previous) or path == BASE):
            _uplink(tables[BASE][0], require_live=False)
            with provider.locked("iot"):
                if not _allowed(tables[BASE][0], iot.DB.load()):
                    raise ValueError("Enable the selected scanner, whitelist entries and optional advertiser first")
        events.discard(DB)
        _start(tables)

    return DB.change(path, verb, attrs, apply=apply)


def read(path):
    packages.require("iot")
    with provider.locked(DB.name):
        tables = DB.load()
        state = events.snapshot(DB)
    if path in LIMITS:
        return state.get(path, [])
    row = tables[BASE][0]
    status = "disabled" if row["disabled"] else state.get("status", "waiting")
    if path == BASE:
        return [{**row, "type": "OpenROS", "features": "FDAF,FCC6,MQTT-TLS,WiFi,advertiser-lease", "status": status,
                 **state.get("counters", {})}]
    if path == SERVERS:
        metrics = {k:v for k, v in state.get("counters", {}).items()
                   if k in ("published", "last-ack", "last-error", "queued", "in-flight", "ack-timeouts",
                            "connects", "last-connected", "last-ack-ms")}
        return [{**{k: _broker(s)[k] for k in ("keep-alive", "max-in-flight", "ack-timeout")},
                 **DB.public(path, s), **({"status": status, **metrics} if s["name"] == row["mqtt-server"]
                                           else {"status": "idle"})} for s in tables[path]]
    return tables[path]


def _source(row):
    with provider.locked("iot"):
        tables = iot.DB.load()
        if not _allowed(row, tables):
            return None
        state = iot._state(iot.BLUETOOTH, tables, ble.DEFAULTS)
        if (state.get("receiver") != "listening for existing events"
                or state.get("token") != iot._clear_token()):
            return None
        if row.get("advertiser"):
            lease = state.get("advertisers", {}).get(row["advertiser"], {})
            if lease.get("status") != "lease accepted" or lease.get("lease-until", 0) <= time.monotonic():
                return None
        return state.get("reports", [])


class Publisher:
    def __init__(self, session):
        self.session = session
        self.settings = session.tables[BASE][0]
        self.sensors = _sensors(self.settings)
        self.show = session.tables[OPTIONS][0]["show-payload"]
        self.server = _broker(next(row for row in session.tables[SERVERS]
                                   if row["name"] == self.settings["mqtt-server"]))
        self.since = time.time_ns() // 1000000
        self.seen = deque(maxlen=256)
        self.counters = session.state["counters"] = {"received": 0, "published": 0, "dropped": 0, "in-flight": 0}
        self.pending = {}
        options = session.tables[OPTIONS][0]
        self.services = set(options.get("services", "FDAF,FCC6").split(","))
        floor = options.get("minimum-rssi", "none")
        self.floor = None if floor == "none" else int(floor)
        self.bound = ""
        self.counters.update({"filtered": 0, "bluetooth-overwrites": 0, "mqtt-overwrites": 0})
        self.queue = deque(maxlen=options.get("queue-limit", 0))
        self.lifetime = options.get("queue-lifetime", 15)
        self.counters.update({"queued": 0, "expired": 0})
        self.counters.update({"ack-timeouts": 0, "connects": 0})
        self.ack_timeout = self.server["ack-timeout"]
        self.window = self.server["max-in-flight"]
        self.online = False
        self.mark = (session.marks.get(BLE), session.marks.get(MQTT))
        self.client = None
        self.retry = 0
        self.delay = 1
        self.status = "waiting"

    def discard(self):
        self.counters["dropped"] += len(self.queue)
        self.queue.clear()
        self.counters["queued"] = 0

    def close(self, revoked=False):
        if revoked:
            self.discard()
        if self.client:
            try:
                self.client.disconnect()
            except (OSError, RuntimeError):
                pass
        self.client = None
        self.bound = ""
        self.online = False
        self.counters.pop("source-address", None)
        self.counters["dropped"] += len(self.pending)
        self.pending.clear()
        self.counters["in-flight"] = 0

    def tick(self):
        now = time.monotonic()
        address = _uplink(self.settings)
        if self.client and address != self.bound:
            self.close(revoked=True)
            self.since = time.time_ns() // 1000000
        if not self.client:
            if now < self.retry:
                return
            self.session.save("connecting")
            self.client = mqtt._client(self.server, publishing=True)
            self.client.max_inflight_messages_set(self.window)
            self.client.connect(self.server["address"], self.server["port"], self.server["keep-alive"],
                                bind_address=address)
            if address:
                stream = self.client.socket()
                if not stream or stream.getsockname()[0] != address:
                    raise OSError("Unexpected source address")
                stream.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.settings["wifi"].encode() + b"\0")
                self.bound = self.counters["source-address"] = address
            self.deadline = time.monotonic() + 12
        if self.client.loop(timeout=0.1) != 0:
            raise OSError("MQTT connection closed")
        now = time.monotonic()
        if not self.client.is_connected():
            if now >= self.deadline:
                raise TimeoutError("No response")
            self.status = "connecting"
            return
        self.status = "connected"
        self.delay = 1
        if not self.online:
            self.counters["connects"] += 1
            self.counters["last-connected"] = events.utc()
            self.online = True
        for mid, (message, deadline, mark, row) in list(self.pending.items()):
            if message.is_published():
                self.pending.pop(mid)
                self.counters["published"] += 1
                self.counters["last-ack"] = events.utc()
                row["ack-ms"] = self.counters["last-ack-ms"] = round((now + self.ack_timeout - deadline) * 1000, 2)
                if self.session.marks.get(MQTT) == mark:
                    self._record(MQTT, {"time": self.counters["last-ack"], **row})
            elif now > deadline:
                self.counters["ack-timeouts"] += 1
                raise TimeoutError("No PUBACK")
        self.counters["in-flight"] = len(self.pending)

    def send(self, data, row, queued_at):
        row["queue-ms"] = round((time.monotonic()-queued_at)*1000, 2)
        message = self.client.publish(row["topic"], data, qos=1, retain=False)
        if message.rc != 0:
            self.counters["dropped"] += 1
            return
        self.pending[message.mid] = (message, time.monotonic() + self.ack_timeout, self.session.marks.get(MQTT), row)
        self.counters["in-flight"] = len(self.pending)

    def flush(self):
        mark = (self.session.marks.get(BLE), self.session.marks.get(MQTT))
        if mark != self.mark:
            self.discard()
            self.mark = mark
        while self.queue:
            data, row, at = self.queue[0]
            if time.monotonic() - at >= self.lifetime:
                self.queue.popleft()
                self.counters["expired"] += 1
                self.counters["dropped"] += 1
            elif self.client and self.client.is_connected() and len(self.pending) < self.window:
                self.queue.popleft()
                self.send(data, row, at)
            else:
                break
        self.counters["queued"] = len(self.queue)

    def _record(self, path, row):
        queue = self.session.streams[path]
        if not queue.maxlen:
            return
        if len(queue) == queue.maxlen:
            self.counters["bluetooth-overwrites" if path == BLE else "mqtt-overwrites"] += 1
        self.session.record(path, row)

    def publish(self, report, service, payload):
        signal = report.get("rssi-dbm")
        if service not in self.services or self.floor is not None and (
                type(signal) is not int or signal < self.floor):
            self.counters["filtered"] += 1
            return
        fields = {k: report[k] for k in ("device", "time", "rssi-dbm", "address", "address-type")}
        fields.update({"service": service, "length": len(payload),
                       "event-id": str(report["epoch-ms"]) + "-" + report[".id"][1:]})
        self.counters["received"] += 1
        self._record(BLE, {**fields, "epoch-ms": report["epoch-ms"], **({"payload": payload.hex()} if self.show else {})})
        topic = self.settings["topic"]
        event = {"gateway-id": self.settings["gateway-id"], **fields, "payload": payload.hex()}
        if self.settings.get("owner"):
            event["owner"] = self.settings["owner"]
        data = json.dumps(event, separators=(",", ":"))
        row = {"topic": topic, "bytes": len(data.encode()), "service": service, "qos": 1,
               "event-id": fields["event-id"], "server": self.settings["mqtt-server"]}
        if self.bound:
            row["source-address"] = self.bound
        if self.show:
            row["data"] = data
        if self.client and self.client.is_connected() and not self.queue and len(self.pending) < self.window:
            self.send(data, row, time.monotonic())
        elif len(self.queue) < self.queue.maxlen:
            self.queue.append((data, row, time.monotonic()))
            self.counters["queued"] = len(self.queue)
        else:
            self.counters["dropped"] += 1

    def process(self, reports):
        # Ignore historical rows, stale observations and repeated volatile snapshots.
        now = time.time_ns() // 1000000
        for report in reports:
            stamp = report["epoch-ms"]
            if stamp <= self.since or not 0 <= now - stamp < 5000 or ble.key(report) not in self.sensors:
                continue
            identity = (report[".id"], stamp, report["address"])
            if identity in self.seen:
                continue
            self.seen.append(identity)
            for kind, blob in ble._fields(bytes.fromhex(report["advertisement-hex"])):
                if kind == 0x16 and 2 < len(blob) <= 254 and blob[:2] in SERVICES:
                    self.publish(report, SERVICES[blob[:2]], blob[2:])
                    break

    def run(self):
        while self.session.current():
            if _source(self.settings) is None:
                self.close(revoked=True)
                self.since = time.time_ns() // 1000000
                self.session.save("waiting for authorized Bluetooth events")
                time.sleep(1)
                continue
            try:
                self.tick()
                # TLS setup may block. Recheck both policies before publishing any new observations.
                if not self.session.current():
                    return
                reports = _source(self.settings)
                if reports is None or self.client and _uplink(self.settings) != self.bound:
                    self.close(revoked=True)
                    self.since = time.time_ns() // 1000000
                    continue
                self.flush()
                self.process(reports)
            except (OSError, RuntimeError, ValueError, ImportError) as exc:
                self.close(revoked=bool(self.settings.get("wifi")))
                self.status = "TLS setup failed" if isinstance(exc, ssl.SSLError) else "connection failed"
                self.counters["last-error"] = self.status
                self.retry = time.monotonic() + self.delay
                self.delay = min(60, self.delay * 2)
            self.session.save(self.status)
            time.sleep(0.2)


def _serve(session):
    publisher = Publisher(session)
    try:
        publisher.run()
    finally:
        publisher.close(revoked=True)


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit("Expected --worker")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (128 << 20, 128 << 20))
    events.run(DB, OPTIONS, LIMITS, _active, _serve)
