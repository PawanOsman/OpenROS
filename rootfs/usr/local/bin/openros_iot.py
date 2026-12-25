# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Package-gated IoT services. No listener or radio operation by default."""
import hashlib
import json
from pathlib import Path
import secrets
import sys
import termios
import threading
import time

import openros_iot_bluetooth as ble
import openros_iot_modbus as modbus
import openros_packages as packages
import openros_provider as provider
import openros_storage as storage

SCHEMAS = {**modbus.SCHEMAS, **ble.SCHEMAS}
DEFAULTS = {**modbus.DEFAULTS, **ble.DEFAULTS}
HINTS = {**modbus.HINTS, **ble.HINTS}
SINGLE = {modbus.BASE}
GATEWAY = Path("/run/openros-iot-modbus.json")
BLUETOOTH = Path("/run/openros-iot-bluetooth.json")
CLEAR = Path("/run/openros-iot-clear")


def _validate(tables):
    modbus.validate(tables)
    ble.validate(tables)


DB = ble.SettingsDatabase("iot", SCHEMAS, DEFAULTS, SINGLE, _validate)
validate_settings = DB.validate_settings


def _start(tables, previous=None):
    if (not tables[modbus.BASE][0]["disabled"] or any(
            not r["disabled"] for p in (ble.ADS, ble.SCANNERS) for r in tables[p])):
        provider.worker(__file__, "iot")


def boot():
    if packages.enabled("iot"):
        with provider.locked("iot"):
            _start(DB.load())


def transceive(unit, function, data):
    """One request of an administrator to a device on the serial port."""
    packages.require("iot")
    with provider.locked("iot"):
        cfg = DB.load()[modbus.BASE][0]
        return modbus.exchange(cfg, unit, function, data)


def change(path, verb, attrs):
    packages.require("iot")
    if path == ble.DEVICE and verb == "reset-counters":
        with provider.locked("iot"):
            return ble.reset_counters(attrs)
    if path == ble.REPORTS and verb == "clear":
        if attrs.keys() - {".id"}:
            raise ValueError("Clear accepts no report properties")
        with provider.locked("iot"):
            ble.archive(DB.load(), {}, clear=True)
            storage._write(CLEAR, secrets.token_hex(16).encode())
        return {"cleared": True}
    result = DB.change(path, verb, attrs, apply=_start)
    if path in (ble.PERIPHERAL, ble.ALLOW):
        try:
            with provider.locked("iot"):
                ble.archive(DB.load(), {})
        except (OSError, ValueError):
            # Revoked identities are also excluded by the read-side filter.
            pass
    return result


def _clear_token():
    try:
        return storage._read(CLEAR, 64).decode("ascii")
    except FileNotFoundError:
        return ""


def _signature(tables, paths):
    selected = {k: tables[k] for k in paths}
    return hashlib.sha256(json.dumps(selected, sort_keys=True).encode()).hexdigest()


def _state(path, tables, paths):
    try:
        data = json.loads(storage._read(path, 512 << 10))
    except (ValueError, OSError):
        return {}
    if data.get("signature") != _signature(tables, paths):
        return {}
    if time.monotonic() - data.get("updated", 0) > 15:
        data["status"] = data["receiver"] = "stale"
        for row in data.get("advertisers", {}).values():
            row["status"] = "stale"
    return data


def read(path):
    packages.require("iot")
    with provider.locked("iot"):
        tables = DB.load()
    if path == modbus.ACL:
        stats = _state(GATEWAY, tables, modbus.DEFAULTS).get("rules", {})
        return [{"matched": 0, "read-count": 0, "errors": 0, **row, **stats.get(row[".id"], {})} for row in tables[path]]
    if path == modbus.BASE:
        row = tables[path][0]
        state = _state(GATEWAY, tables, modbus.DEFAULTS)
        return [{**row, "listen-address": "127.0.0.1", "disable-security-rules": False,
                 "status": "disabled" if row["disabled"]
                 else state.get("status", "waiting"), **state.get("counters", {})}]
    state = _state(BLUETOOTH, tables, ble.DEFAULTS)
    if state.get("token") != _clear_token():
        for field in ("reports", "sensors", "scanners", "allowed"):
            state.pop(field, None)
    return ble.read(path, tables, state)


def _save(path, snapshot, state):
    row = {**state, "signature": snapshot.signature, "updated": time.monotonic()}
    storage._write(path, json.dumps(row, separators=(",", ":")).encode())


class Snapshot:
    """Keep unrelated edits from restarting a USB transaction or an event history."""
    def __init__(self, paths):
        self.paths = paths
        with provider.locked("iot"):
            self.tables = DB.load()
            self.revision = self._revision()
        self.signature = _signature(self.tables, paths)

    @staticmethod
    def _revision():
        info = DB.path.stat()
        return info.st_ino, info.st_mtime_ns

    def current(self):
        if not packages.enabled("iot"):
            return False
        if self.revision != self._revision():
            with provider.locked("iot"):
                if self.signature != _signature(DB.load(), self.paths):
                    return False
                self.revision = self._revision()
        return True


def _serial_worker():
    while packages.enabled("iot"):
        try:
            snapshot = Snapshot(modbus.DEFAULTS)
            if snapshot.tables[modbus.BASE][0]["disabled"]:
                time.sleep(2)
                continue
            gateway = modbus.Gateway(snapshot.tables)
            last = 0

            def status(value, counters):
                nonlocal last
                now = time.monotonic()
                if now - last >= 2 or value != "listening":
                    _save(GATEWAY, snapshot, {"status": value, "counters": counters, "rules": gateway.stats})
                    last = now

            try:
                gateway.serve(snapshot.current, status)
            except (OSError, termios.error, ValueError):
                status("port unavailable or occupied", gateway.counters)
                time.sleep(3)
        except (OSError, KeyError, ValueError):
            time.sleep(3)


def _radio_worker():
    while packages.enabled("iot"):
        receiver = None
        try:
            snapshot = Snapshot(ble.DEFAULTS)
            receiver = ble.Receiver(snapshot.tables)
            if not receiver.ads and not receiver.scanners:
                time.sleep(2)
                continue
            token = _clear_token()
            last = 0
            save_at = 0
            while snapshot.current():
                current = _clear_token()
                if current != token:
                    token = current
                    receiver.clear()
                    last = 0
                receiver.tick(snapshot.current)
                if ble._eligible(snapshot.tables) and time.monotonic() >= save_at:
                    try:
                        with provider.locked("iot"):
                            if (snapshot.revision == snapshot._revision() and token == _clear_token()
                                    and storage.status()["persistent"]):
                                ble.archive(snapshot.tables, receiver.state)
                                receiver.state["storage"] = "pending"
                            else:
                                receiver.state["storage"] = "no data disk"
                    except (OSError, ValueError):
                        receiver.state["storage"] = "save failed"
                    save_at = time.monotonic() + 60
                if time.monotonic() - last >= 1:
                    _save(BLUETOOTH, snapshot, {**receiver.state, "token": token})
                    last = time.monotonic()
                time.sleep(0.25 if receiver.scanners else 1)
        except (OSError, KeyError, ValueError):
            time.sleep(3)
        finally:
            if receiver:
                receiver.close()


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit("Expected --worker")
    thread = threading.Thread(target=_serial_worker, name="OpenROS Modbus")
    thread.start()
    _radio_worker()
    thread.join()
