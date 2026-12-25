# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bounded, mutually authenticated OpenROS CAP polling over TCP/TLS 1.3."""
import base64
import hmac
import ipaddress
import json
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time

import openros_capsman as cm
import openros_provider as provider
import openros_safemode as safe
import openros_wifi as wifi
from openros_dhcp import mac
from openros_network import atomic

CAP, MANAGER, REMOTE, RULE = cm.CAP, cm.MANAGER, cm.REMOTE, cm.RULE
MAX_FRAME = 192 * 1024
ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError,
          RecursionError, subprocess.SubprocessError, RuntimeError)
STATION_KEYS = ("mac-address", "rx-signal", "tx-rate", "rx-rate", "uptime", "authorized", "tx-rx-bytes", "tx-rx-packets")
STATUS = ("waiting", "monitoring", "no rule", "assigned disabled", "running", "apply failed", "radio unavailable",
          "configuration not usable")


def _write(name, **values):
    atomic(cm.RUN / name, json.dumps({"seen": time.monotonic(), **values}, separators=(",", ":")))


def _name(cert):
    from cryptography import x509
    cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return cn[0].value if cn and cn[0].value.isprintable() else ""


def _send(stream, data):
    payload = json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode()
    if not 2 <= len(payload) <= MAX_FRAME:
        raise ValueError("Invalid CAP frame length")
    stream.sendall(struct.pack("!I", len(payload)) + payload)


def _receive(stream):
    end = time.monotonic() + 3

    def exact(length):
        data = bytearray()
        while len(data) < length:
            remaining = end - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            stream.settimeout(remaining)
            part = stream.recv(length - len(data))
            if not part:
                raise ValueError("Truncated CAP frame")
            data.extend(part)
        return data

    size = struct.unpack("!I", exact(4))[0]
    if not 2 <= size <= MAX_FRAME:
        raise ValueError("Excessive CAP message")
    data = json.loads(exact(size).decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Expected CAP object")
    return data


def _pinned(stream, peer):
    return (stream.selected_alpn_protocol() == "openros-cap/1"
            and hmac.compare_digest(stream.getpeercert(binary_form=True), base64.b64decode(peer["peer-certificate"])))


def _inventory(request):
    dev = request["interface"]
    if (not wifi.IFNAME.fullmatch(dev) or dev in ("all", "lo", "default")
            or request["status"] not in STATUS or type(request["allow-provision"]) is not bool):
        raise ValueError("Invalid CAP inventory")
    config = provider.label(request["configuration"]) if request.get("configuration") else ""
    stations = request["stations"]
    if not isinstance(stations, list) or len(stations) > 128:
        raise ValueError("Excessive CAP stations")
    for station in stations:
        if (not isinstance(station, dict) or station.keys() - set(STATION_KEYS)
                or not all(isinstance(v, str) and len(v) <= 64 and v.isprintable() for v in station.values())):
            raise ValueError("Invalid station data")
        station["mac-address"] = mac(station["mac-address"])
    frequency = request["frequency"]
    if not isinstance(frequency, str) or frequency and (not frequency.isdecimal() or len(frequency) > 6):
        raise ValueError("Invalid CAP frequency")
    rates = wifi.rate_report(request.get("current-basic-rate-set", ""), request.get("current-rate-set", ""),
                             int(frequency) if frequency else None)
    if rates and request["status"] != "running":
        raise ValueError("Inactive CAP reported active rates")
    bands = request.get("bands", [])
    if not isinstance(bands, list) or len(bands) > 2 or any(b not in cm.BANDS for b in bands):
        raise ValueError("Invalid CAP radio capabilities")
    hardware = request.get("hw-caps", [])
    if (not isinstance(hardware, list) or len(hardware) > len(wifi.HW_CAPS)
            or any(not isinstance(c, str) or c not in wifi.HW_CAPS for c in hardware)
            or len(hardware) != len(set(hardware))):
        raise ValueError("Invalid CAP hardware capability list")
    return {"interface": dev, "status": request["status"], "stations": stations,
            "frequency": frequency, "configuration": config, "bands": bands, "hw-caps": hardware, **rates}


def _assignment(tables, peer, request, address, common_name):
    manager = tables[MANAGER][0]
    result = {"manager": manager["identity"], "radio-mac": peer["radio-mac"], "status": "no rule"}
    if not request["allow-provision"] or request["status"] == "radio unavailable":
        return dict(result, status="monitoring")
    rule = cm.matching_rule(tables, peer, address, common_name, request.get("bands", []),
                            request.get("hw-caps", []))
    if rule is None or rule["action"] == "none":
        return result
    if rule["action"] == "create-disabled":
        return dict(result, status="assigned disabled", configuration=rule["master-configuration"])
    try:
        bundle = wifi.cap_bundle(rule["master-configuration"], request["interface"])
    except ValueError:
        return dict(result, status="configuration not usable")
    revision = cm.snapshot(cm.peer_file(peer) + ".revision").get("revision", "")
    return dict(result, status="running", bundle=bundle, revision=revision)


def _serve(stream, address, manager):
    # Re-read enrollment after the handshake, so a removed or disabled peer
    # cannot rely on a TLS context cached before revocation.
    request = _receive(stream)
    with provider.locked("capsman"):
        tables = cm.DB.load()
        if tables[MANAGER][0] != manager or not manager["enabled"]:
            return
        peer = next((p for p in tables[REMOTE] if not p["disabled"] and p["identity"] == request["identity"]
                     and p["radio-mac"] == request["radio-mac"] and _pinned(stream, p)), None)
        if not peer:
            return
        inventory = _inventory(request)
        previous = cm.state(peer)
        cert = cm._certificate(peer["peer-certificate"], CAP)
        _write(cm.peer_file(peer), **inventory, address=address, identity=peer["identity"],
               since=previous.get("since", time.monotonic()),
               **{"radio-mac": peer["radio-mac"], "common-name": _name(cert),
                  "since-text": previous.get("since-text", time.strftime("%Y-%m-%d %H:%M:%S"))})
        stream.settimeout(2)
        _send(stream, _assignment(tables, peer, request, address, _name(cert)))


def _listen(tables):
    manager = tables[MANAGER][0]
    host = manager["listen-address"]
    ctx = cm.tls_context(tables, MANAGER)
    family = socket.AF_INET if ipaddress.ip_address(host).version == 4 else socket.AF_INET6
    with socket.socket(family, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, manager["interfaces"].encode() + b"\0")
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, manager["port"]))
        listener.listen(16)
        listener.settimeout(1)
        sent = 0
        while True:
            fresh = cm.DB.load()
            if (fresh[MANAGER] != tables[MANAGER] or fresh[REMOTE] != tables[REMOTE]
                    or fresh[CAP][0]["enabled"] != tables[CAP][0]["enabled"]):
                return
            if time.monotonic() - sent > 5:
                _write("manager", status="listening")
                sent = time.monotonic()
            try:
                raw, address = listener.accept()
            except TimeoutError:
                continue
            with raw:
                raw.settimeout(2)
                try:
                    with ctx.wrap_socket(raw, server_side=True) as stream:
                        _serve(stream, address[0], manager)
                except ERRORS:
                    # Untrusted peer data never enters logs or a command.
                    continue


def _request(cap, previous, radios):
    dev = cap["interfaces"]
    key = wifi._id(dev, cap["radio-mac"])
    radio = radios.get(key)
    owner = wifi._cap_owner(key)
    status = previous.get("status", "waiting")
    if status not in STATUS:
        status = "waiting"
    stations = []
    rates = {}
    if not radio:
        status = "radio unavailable"
    elif owner and wifi._running(key):
        status = "running"
        rates = wifi.rate_report(owner.get("current-basic-rate-set", ""), owner.get("current-rate-set", ""))
        for station in wifi._stations(radio):
            station["rx-signal"] = station.get("signal", "")
            for field in ("packets", "bytes"):
                tx, rx = station.get("tx-" + field), station.get("rx-" + field)
                if tx and rx:
                    station["tx-rx-" + field] = tx + "," + rx
            stations.append({k: v[:64] for k, v in station.items() if k in STATION_KEYS and v.isprintable()})
            if len(stations) >= 128:
                break
    elif status == "running":
        status = "waiting"
    info = wifi._driver_info(radio["radio"]) if radio else ""
    frequencies = wifi._driver_rates(radio["radio"], info) if radio else {}
    bands = []
    if any(2400 <= freq < 2500 and units - wifi.CCK for freq, units in frequencies.items()):
        bands.append("2ghz-g")
    if any(4900 <= freq < 5925 and units - wifi.CCK for freq, units in frequencies.items()):
        bands.append("5ghz-a")
    return {"identity": cap["identity"], "radio-mac": cap["radio-mac"], "interface": dev, "bands": bands,
            "hw-caps": wifi._hardware(info),
            "allow-provision": cap["allow-provision"], "status": status, "stations": stations,
            "configuration": owner.get("configuration", ""), "frequency": (radio or {}).get("frequency", ""), **rates}


def _poll(tables, cap, previous, radios):
    context = cm.tls_context(tables, CAP)
    request = _request(cap, previous, radios)
    key = wifi._id(cap["interfaces"], cap["radio-mac"])
    address, port, own = cap["capsman-addresses"], cap["port"], cm.own_controller(tables)
    if own:
        address, port = tables[MANAGER][0]["listen-address"], tables[MANAGER][0]["port"]
    with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM) as raw:
        raw.settimeout(3)
        if own:
            # The controller answers on this interface only, also to its own router.
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, tables[MANAGER][0]["interfaces"].encode() + b"\0")
        raw.connect((address, port))
        with context.wrap_socket(raw) as stream:
            if not _pinned(stream, cap):
                raise ValueError("Controller certificate mismatch")
            cert = cm._certificate(cap["peer-certificate"], MANAGER)
            allowed_cn = cm._items(cap.get("capsman-certificate-common-names", ""))
            if allowed_cn and _name(cert) not in allowed_cn:
                raise ValueError("Unexpected CAP controller certificate name")
            _send(stream, request)
            response = _receive(stream)
    manager = provider.label(response["manager"])
    allowed_names = cm._items(cap.get("capsman-names", ""))
    if allowed_names and manager not in allowed_names:
        raise ValueError("Unexpected CAP controller identity")
    if response["radio-mac"] != cap["radio-mac"] or response["status"] not in STATUS:
        raise ValueError("Unexpected CAP assignment")
    info = {"current-capsman-address": address, "current-capsman-identity": manager,
            "last-contact": time.strftime("%Y-%m-%d %H:%M:%S"), "locked-capsman-common-name": _name(cert)}
    status = response["status"]
    with safe.guard(["interface", "wifi", "cap", "set"]):
        with provider.locked("capsman"):
            if cm.DB.load()[CAP][0] != tables[CAP][0]:
                raise ValueError("CAP settings changed")
            if status == "running" and cap["allow-provision"] and request["status"] != "radio unavailable":
                try:
                    info["configuration"] = wifi.cap_apply({**cap, "bridge": None} if own else cap, manager, response["bundle"], response["revision"], cm.LEASE)
                except ERRORS:
                    wifi.cap_release(radio=key)
                    status = "apply failed"
            else:
                wifi.cap_release(radio=key)
                if status == "assigned disabled":
                    info["configuration"] = provider.label(response["configuration"])
            return {"status": status, **info}


def _poll_all(tables, previous):
    cap, answers = tables[CAP][0], {}
    radios = wifi._radios()
    for selected in cm.local_radios(cap):
        dev = selected["interfaces"]
        try:
            answers[dev] = _poll(tables, selected, previous.get(dev, {}), radios)
        except ERRORS:
            # Leases are independent. Failure to renew one radio must never
            # stop another. The independent watchdog enforces expiry.
            marker = wifi._cap_owner(wifi._id(dev, selected["radio-mac"]))
            answers[dev] = {"status": "retrying" if marker.get("expires", 0) > time.monotonic() else "offline"}
    states = {answer["status"] for answer in answers.values()}
    status = next(iter(states)) if len(states) == 1 else "mixed"
    summary = next((r.copy() for r in answers.values() if "last-contact" in r), {})
    summary.update({"status": status, "running-radios": sum(r["status"] == "running" for r in answers.values()),
                    "radio-status": ", ".join(dev + " " + r["status"] for dev, r in answers.items()),
                    "configuration": ",".join(r["configuration"] for r in answers.values() if r.get("configuration"))})
    with provider.locked("capsman"):
        if cm.DB.load()[CAP][0] == cap:
            _write("client", **summary)
    return answers


def _wait(seconds, tables):
    for _ in range(seconds):
        time.sleep(1)
        now = cm.DB.load()
        if any(now[role] != tables[role] for role in (CAP, MANAGER)):
            return


def _follow():
    """Poll as a CAP for as long as this router is a controller too."""
    previous = {}
    while True:
        tables = cm.DB.load()
        cap = tables[CAP][0]
        if not cap["enabled"] or not tables[MANAGER][0]["enabled"]:
            return
        before = previous
        try:
            previous = _poll_all(tables, previous)
        except ERRORS:
            _write("client", status="retrying")
        # The controller hears of a started network with the poll after it.
        settled = previous and {row["status"] for polled in (before or {"": {"status": ""}}, previous) for row in polled.values()} == {"running"}
        _wait(10 if settled or not cm.own_controller(tables) else 2, tables)


def run():
    previous, member = {}, None
    while True:
        tables = cm.DB.load()
        cap = tables[CAP][0]
        if tables[MANAGER][0]["enabled"]:
            if cap["enabled"] and not (member and member.is_alive()):
                member = threading.Thread(target=_follow, daemon=True)
                member.start()
            try:
                _listen(tables)
            except ERRORS:
                _write("manager", status="listener unavailable")
                time.sleep(3)
        elif cap["enabled"]:
            if member:
                # Not longer: the controller can be on again before the CAP has noticed that it was off.
                member.join(1)
                if member.is_alive():
                    continue
                member = None
            try:
                previous = _poll_all(tables, previous)
            except ERRORS:
                _write("client", status="retrying")
            _wait(10, tables)
        else:
            (cm.RUN / "manager").unlink(missing_ok=True)
            # Briefly retain the worker lock across rapid disable/enable.
            time.sleep(1)
            fresh = cm.DB.load()
            if not fresh[CAP][0]["enabled"] and not fresh[MANAGER][0]["enabled"]:
                return


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    run()
