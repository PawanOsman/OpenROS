# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""OpenROS CAP controller. The transport is OpenROS-specific, not CAPWAP.

One CAP volunteers explicitly selected radios to one pinned controller. Both sides
default to disabled. An enrolled peer receives only its explicitly assigned AP
profile, never the controller's whole configuration or its private key.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import time

import openros_provider as provider
import openros_storage as storage
import openros_wifi as wifi
import openros_capsman_routeros as routeros
import openros_capsman_enrollment as enrollment
import openros_capsman_ap as direct_ap
from openros_dhcp import elapsed, mac
from openros_network import atomic, number

MANAGER = "interface/wifi/capsman"
CAP = "interface/wifi/cap"
RULE = "interface/wifi/provisioning"
REMOTE = MANAGER + "/remote-cap"
RADIO, INTERFACE, STATIONS = ("caps-man/" + key for key in ("radio", "interface", "registration-table"))
ALIASES = {"interface/wireless/cap": CAP, "caps-man/manager": MANAGER,
           "caps-man/provisioning": RULE, "caps-man/remote-cap": REMOTE}
PROFILES = {"caps-man/" + key: wifi.BASE + "/" + key
            for key in ("channel", "security", "configuration", "datapath", "access-list")}
PROFILES[wifi.RATES] = wifi.RATES
SINGLE = {CAP, MANAGER, "interface/wireless/cap", "caps-man/manager"}
CLEARS = {RULE, "caps-man/provisioning", *PROFILES}
SECRET_FIELDS = {"caps-man/security": {"passphrase"}, "caps-man/configuration": {"passphrase"}}
COMMON = "?enabled identity certificate #port !public-certificate !fingerprint !status"
SCHEMAS = {
    MANAGER: ("set", COMMON + " listen-address interfaces !require-peer-certificate !connected-caps"),
    CAP: ("set", COMMON + " interfaces radio-mac capsman-addresses peer-certificate bridge ?allow-provision "
          "capsman-names capsman-certificate-common-names !running-radios !radio-status "
          "!current-capsman-identity !current-capsman-address !locked-capsman-common-name !configuration !last-contact"),
    REMOTE: (provider.EDIT + " provision", "*identity *radio-mac *peer-certificate ?disabled comment "
             "!address !state !base-mac !common-name !uptime !connected-time !radios !configuration !interface"),
    RULE: (provider.EDIT + " move", "radio-mac action master-configuration identity-regexp common-name-regexp "
           "address-ranges supported-bands supported-hw-caps ?disabled comment"),
    RADIO: ("provision", "!radio-mac !remote-cap-name !remote-cap-identity !interface !state !bands !hw-caps"),
    INTERFACE: ("", "!mac-address !radio-mac !radio-name !configuration !current-state !current-channel "
                "!current-rate-set !current-basic-rate-set !current-registered-clients !current-authorized-clients"),
    STATIONS: ("", "!interface !mac-address !remote-cap-identity !tx-rate !rx-rate !rx-signal !uptime "
               "!tx-rx-packets !tx-rx-bytes !authorized"),
}
HINTS = {
    MANAGER: "OpenROS mutual TLS controller. Select one local listen address and interface. "
             "Set certificate=auto to create a local identity. Exchange public certificates out of band before enabling.",
    CAP: "OpenROS CAP. Set certificate=auto and exchange public certificates. Pin a single controller IP and "
         "certificate. With the address 127.0.0.1 the controller of this router is used, and no certificate is needed. Pair up to four interfaces with a matching list of radio MACs. Allow Provision authorizes AP activation. "
         "Bridge must match the controller datapath exactly. The assignment expires after 90 seconds offline.",
    REMOTE: "Enroll each CAP by identity, radio MAC and public certificate. Enable the peer and a matching "
            "provisioning rule separately. Provision requests a fresh application at the next poll.",
    RULE: "Use a radio MAC or 00:00:00:00:00:00 for any enrolled radio. Rules match in list order. "
          "Restrict by identity, certificate common name, source CIDRs, or 2ghz-g and 5ghz-a capabilities. "
          "All requested hardware capabilities must appear in the enrolled radio's reported hw-caps list. "
          "New rules start disabled. Only create-enabled or create-dynamic-enabled starts a leased AP.",
    RADIO: "Radio identity and interface observed through an authenticated CAP session.",
    INTERFACE: "Live radio state reported by enrolled CAPs. Rate columns show explicit legacy rates applied "
               "by hostapd. Blank values use the driver's defaults.",
    STATIONS: "Stations reported by active OpenROS CAPs. Each radio reports up to 128 stations.",
}
for alias, original in ALIASES.items():
    SCHEMAS[alias], HINTS[alias] = SCHEMAS[original], HINTS[original]
for alias, original in PROFILES.items():
    SCHEMAS[alias] = wifi.SCHEMAS[original]
    HINTS[alias] = "Shared WiFi profile. " + wifi.HINTS.get(original, "")
SCHEMAS[wifi.RADIO] = ("provision", wifi.SCHEMAS[wifi.RADIO][1]+" !remote-cap-name !remote-cap-identity !state")
HINTS[wifi.RADIO] = "Local and enrolled remote radios. Provision applies only to an enrolled remote CAP."
BINDING = "caps-man/manager/interface"
SINGLE.add(BINDING)
SCHEMAS[BINDING] = ("set", "interfaces listen-address !enabled !status")
HINTS[BINDING] = "Shares the listener and interface with the OpenROS CAP manager."
SCHEMAS.update(routeros.SCHEMAS)
HINTS.update(routeros.HINTS)
SECRET_FIELDS.update(routeros.SECRET_FIELDS)
SCHEMAS.update(enrollment.SCHEMAS)
HINTS.update(enrollment.HINTS)
SECRET_FIELDS.update(enrollment.SECRET_FIELDS)
SCHEMAS.update(direct_ap.SCHEMAS)
HINTS.update(direct_ap.HINTS)
SECRET_FIELDS.update(direct_ap.SECRET_FIELDS)

DEFAULTS = {
    MANAGER: {"enabled": False, "identity": "controller", "port": 15246, "certificate": "",
              "listen-address": "", "interfaces": ""},
    CAP: {"enabled": False, "identity": "cap", "port": 15246, "certificate": "", "peer-certificate": "",
          "capsman-addresses": "", "interfaces": "", "radio-mac": "", "allow-provision": False, "bridge": ""},
    REMOTE: {"disabled": True},
    RULE: {"disabled": True, "radio-mac": "00:00:00:00:00:00", "action": "create-enabled", "master-configuration": ""},
}
CERTS, RUN = Path("/etc/openros/certs"), Path("/run/openros-capsman")
AGENT = Path(__file__).with_name("openros_capsman_agent.py")
LEASE = 90


def _certificate(value, role):
    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    try:
        der = base64.b64decode(value, validate=True)
        cert = x509.load_der_x509_certificate(der)
        if len(value) > 1024 or base64.b64encode(der).decode() != value:
            raise ValueError
        if cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            raise ValueError
        expected = ExtendedKeyUsageOID.CLIENT_AUTH if role == CAP else ExtendedKeyUsageOID.SERVER_AUTH
        if expected not in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:
            raise ValueError
        return cert
    except (TypeError, ValueError, x509.ExtensionNotFound, x509.DuplicateExtension):
        raise ValueError("Expected an OpenROS public certificate for the remote role") from None


def _generate(role):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID
    prefix = "openros-cap" if role == CAP else "openros-capsman"
    name = prefix + "-" + secrets.token_hex(5)
    cert, key = CERTS / (name + ".crt"), CERTS / (name + ".key")
    CERTS.mkdir(parents=True, mode=0o700, exist_ok=True)
    with Path("/run/openros-certs.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if any(p.exists() or p.is_symlink() for p in (cert, key)):
            raise ValueError("Certificate already exists")
        secret = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
        purpose = ExtendedKeyUsageOID.CLIENT_AUTH if role == CAP else ExtendedKeyUsageOID.SERVER_AUTH
        now = datetime.now(timezone.utc)
        signed = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(secret.public_key())
                  .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
                  .not_valid_after(now + timedelta(days=730))
                  .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                  .add_extension(x509.ExtendedKeyUsage([purpose]), critical=True)
                  .sign(secret, hashes.SHA256()))
        storage._write(key, secret.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
        try:
            storage._write(cert, signed.public_bytes(serialization.Encoding.PEM))
        except Exception:
            key.unlink(missing_ok=True)
            raise
    return name


def _local(role, row):
    name = provider.label(row["certificate"])
    raw = storage._read(CERTS / (name + ".crt"), 131072)
    der = ssl.PEM_cert_to_DER_cert(raw.decode("ascii"))
    public = base64.b64encode(der).decode("ascii")
    return public, _certificate(public, role)


def _info(role, row):
    if not row.get("certificate"):
        return {}
    try:
        public, _ = _local(role, row)
    except (OSError, ValueError):
        return {"status": "certificate unavailable"}
    return {"public-certificate": public, "fingerprint": hashlib.sha256(base64.b64decode(public)).hexdigest()}


def tls_context(tables, role):
    row = tables[role][0]
    _, cert = _local(role, row)
    from openros_x509 import valid_at
    if not valid_at(cert, datetime.now(timezone.utc)):
        raise ValueError("Local CAP certificate is not currently valid")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if role == MANAGER else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if role == CAP:
        # The address is an IP, and the exact DER leaf is pinned at both
        # ends. No public CA or name-based trust is accepted.
        ctx.check_hostname = False
    else:
        ctx.num_tickets = 0
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.set_alpn_protocols(["openros-cap/1"])
    own = CERTS / row["certificate"]
    ctx.load_cert_chain(str(own) + ".crt", str(own) + ".key", password=lambda: b"")
    peers = [row] if role == CAP else [r for r in tables[REMOTE] if not r["disabled"]]
    for public in {r["peer-certificate"] for r in peers}:
        ctx.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(base64.b64decode(public)))
    return ctx


ANY_RADIO = "00:00:00:00:00:00"
BANDS = {"2ghz-g", "5ghz-a"}


def _items(value, limit=8):
    items = [s.strip() for s in value.split(",")] if value else []
    if len(items) > limit or len(items) != len(set(items)) or "" in items:
        raise ValueError("Invalid or duplicate CAP list entries")
    return items


def local_radios(cap):
    devices, addresses = _items(cap["interfaces"], 4), _items(cap["radio-mac"], 4)
    if any(not wifi.IFNAME.fullmatch(d) or d in ("lo", "all", "default", cap["bridge"]) for d in devices):
        raise ValueError("Select dedicated WiFi interfaces")
    if any(mac(addr) != addr for addr in addresses):
        raise ValueError("Expected normalized radio MAC addresses")
    if cap["enabled"] and (not devices or len(devices) != len(addresses)):
        raise ValueError("Pair each interface with a radio MAC, in the same order")
    return [dict(cap, interfaces=dev, **{"radio-mac": addr}) for dev, addr in zip(devices, addresses)]


def _networks(rule):
    return [ipaddress.ip_network(s) for s in _items(rule.get("address-ranges", ""), 16)]


def _matches(rule, identity, cn):
    from openros_script import ScriptError, safe_match
    ok = True
    for key, text in (("identity-regexp", identity), ("common-name-regexp", cn)):
        pattern = rule.get(key)
        if pattern:
            if len(pattern) > 128:
                raise ValueError("CAP regular expression too long")
            try:
                ok = safe_match(text, pattern) and ok
            except ScriptError:
                raise ValueError("Invalid CAP match expression") from None
    return ok


def matching_rule(tables, peer, source, cn, bands, hardware=()):
    for rule in tables[RULE]:
        if rule["disabled"] or rule["radio-mac"] not in (ANY_RADIO, peer["radio-mac"]):
            continue
        networks = _networks(rule)
        if networks and not any(ipaddress.ip_address(source) in n for n in networks):
            continue
        if not set(_items(rule.get("supported-bands", ""))).issubset(bands):
            continue
        if not set(_items(rule.get("supported-hw-caps", ""), len(wifi.HW_CAPS))).issubset(hardware):
            continue
        if _matches(rule, peer["identity"], cn):
            return rule
    return None


def own_controller(tables):
    """Whether the CAP of this router reports to the controller of this router."""
    cap, manager = tables[CAP][0], tables[MANAGER][0]
    if not (cap["enabled"] and manager["enabled"] and cap["capsman-addresses"]):
        return False
    address = ipaddress.ip_address(cap["capsman-addresses"])
    return address.is_loopback or address == ipaddress.ip_address(manager["listen-address"])


def _pair(tables, previous, _):
    """The CAP and the controller of one router are in the same hands. Each gets the certificate of the other, and the
    radios leave the list of CAPs when CAP is turned off."""
    cap, manager = tables[CAP][0], tables[MANAGER][0]
    if cap["enabled"] and manager["enabled"] and not cap["capsman-addresses"]:
        cap["capsman-addresses"] = "127.0.0.1"
    if own_controller(previous):
        public = _local(CAP, previous[CAP][0])[0]
        tables[REMOTE] = [r for r in tables[REMOTE] if r["peer-certificate"] != public]
    if own_controller(tables):
        cap["certificate"] = cap["certificate"] or _generate(CAP)
        if cap["identity"] == DEFAULTS[CAP]["identity"]:
            cap["identity"] = provider.label(re.sub(r"[^A-Za-z0-9_.-]", "-", socket.gethostname())[:63])
        cap.update({"peer-certificate": _local(MANAGER, manager)[0], "allow-provision": True})
        public, known = _local(CAP, cap)[0], {r["radio-mac"] for r in tables[REMOTE]}
        tables[REMOTE].extend({".id": "*" + secrets.token_hex(4).upper(), "disabled": False, "identity": cap["identity"],
                               "radio-mac": address, "peer-certificate": public}
                              for address in _items(cap["radio-mac"], 4) if address not in known)


@contextmanager
def renaming(old, new):
    """The rules follow a configuration to its new name."""
    with provider.locked("capsman"):
        yield
        data = DB.load()
        rules = [rule for rule in data[RULE] if rule["master-configuration"] == old]
        if rules:
            for rule in rules:
                rule["master-configuration"] = new
            storage._write(DB.path, (json.dumps({"schema": 1, "tables": data}, sort_keys=True) + "\n").encode())


def _validate(tables):
    for role, key in ((CAP, "capsman-addresses"), (MANAGER, "listen-address")):
        row = tables[role][0]
        number(row["port"], 1024, 65535)
        provider.label(row["identity"])
        if row["certificate"] or row["enabled"]:
            provider.label(row["certificate"])
        if row[key] or row["enabled"]:
            address = ipaddress.ip_address(row[key])
            if (address.is_unspecified or address.is_loopback and role != CAP or address.is_multicast or address.is_link_local
                    or "%" in row[key] or getattr(address, "ipv4_mapped", None)):
                raise ValueError("Use one unicast management address")
        if role == MANAGER and (row["interfaces"] or row["enabled"]):
            if not wifi.IFNAME.fullmatch(row["interfaces"]) or row["interfaces"] in ("all", "lo", "default"):
                raise ValueError("Choose one dedicated interface")
        if role == CAP:
            local_radios(row)
            for attr in ("capsman-names", "capsman-certificate-common-names"):
                for value in _items(row.get(attr, "")):
                    provider.label(value)
            if row["peer-certificate"] or row["enabled"]:
                _certificate(row["peer-certificate"], MANAGER)
            if row["bridge"] and (not wifi.IFNAME.fullmatch(row["bridge"])
                                  or row["bridge"] in ("lo", "all", row["interfaces"])):
                raise ValueError("Select one separate local bridge")
    for path in (REMOTE, RULE):
        rows = tables[path]
        if len(rows) > 128 or path == REMOTE and len({r["radio-mac"] for r in rows}) != len(rows):
            raise ValueError("Use up to 128 rules or unique enrolled radio MAC addresses")
        for row in rows:
            if not (path == RULE and row["radio-mac"] == ANY_RADIO) and mac(row["radio-mac"]) != row["radio-mac"]:
                raise ValueError("Expected normalized radio MAC")
            if path == REMOTE:
                provider.label(row["identity"])
                _certificate(row["peer-certificate"], CAP)
            else:
                if row["action"] not in ("create-enabled", "create-dynamic-enabled", "create-disabled", "none"):
                    raise ValueError("Unknown provisioning action")
                _matches(row, "", "")
                _networks(row)
                if not set(_items(row.get("supported-bands", ""))) <= BANDS:
                    raise ValueError("Supported bands are 2ghz-g and 5ghz-a")
                if set(_items(row.get("supported-hw-caps", ""), len(wifi.HW_CAPS))) - wifi.HW_CAPS.keys():
                    raise ValueError("Choose supported hardware capabilities from " + ",".join(wifi.HW_CAPS))
                if row["action"] != "none":
                    provider.label(row["master-configuration"])
    identities, certificates = {}, {}
    for row in tables[REMOTE]:
        identity, certificate = row["identity"], row["peer-certificate"]
        if (identities.setdefault(identity, certificate) != certificate
                or certificates.setdefault(certificate, identity) != identity):
            raise ValueError("Each CAP identity must use one unique public certificate across all radios")
    if len(identities) > 64:
        raise ValueError("Up to 64 enrolled CAPs are supported")


DB = provider.Database("capsman", SCHEMAS, DEFAULTS, {CAP, MANAGER}, _validate)
validate_settings = DB.validate_settings


def snapshot(name):
    try:
        return json.loads((RUN / name).read_text())
    except FileNotFoundError:
        return {}


def peer_file(peer):
    return "peer-" + peer[".id"][1:]


def state(peer):
    sample = snapshot(peer_file(peer))
    if (peer["disabled"] or sample.get("identity") != peer["identity"]
            or sample.get("radio-mac") != peer["radio-mac"] or time.monotonic() - sample.get("seen", -100) > LEASE):
        return {}
    return sample


def _peers(tables, path):
    rows = []
    for peer in tables[REMOTE]:
        live = state(peer) if tables[MANAGER][0]["enabled"] else {}
        status = live.get("status", "disabled" if peer["disabled"] else "offline")
        ident, radio, rid = peer["identity"], peer["radio-mac"], peer[".id"]
        dev, config = live.get("interface", ""), live.get("configuration", "")
        stations = live.get("stations", [])
        if path == REMOTE:
            row = {**peer, "base-mac": radio, "interface": dev, "state": status, "radios": int(bool(live)),
                   "configuration": config, "address": live.get("address", "")}
            if live:
                row.update({"connected-time": live["since-text"], "common-name": live["common-name"],
                            "uptime": elapsed(int(time.monotonic() - live["since"]))})
            rows.append(row)
        elif live and path == RADIO:
            rows.append({".id": rid, "radio-mac": radio, "remote-cap-name": ident, "remote-cap-identity": ident,
                         "interface": dev, "state": status, "bands": ",".join(live.get("bands", [])),
                         "hw-caps": ",".join(live.get("hw-caps", []))})
        elif live and path == INTERFACE:
            rows.append({".id": rid, "radio-mac": radio, "mac-address": radio, "radio-name": ident,
                         "current-state": status, "configuration": config, "current-channel": live.get("frequency", ""),
                         "current-rate-set": live.get("current-rate-set", ""),
                         "current-basic-rate-set": live.get("current-basic-rate-set", ""),
                         "current-registered-clients": len(stations),
                         "current-authorized-clients": sum(s.get("authorized") == "yes" for s in stations)})
        elif live and path == STATIONS:
            for client in stations:
                rows.append({**client, ".id": wifi._id(rid, client["mac-address"]),
                             "remote-cap-identity": ident, "interface": dev})
    return rows


def read(path):
    if path in direct_ap.SCHEMAS:
        return direct_ap.read(path)
    if path in enrollment.SCHEMAS:
        return enrollment.read(path)
    if path in routeros.SCHEMAS:
        return routeros.read(path)
    if path == wifi.RADIO:
        rows = wifi.read(path)
        local = {row["radio-mac"] for row in rows}
        return [*rows, *(row for row in read(RADIO) if row["radio-mac"] not in local)]
    if path == BINDING:
        return [{k:v for k,v in read(MANAGER)[0].items() if k in (".id","interfaces","listen-address","enabled","status")}]
    if path in PROFILES:
        return wifi.read(PROFILES[path])
    path = ALIASES.get(path, path)
    if path not in SCHEMAS:
        raise ValueError("Unknown CAP menu")
    with provider.locked("capsman"):
        tables = DB.load()
        if path in (MANAGER, CAP):
            row = tables[path][0]
            live = snapshot("manager" if path == MANAGER else "client")
            recent = time.monotonic() - live.get("seen", -100) < LEASE
            row["status"] = live["status"] if row["enabled"] and recent else "waiting" if row["enabled"] else "disabled"
            if path == MANAGER:
                row["require-peer-certificate"] = True
                row["connected-caps"] = len({r["identity"] for r in tables[REMOTE] if state(r)}) if row["enabled"] else 0
            elif recent and row["enabled"]:
                row.update({k: v for k, v in live.items() if k in ("current-capsman-address", "current-capsman-identity",
                            "locked-capsman-common-name", "configuration", "last-contact", "running-radios", "radio-status")})
            return [{**row, **_info(path, row)}]
        if path == RULE:
            return tables[RULE]
        return _peers(tables, path)


def _prepare(path, attrs):
    if path == RULE and attrs.get("radio-mac") == "":
        attrs["radio-mac"] = ANY_RADIO
    if attrs.get("radio-mac"):
        if path == CAP:
            attrs["radio-mac"] = ",".join(mac(value) for value in _items(attrs["radio-mac"], 4))
        elif not (path == RULE and attrs["radio-mac"] == ANY_RADIO):
            attrs["radio-mac"] = mac(attrs["radio-mac"])
    if path in (CAP, MANAGER) and attrs.get("certificate") == "auto":
        attrs["certificate"] = _generate(path)


def _apply(tables, previous):
    for role in (MANAGER, CAP):
        old, current = previous[role][0], tables[role][0]
        paired = role == CAP and own_controller(tables) and not own_controller(previous)
        if old["enabled"] and current["enabled"] and old != current and not paired:
            raise ValueError("Disable CAP or manager before changing its connection settings")
        if current["enabled"] and (current != old or role == MANAGER and previous[REMOTE] != tables[REMOTE]):
            try:
                tls_context(tables, role)
            except (OSError, ValueError):
                raise ValueError("Check CAP certificate, private key, peer enrollment and clock") from None
        if role == CAP and current["enabled"] and not old["enabled"]:
            with wifi._locked() as data:
                available, physical = wifi._radios(), set()
                for selection in local_radios(current):
                    dev = selection["interfaces"]
                    radio = available.get(wifi._id(dev, selection["radio-mac"]))
                    if (not radio or any(r["name"] == dev for r in data["interfaces"])
                            or wifi.ports.station_assigned(data, dev) or radio["radio"] in physical):
                        raise ValueError("Select an unassigned interface and MAC for each distinct physical WiFi radio")
                    physical.add(radio["radio"])
    for rule in tables[RULE]:
        if rule not in previous[RULE] and not rule["disabled"] and rule["action"] != "none":
            if not any(r["name"] == rule["master-configuration"] and not r["disabled"] for r in wifi.read(wifi.CONFIG)):
                raise ValueError("Choose an enabled master configuration")


def change(path, verb, attrs):
    if path in direct_ap.SCHEMAS:
        return direct_ap.change(path, verb, attrs)
    if path in enrollment.SCHEMAS:
        return enrollment.change(path, verb, attrs)
    if path in routeros.SCHEMAS:
        return routeros.change(path, verb, attrs)
    if path == wifi.RADIO:
        remote, ref = read(RADIO), attrs.get(".id")
        address = next((r["radio-mac"] for r in wifi.read(path) if r[".id"] == ref), None)
        attrs = {**attrs, ".id": next((r[".id"] for r in remote if r["radio-mac"] == address), ref)}
        if verb != "provision" or not any(r[".id"] == attrs[".id"] for r in remote):
            raise ValueError("Choose a radio that a CAP offers now")
        return change(RADIO,verb,attrs)
    if path == BINDING:
        if verb != "set" or attrs.keys() - {".id","interfaces","listen-address"}:
            raise ValueError("Change the manager interface or listen address")
        change(MANAGER,verb,attrs)
        return read(BINDING)[0]
    if path in PROFILES:
        return wifi.change(PROFILES[path], verb, attrs, menu="caps-man")
    path = ALIASES.get(path, path)
    if path not in SCHEMAS or verb not in SCHEMAS[path][0].split():
        raise ValueError("Unsupported CAP action")
    RUN.mkdir(mode=0o700, parents=True, exist_ok=True)
    if verb == "provision":
        with provider.locked("capsman"):
            tables = DB.load()
            row = next((r for r in tables[REMOTE] if r[".id"] == attrs.get(".id") and not r["disabled"]), None)
            if not row or attrs.keys() != {".id"}:
                raise ValueError("Select an enabled remote CAP")
            if not any(not r["disabled"] and r["radio-mac"] in (ANY_RADIO, row["radio-mac"]) for r in tables[RULE]):
                raise ValueError("Enable a matching provisioning rule first")
            atomic(RUN / (peer_file(row) + ".revision"), json.dumps({"revision": secrets.token_hex(8)}))
            return {".id": row[".id"], "status": "queued for next poll"}
    if verb == "move":
        current = next((r for r in DB.read(RULE) if r[".id"] == attrs.get(".id")), None)
        if path != RULE or not current or attrs.keys() != {".id", "destination"}:
            raise ValueError("Select a rule and a destination or end")
        return DB.change(RULE, "set", {".id": current[".id"], "disabled": current["disabled"]}, apply=_apply,
                         linked=lambda tables, _, row: wifi._move(tables[RULE], row, attrs["destination"]))
    if path in (CAP, MANAGER) and attrs.get("certificate") == "auto" and DB.read(path)[0]["certificate"]:
        raise ValueError("Detach the current certificate before generating another")
    result = DB.change(path, verb, attrs, prepare=_prepare, apply=_apply, linked=_pair if path in (CAP, MANAGER) else None)
    with provider.locked("capsman"):
        if path == REMOTE and verb != "add":
            for suffix in ("", ".revision"):
                (RUN / (peer_file(result) + suffix)).unlink(missing_ok=True)
        if path == CAP and not DB.load()[CAP][0]["enabled"]:
            wifi.cap_release()
            (RUN / "client").unlink(missing_ok=True)
    boot()
    if path in (MANAGER, CAP):
        result.update(_info(path, result))
    return result


def check(attrs):
    """Whether a rule with these values can work. Nothing is saved."""
    with provider.locked("capsman"):
        tables = DB.load()
    attrs = dict(attrs)
    _prepare(RULE, attrs)
    row = {".id": "*0", **DEFAULTS[RULE], **attrs}
    _validate({**tables, RULE: [*tables[RULE], row]})
    if not row["disabled"] and row["action"] != "none" and not any(
            r["name"] == row["master-configuration"] and not r["disabled"] for r in wifi.read(wifi.CONFIG)):
        raise ValueError("Choose an enabled master configuration")


def boot():
    if not DB.path.is_file():
        return
    with provider.locked("capsman"):
        tables = DB.load()
        if any(tables[path][0]["enabled"] for path in (CAP, MANAGER)):
            RUN.mkdir(mode=0o700, exist_ok=True)
            if tables[CAP][0]["enabled"]:
                provider.worker(AGENT.with_name("openros_capsman_watch.py"), "capsman-watch")
            provider.worker(AGENT, "capsman")
