# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Client for paired ETSI GS QKD 014 key managers. Secret values stay in /run."""
import base64
import hashlib
import http.client
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import time

import openros_provider as provider
import openros_storage as storage
import openros_network as net

BASE = "system/keymat-provider"
SCHEMAS = {BASE: (provider.EDIT + " refresh flush", "*name type #key-size address #port kme-id certificate ca-certificate "
                  "peer-sae-id #cache-size hkdf-hash ?disabled requested-key-id !cache-state !total-keys-received "
                  "!key-ids !last-refresh !status")}
DEFAULTS = {BASE: {"disabled": True, "port": 443, "type": "qkd", "key-size": 32, "cache-size": 1,
                   "hkdf-hash": "none"}}
# A new router has one entry to fill in. Its ID is *1, which no other entry gets.
INITIAL = {BASE: [{"name": "default", "key-size": 0, "cache-size": 0, "hkdf-hash": "sha256"}]}
NEEDED = ("address", "kme-id", "certificate", "peer-sae-id")
HINTS = {BASE: "Use a private ETSI QKD 014 manager with mutual TLS. KME ID is the verified server name. "
         "Refresh fills a local RAM cache. The other end requests the same ID explicitly. Flush discards unused keys."}
CERTS = Path("/etc/openros/certs")
RUN = Path("/run/openros-keymat")
TOKEN = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,95}")
PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16","fc00::/7")))


def size(row):
    """The bytes of a key. A size of 0 means the usual one."""
    return row["key-size"] or 32


def room(row):
    """How many keys the cache of a manager holds."""
    return row["cache-size"] or 1


def complete(row):
    """An entry may wait for its manager. Until it has all of it, nothing asks for keys."""
    return all(row.get(key) for key in NEEDED)


def _validate(tables):
    if len(tables[BASE]) > 32:
        raise ValueError("Up to 32 key managers")
    for r in tables[BASE]:
        if r["type"] != "qkd" or r["hkdf-hash"] not in ("none", "sha256", "sha384", "sha512"):
            raise ValueError("Select qkd and a supported HKDF hash")
        if r.get("address") and ("%" in r["address"] or not any(ipaddress.ip_address(r["address"]) in block for block in PRIVATE)):
            raise ValueError("Use a private KME address")
        host = r.get("kme-id") or "none"
        if len(host) > 253 or not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                                      for label in host.split(".")):
            raise ValueError("Use the KME certificate hostname")
        for key in ("certificate", "ca-certificate", "peer-sae-id", "requested-key-id"):
            if r.get(key) and not TOKEN.fullmatch(r[key]):
                raise ValueError("Invalid certificate, SAE or key identifier")
        net.number(size(r), 32, 64)
        net.number(r["cache-size"], 0, 32)
        net.number(r["port"], 1, 65535)


DB = provider.Database("keymat", SCHEMAS, DEFAULTS, set(), _validate, initial=INITIAL)
validate_settings = DB.validate_settings


def issuer(name):
    """The stored CA that signed a stored certificate, or nothing."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    if not TOKEN.fullmatch(name):
        raise ValueError("Invalid certificate")
    own = x509.load_pem_x509_certificate((CERTS/(name + ".crt")).read_bytes())
    for path in sorted(CERTS.glob("*.crt")):
        try:
            other = x509.load_pem_x509_certificate(path.read_bytes())
            own.verify_directly_issued_by(other)
        except Exception:
            continue
        if path.stem != name and TOKEN.fullmatch(path.stem) and other.public_bytes(Encoding.DER) != own.public_bytes(Encoding.DER):
            return path.stem
    return ""


def _context(r):
    ctx = ssl.create_default_context(cafile=str(CERTS/(r["ca-certificate"] + ".crt")) if r.get("ca-certificate") else None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(CERTS/(r["certificate"]+".crt"), CERTS/(r["certificate"]+".key"))
    return ctx


def _ready(row):
    if not complete(row):
        raise ValueError("Give the key manager an address, a KME ID, a certificate and a peer SAE ID first")


def _ask(row, sae, operation, params=None):
    """One request to the manager. It is a query without params."""
    host = row["kme-id"]
    ctx = _context(row)
    conn = http.client.HTTPSConnection(host, row["port"], context=ctx, timeout=5)
    try:
        with socket.create_connection((row["address"], row["port"]), timeout=5) as sock:
            conn.sock = ctx.wrap_socket(sock, server_hostname=host)
            conn.auto_open = False
            conn.request("GET" if params is None else "POST", "/api/v1/keys/"+sae+"/"+operation,
                         None if params is None else json.dumps(params),
                         {"Content-Type": "application/json", "Accept": "application/json", "Connection": "close"})
            response = conn.getresponse()
            if response.status != 200:
                raise ValueError
            payload = response.read(65537)
            if len(payload) > 65536:
                raise ValueError
        return json.loads(payload)
    finally:
        conn.close()


STATUS = {"source_KME_ID": "source-kme-id", "target_KME_ID": "target-kme-id", "master_SAE_ID": "master-sae-id",
          "slave_SAE_ID": "slave-sae-id", "key_size": "key-size", "stored_key_count": "stored-key-count",
          "max_key_count": "max-key-count", "max_key_per_request": "max-key-per-request", "max_key_size": "max-key-size",
          "min_key_size": "min-key-size", "max_SAE_ID_count": "max-sae-id-count"}


def status(ref, sae=""):
    """What the manager says about the keys it shares with a peer."""
    row = next((r for r in DB.read(BASE) if r[".id"] == ref), None)
    if not row:
        raise ValueError("Select one key manager")
    if sae and not TOKEN.fullmatch(sae):
        raise ValueError("Invalid SAE identifier")
    _ready(row)
    try:
        answer = _ask(row, sae or row["peer-sae-id"], "status")
        return {name: str(answer[key])[:128] if key.endswith("ID") else net.number(answer[key], 0, 4294967295)
                for key, name in STATUS.items() if key in answer}
    except (ValueError, TypeError, KeyError, http.client.HTTPException, OSError):
        raise ValueError("The key manager gave no status") from None


def keys(row, count, others=(), ids=()):
    """Keys for somebody who asks for them: new ones, or those with these IDs. Nothing of them is kept here."""
    if row["disabled"]:
        raise ValueError("The key manager is disabled")
    _ready(row)
    if not all(map(TOKEN.fullmatch, (*others, *ids))) or len(others) > 16 or len(ids) > 128:
        raise ValueError("Invalid identifier")
    params = {"key_IDs": [{"key_ID": ident} for ident in ids]} if ids else {"number": count, "size": 8 * size(row)}
    if others:
        params["additional_slave_SAE_IDs"] = list(others)
    try:
        answer = _ask(row, row["peer-sae-id"], "dec_keys" if ids else "enc_keys", params)["keys"]
        found = [{"key-id": str(key["key_ID"])[:128], "key": str(key["key"])} for key in answer]
        for key in found:
            base64.b64decode(key["key"], validate=True)
        if not all(TOKEN.fullmatch(key["key-id"]) for key in found) or len(found) != (len(ids) or count):
            raise ValueError
        return found
    except (ValueError, TypeError, KeyError, http.client.HTTPException, OSError):
        raise ValueError("The key manager gave no key") from None


def _fetch(row, count):
    key_id = row.get("requested-key-id")
    operation = "dec_keys" if key_id else "enc_keys"
    params = {"key_IDs": [{"key_ID": key_id}]} if key_id else {"number": count, "size": 8*size(row)}
    try:
        keys = _ask(row, row["peer-sae-id"], operation, params)["keys"]
        if not isinstance(keys, list) or len(keys) != (1 if key_id else count):
            raise ValueError
        result = {}
        for key in keys:
            token, value = key["key_ID"], key["key"]
            raw = base64.b64decode(value, validate=True)
            if (not TOKEN.fullmatch(token) or token in result or key_id and token != key_id
                    or len(raw) != size(row) or raw in result.values()):
                raise ValueError
            result[token] = raw
        return result
    except (ValueError, TypeError, KeyError, http.client.HTTPException, OSError):
        raise ValueError("The authenticated KME could not provide the requested key material") from None


def _file(row):
    return RUN / row[".id"][1:]


def _binding(row):
    return hashlib.sha256(json.dumps({k:v for k,v in row.items() if k not in ("requested-key-id","cache-size")},
                                     sort_keys=True).encode()).hexdigest()


def _cache(row):
    try:
        state = json.loads(storage._read(_file(row), 65536))
        if state["binding"] == _binding(row):
            return state
    except FileNotFoundError:
        pass
    return {"binding": _binding(row), "keys": {}, "total": 0, "stamp": 0}


def _public(row):
    cached = _cache(row)
    return {**row, "cache-state": len(cached["keys"]), "key-ids": ",".join(cached["keys"]),
            "total-keys-received": cached["total"], "last-refresh": cached["stamp"],
            "status": "disabled" if row["disabled"] else "incomplete" if not complete(row) else "ready" if cached["keys"] else "empty"}


def available():
    with provider.locked(DB.name):
        return {(row["name"],token) for row in DB.load()[BASE] if not row["disabled"]
                for token in _cache(row)["keys"]}


def ppk(name, token):
    # Called only while the IPsec configuration is locked. A key can only
    # belong to one peer, including during updates and replay.
    with provider.locked(DB.name):
        row = next((r for r in DB.load()[BASE] if r["name"] == name and not r["disabled"]), None)
        if not row or token not in _cache(row)["keys"]:
            raise ValueError("Required postquantum key unavailable. Refresh the provider and select a paired ID")
        key = base64.b64decode(_cache(row)["keys"][token], validate=True)
        if len(key) != size(row):
            raise ValueError("Invalid cached key")
        if row["hkdf-hash"] != "none":
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF
            algorithm = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}[row["hkdf-hash"]]()
            key = HKDF(algorithm=algorithm, length=size(row), salt=None,
                       info=b"OpenROS IKEv2 PPK v1/" + token.encode("ascii")).derive(key)
        return key


def check_certificate(name):
    if any(name in (r.get("certificate"),r.get("ca-certificate")) for r in DB.read(BASE)):
        raise ValueError("Certificate referenced by a key material provider")


def boot():
    DB.load()


def read(path):
    with provider.locked(DB.name):
        return [_public(row) for row in DB.load()[path]]


def change(path, verb, attrs):
    import openros_ipsec as ipsec
    if verb == "refresh":
        if set(attrs) != {".id"}:
            raise ValueError("Select one key manager")
        with provider.locked(DB.name, wait=False):
            row = next((r for r in DB.load()[BASE] if r[".id"] == attrs[".id"] and not r["disabled"]), None)
            if not row:
                raise ValueError("Select an enabled provider")
            _ready(row)
            state = _cache(row)
            count = room(row) - len(state["keys"])
            if row.get("requested-key-id") in state["keys"]:
                return _public(row)
            if count<=0:
                if row.get("requested-key-id"):
                    raise ValueError("Flush unused keys or increase cache size before requesting another ID")
                return _public(row)
            keys = _fetch(row, count)
            for token, key in keys.items():
                val = base64.b64encode(key).decode()
                if token in state["keys"] or val in state["keys"].values():
                    raise ValueError("Manager returned duplicate key material")
                state["keys"][token] = val
            state.update(total=state["total"] + len(keys), stamp=int(time.time()))
            RUN.mkdir(mode=0o700, exist_ok=True)
            storage._write(_file(row), json.dumps(state).encode())
            result = _public(row)
        # Never acquire the IPsec lock while holding the provider lock.
        # Only resume peers whose exact previously configured ID just arrived.
        with ipsec._locked() as data:
            active = {p["name"] for p in data["tables"][ipsec.PEER] if not p["disabled"]}
            if data.get("enabled") and any(
                    i["peer"] in active and i.get("keymat-provider")==row["name"] and i["ppk-id"] in keys
                    for i in data["tables"][ipsec.IDENTITY]):
                ipsec._activate(data)
        return result
    with ipsec._locked() as data:
        ref = attrs.get(".id")
        old = next((r for r in DB.read(BASE) if r[".id"] == ref), None)
        in_use = {i.get("ppk-id") for i in data["tables"][ipsec.IDENTITY]
                  if old and i.get("keymat-provider") == old["name"]}
        if verb == "flush":
            if not old or set(attrs) != {".id"}:
                raise ValueError("Select one provider")
            with provider.locked(DB.name):
                state = _cache(old)
                state["keys"] = {k:v for k,v in state["keys"].items() if k in in_use}
                RUN.mkdir(mode=0o700, exist_ok=True)
                storage._write(_file(old), json.dumps(state).encode())
                return _public(old)
        def apply(new, previous):
            current = next((r for r in new[BASE] if r[".id"] == ref), None)
            if old and current and room(current) < len(_cache(old)["keys"]):
                raise ValueError("Flush unused key material first")
            if old and (not current or _binding(old) != _binding(current)):
                if in_use:
                    raise ValueError("Detach the IPsec identity before changing this provider")
                if current and not old["disabled"] and not current["disabled"]:
                    raise ValueError("Disable the provider before changing its KME")
            for row in new[BASE]:
                if not row["disabled"] and complete(row) and row not in previous[BASE]:
                    _context(row)
        result = DB.change(BASE, verb, attrs, apply=apply)
        if old and (verb=="remove" or _binding(old) != _binding(result)):
            _file(old).unlink(missing_ok=True)
        return result
