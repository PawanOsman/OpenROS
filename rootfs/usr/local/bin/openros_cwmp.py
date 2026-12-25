# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Outbound CWMP 1.0 sessions for the OpenROS InternetGatewayDevice model."""
from datetime import datetime, timezone
from http.client import HTTPSConnection
from http.cookies import SimpleCookie
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import sys
import time
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET

import openros_packages as packages
import openros_provider as provider
import openros_storage as storage

PATH = "tr069-client"
SINGLE = {PATH}
SCHEMAS = {PATH: ("set reset-tr069-config", "?enabled acs-url username password ?periodic-inform-enabled "
                  "?connection-request-enabled connection-request-url connection-request-address "
                  "connection-request-username connection-request-password !request-key-set !parameter-key "
                  "#periodic-inform-interval provisioning-code client-certificate serial-number "
                  "!last-inform !last-session-error !retry-count !status")}
SECRET_FIELDS = {PATH: {"password","connection-request-password"}}
HINTS = {PATH: "HTTPS CWMP. Optional connection requests use the router's HTTPS listener at /cwmp/request. "
               "Set its advertised HTTPS URL, a single ACS source IP and separate Digest credentials. "
               "Use a unique random password of at least 16 characters. Requests trigger an outbound Inform only."}
DEFAULTS = {PATH: {"enabled": False, "acs-url": "", "username": "", "password": "",
                   "periodic-inform-enabled": True, "periodic-inform-interval": 86400,
                   "provisioning-code": "", "client-certificate": "", "serial-number": ""}}
STATUS = Path("/run/openros-cwmp.json")
REQUEST = Path("/run/openros-cwmp-request.json")
REALM = "OpenROS-CWMP"
URI = "/cwmp/request"
SOAP = "{http://schemas.xmlsoap.org/soap/envelope/}"
ENC = "{http://schemas.xmlsoap.org/soap/encoding/}"
CWMP = "{urn:dslforum-org:cwmp-1-0}"
XSI = "{http://www.w3.org/2001/XMLSchema-instance}"
ROOT = "InternetGatewayDevice."
INFO = ROOT + "DeviceInfo."
MGMT = ROOT + "ManagementServer."
WRITABLE = {MGMT+"PeriodicInformEnable": "periodic-inform-enabled",
            MGMT+"PeriodicInformInterval": "periodic-inform-interval",
            INFO+"ProvisioningCode": "provisioning-code"}
METHODS = ("GetRPCMethods", "GetParameterNames", "GetParameterValues", "SetParameterValues")
for prefix, ns in (("soap", SOAP), ("soapenc", ENC), ("xsi", XSI), ("cwmp", CWMP)):
    ET.register_namespace(prefix, ns[1:-1])


def _validate(tables):
    r = tables[PATH][0]
    if r["enabled"] and (not r["acs-url"] or not r["serial-number"]):
        raise ValueError("CWMP needs an HTTPS ACS URL and serial number")
    if r["acs-url"]:
        u = urlsplit(r["acs-url"])
        if (u.scheme != "https" or not u.hostname or u.username is not None or u.password is not None
                or u.query or u.fragment or u.port == 0 or "\\" in u.netloc
                or not re.fullmatch(r"[!-~]+", r["acs-url"])):
            raise ValueError("Specify an HTTPS ACS URL without credentials, queries or fragments")
    if not 1 <= r["periodic-inform-interval"] <= 0xffffffff:
        raise ValueError("Periodic Inform interval must be at least one second")
    if (":" in r["username"] or len(r["username"]) > 256 or len(r["password"]) > 256
            or r["password"] and not r["username"] or len(r["provisioning-code"]) > 64):
        raise ValueError("Invalid ACS credentials or provisioning code")
    for key in ("client-certificate", "serial-number"):
        if r[key]:
            provider.label(r[key])
    if r.get("connection-request-enabled") or r.get("connection-request-url"):
        url = r.get("connection-request-url","")
        target = urlsplit(url)
        if (target.scheme!="https" or not target.hostname or target.username is not None or
                target.path!=URI or target.query or target.fragment or target.port==0 or
                "\\" in url or not re.fullmatch(r"[!-~]+",url)):
            raise ValueError("Enter an HTTPS URL ending in /cwmp/request")
    if r.get("connection-request-enabled") or r.get("connection-request-address"):
        addr = ipaddress.ip_address(r.get("connection-request-address",""))
        if addr.is_multicast or addr.is_unspecified or addr.is_loopback or "%" in str(addr):
            raise ValueError("Use one unicast ACS address")
    if r.get("connection-request-username"):
        provider.label(r["connection-request-username"])
    if r.get("connection-request-password") and not re.fullmatch("[a-f0-9]{64}",r["connection-request-password"]):
        raise ValueError("Invalid stored connection request verifier")
    if r.get("connection-request-enabled") and not (r.get("connection-request-password") and r.get("connection-request-username")):
        raise ValueError("Configure inbound credentials before enabling connection requests")
    if len(r.get("parameter-key",""))>32:
        raise ValueError("ParameterKey is limited to 32 characters")


DB = provider.Database("cwmp", {PATH:("set",SCHEMAS[PATH][1].replace("!parameter-key","parameter-key"))},
                       DEFAULTS, SINGLE, _validate, secrets_map=SECRET_FIELDS)
validate_settings = DB.validate_settings


def _context(r):
    from openros_crl import context
    ctx = context("tr069")
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if r["client-certificate"]:
        base = "/etc/openros/certs/" + provider.label(r["client-certificate"])
        ctx.load_cert_chain(base + ".crt", base + ".key", password="")
    return ctx


def _status():
    try:
        return json.loads(storage._read(STATUS))
    except (FileNotFoundError, ValueError):
        return {}


def read(path):
    packages.require(PATH)
    with provider.locked("cwmp"):
        config = DB.load()[path][0]
        row = DB.public(path,config)
        row["request-key-set"] = bool(config.get("connection-request-password"))
    data = _status() if row["enabled"] else {}
    row.update({"last-inform": data.get("last-inform", ""), "retry-count": data.get("retry-count", 0),
                "last-session-error": data.get("last-session-error", ""),
                "status": data.get("status", "starting" if row["enabled"] else "disabled")})
    return [row]


def _apply(t, old):
    row = t[PATH][0]
    before = old[PATH][0]
    if (before["acs-url"] and (row["acs-url"], row["username"]) !=
            (before["acs-url"], before["username"]) and
            (before["password"] and row["password"] == before["password"] or
             before["client-certificate"] and row["client-certificate"] == before["client-certificate"])):
        raise ValueError("Clear the ACS credentials before changing the ACS endpoint or account")
    if row["enabled"]:
        _context(row)
        provider.worker(__file__, "cwmp")
    elif old[PATH][0]["enabled"]:
        STATUS.unlink(missing_ok=True)


def change(path, verb, attrs):
    packages.require(PATH)
    if verb == "reset-tr069-config":
        # Everything goes at once, so no secret can end up at another server.
        with provider.locked("cwmp"):
            for file in (DB.path, STATUS, REQUEST):
                file.unlink(missing_ok=True)
        return None
    def prepare(_, values):
        before = DB.load()[PATH][0]
        field = "connection-request-password"
        if values.get(field):
            username = values.get("connection-request-username",before.get("connection-request-username",""))
            if not username or not 16<=len(values[field])<=128 or values[field]==values.get("password",before["password"]):
                raise ValueError("Set a request username and a separate 16–128 character password")
            values[field] = _sha(f"{username}:{REALM}:{values[field]}")
        elif before.get(field) and field not in values and any(values.get(k,before.get(k))!=before.get(k)
                for k in ("connection-request-username","connection-request-address","connection-request-url","acs-url")):
            raise ValueError("Re-enter the request password when changing its account or endpoint")
        if values.get("enabled") and not values.get("serial-number", DB.load()[PATH][0]["serial-number"]):
            values["serial-number"] = secrets.token_hex(12)
    return DB.change(path, verb, attrs, prepare=prepare, apply=_apply)


def boot():
    if DB.path.exists() and packages.enabled(PATH):
        with provider.locked("cwmp"):
            t = DB.load()
            _apply(t, t)


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parameters(r):
    version = Path("/etc/openros/version")
    return {INFO+"Manufacturer": ("string", "OpenROS"), INFO+"ManufacturerOUI": ("string", "020000"),
            INFO+"ProductClass": ("string", "OpenROS"), INFO+"SerialNumber": ("string", r["serial-number"]),
            INFO+"HardwareVersion": ("string", os.uname().machine),
            INFO+"SoftwareVersion": ("string", version.read_text().strip() if version.is_file() else "OpenROS"),
            INFO+"ProvisioningCode": ("string", r["provisioning-code"]),
            INFO+"UpTime": ("unsignedInt", str(int(float(Path("/proc/uptime").read_text().split()[0])))),
            MGMT+"ParameterKey":("string",r.get("parameter-key","")),
            MGMT+"ConnectionRequestURL":("string",r["connection-request-url"] if r.get("connection-request-enabled") else ""),
            MGMT+"PeriodicInformEnable": ("boolean", "1" if r["periodic-inform-enabled"] else "0"),
            MGMT+"PeriodicInformInterval": ("unsignedInt", str(r["periodic-inform-interval"]))}


def _add(node, key, value=None, attrs=None):
    item = ET.SubElement(node, key, attrs or {})
    if value is not None:
        item.text = str(value)
    return item


def _envelope(method, identifier):
    env = ET.Element(SOAP+"Envelope", {"xmlns:xsd": "http://www.w3.org/2001/XMLSchema"})
    if identifier is not None:
        _add(_add(env, SOAP+"Header"), CWMP+"ID", identifier, {SOAP+"mustUnderstand": "1"})
    return env, _add(_add(env, SOAP+"Body"), method)


def _array(node, key, kind, size):
    return _add(node, key, attrs={ENC+"arrayType": kind+"["+str(size)+"]"})


def _values(node, params):
    dest = _array(node, "ParameterList", "cwmp:ParameterValueStruct", len(params))
    for name, (kind, value) in params.items():
        item = _add(dest, "ParameterValueStruct")
        _add(item, "Name", name)
        _add(item, "Value", value, {XSI+"type": "xsd:"+kind})


def _inform(r, event, retries, identifier):
    env, node = _envelope(CWMP+"Inform", identifier)
    params = _parameters(r)
    device = _add(node, "DeviceId")
    for k in ("Manufacturer", "OUI", "ProductClass", "SerialNumber"):
        _add(device, k, params[INFO+("ManufacturerOUI" if k == "OUI" else k)][1])
    record = _add(_array(node, "Event", "cwmp:EventStruct", 1), "EventStruct")
    _add(record, "EventCode", event)
    _add(record, "CommandKey", "")
    _add(node, "MaxEnvelopes", 1)
    _add(node, "CurrentTime", _now())
    _add(node, "RetryCount", retries)
    _values(node, params)
    return env


def _fault(identifier, code):
    env, node = _envelope(SOAP+"Fault", identifier)
    _add(node, "faultcode", "Client")
    _add(node, "faultstring", "CWMP fault")
    detail = _add(_add(node, "detail"), CWMP+"Fault")
    _add(detail, "FaultCode", code)
    _add(detail, "FaultString", {9000: "Method not supported", 9003: "Invalid arguments",
                                 9005: "Invalid parameter name", 9007: "Invalid parameter value",
                                 9008: "Read-only parameter"}[code])
    return env


def _rpc(identifier, msg, r):
    if msg.tag not in {CWMP+x for x in METHODS}:
        return _fault(identifier, 9000)
    env, reply = _envelope(msg.tag+"Response", identifier)
    params = _parameters(r)
    if msg.tag == CWMP+"GetRPCMethods":
        listing = _array(reply, "MethodList", "xsd:string", len(METHODS))
        for name in METHODS:
            _add(listing, "string", name)
    elif msg.tag == CWMP+"GetParameterValues":
        names = msg.findall("ParameterNames/string")
        if not 1 <= len(names) <= 128:
            return _fault(identifier, 9003)
        result = {}
        for elt in names:
            prefix = elt.text or ""
            found = {k:v for k,v in params.items() if k == prefix or
                     (not prefix or prefix.endswith(".")) and k.startswith(prefix)}
            if not found:
                return _fault(identifier, 9005)
            result.update(found)
        _values(reply, result)
    elif msg.tag == CWMP+"GetParameterNames":
        path = msg.findtext("ParameterPath", "")
        level = msg.findtext("NextLevel", "")
        if level not in ("0", "1", "true", "false") or path in params and level in ("1", "true"):
            return _fault(identifier, 9003)
        keys = {ROOT, INFO, MGMT} | set(params)
        if path and path not in keys:
            return _fault(identifier, 9005)
        keys = [k for k in sorted(keys) if k.startswith(path) and (level in ("0", "false")
                or k != path and "." not in k[len(path):].rstrip("."))]
        listing = _array(reply, "ParameterList", "cwmp:ParameterInfoStruct", len(keys))
        for key in keys:
            item = _add(listing, "ParameterInfoStruct")
            _add(item, "Name", key)
            _add(item, "Writable", "1" if key in WRITABLE else "0")
    else:
        entries = msg.findall("ParameterList/ParameterValueStruct")
        if not 1 <= len(entries) <= len(WRITABLE):
            return _fault(identifier, 9003)
        changes = {}
        for item in entries:
            key, value = item.findtext("Name"), item.findtext("Value")
            if key not in WRITABLE:
                return _fault(identifier, 9008 if key in params else 9005)
            field = WRITABLE[key]
            if field in changes or value is None:
                return _fault(identifier, 9003)
            if field == "periodic-inform-enabled":
                if value not in ("0", "1", "true", "false"):
                    return _fault(identifier, 9007)
                value = value in ("1", "true")
            elif field == "periodic-inform-interval":
                if not re.fullmatch("[0-9]{1,10}", value):
                    return _fault(identifier, 9007)
                value = int(value)
            changes[field] = value
        changes["parameter-key"] = msg.findtext("ParameterKey","")
        def current(t, prior):
            if prior[PATH][0] != r or not packages.enabled(PATH):
                raise RuntimeError("Configuration changed")
        try:
            DB.change(PATH, "set", changes, apply=current)
        except ValueError:
            return _fault(identifier, 9007)
        r.update(changes)
        _add(reply, "Status", 0)
    return env


def _exchange(conn, target, auth, cookies, env):
    from defusedxml.ElementTree import fromstring
    payload = ET.tostring(env, encoding="utf-8", xml_declaration=True) if env is not None else b""
    headers = {"Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": '""', **auth}
    if cookies:
        headers["Cookie"] = "; ".join(k+"="+v.coded_value for k,v in cookies.items())
    conn.request("POST", target, payload, headers)
    response = conn.getresponse()
    data = response.read(262145)
    if response.status not in (200, 204) or len(data) > 262144:
        raise ValueError("Invalid ACS response")
    for k,v in response.getheaders():
        if k.lower() == "set-cookie":
            cookies.load(v)
    if len(cookies) > 12 or sum(len(v.coded_value) for v in cookies.values()) > 4096:
        raise ValueError("Excessive cookies")
    if not data:
        return None, None
    root = fromstring(data, forbid_dtd=True)
    body = root.find(SOAP+"Body")
    if root.tag != SOAP+"Envelope" or body is None or len(body) != 1:
        raise ValueError("Missing SOAP body")
    return root.findtext(SOAP+"Header/"+CWMP+"ID"), body[0]


def _session(r, event, retries):
    from base64 import b64encode
    u = urlsplit(r["acs-url"])
    conn = HTTPSConnection(u.hostname, u.port or 443, timeout=8, context=_context(r))
    auth, cookies = {}, SimpleCookie()
    if r["username"]:
        token = (r["username"]+":"+r["password"]).encode()
        auth["Authorization"] = "Basic " + b64encode(token).decode("ascii")
    identifier = secrets.token_hex(8)
    envelope = _inform(r, event, retries, identifier)
    try:
        for turn in range(17):
            with provider.locked("cwmp"):
                if DB.load()[PATH][0] != r or not packages.enabled(PATH):
                    raise RuntimeError("Configuration changed")
            key, request = _exchange(conn, u.path or "/", auth, cookies, envelope)
            if not turn:
                if request is None or request.tag != CWMP+"InformResponse" or key != identifier:
                    raise ValueError("No InformResponse")
                envelope = None
            elif request is None:
                return
            elif request.tag == SOAP+"Fault":
                raise ValueError("ACS fault")
            else:
                envelope = _rpc(key, request, r)
        raise ValueError("Too many RPCs")
    finally:
        conn.close()


def _sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _digest(header,nonce,r):
    # One use per challenge, SHA-256 with qop=auth and a fixed GET target.
    if len(header)>2048 or not header.startswith("Digest "):
        return False
    from urllib.request import parse_http_list, parse_keqv_list
    try:
        parts = parse_http_list(header[7:])
        attrs = parse_keqv_list(parts)
    except (ValueError,IndexError):
        return False
    if len(parts)!=len(attrs) or any(attrs.get(k)!=v for k,v in {
            "username":r["connection-request-username"],"realm":REALM,"algorithm":"SHA-256",
            "nonce":nonce,"uri":URI,"nc":"00000001","qop":"auth"}.items()):
        return False
    cnonce = attrs.get("cnonce","")
    if not re.fullmatch(r"[A-Za-z0-9_+./=~-]{1,128}",cnonce):
        return False
    answer = _sha(":".join([r["connection-request-password"],nonce,"00000001",cnonce,"auth",_sha("GET:"+URI)]))
    return hmac.compare_digest(answer.encode(),attrs.get("response","").encode())


def _request_state():
    try:
        return json.loads(storage._read(REQUEST,8192))
    except FileNotFoundError:
        return {}


def _binding(r):
    return _sha(json.dumps(r,sort_keys=True))


def connection_request(address,header):
    if not packages.enabled(PATH):
        return 404,None
    with provider.locked("cwmp"):
        r = DB.load()[PATH][0]
        if (not r["enabled"] or not r.get("connection-request-enabled") or
                ipaddress.ip_address(address)!=ipaddress.ip_address(r["connection-request-address"])):
            return 404,None
        state = _request_state()
        now = time.monotonic()
        if state.get("binding")!=_binding(r):
            state = {"binding":_binding(r)}
        if now-state.get("accepted",-60)<30:
            return 503,None
        challenges = {n:t for n,t in state.get("nonces",{}).items() if 0<=now-t<=60}
        for nonce in challenges:
            if _digest(header,nonce,r):
                provider.worker(__file__,"cwmp")
                state.update(nonces={},accepted=now,pending=True)
                storage._write(REQUEST,json.dumps(state).encode())
                return 204,None
        if len(challenges)>=8:
            del challenges[min(challenges,key=challenges.get)]
        nonce = secrets.token_hex(24)
        challenges[nonce] = now
        state["nonces"] = challenges
        storage._write(REQUEST,json.dumps(state).encode())
        return 401,f'Digest realm="{REALM}", algorithm=SHA-256, nonce="{nonce}", qop="auth", charset=UTF-8'


def serve():
    last, last_time, due, count, event = None, "", 0, 0, "1 BOOT"
    while True:
        with provider.locked("cwmp"):
            r = DB.load()[PATH][0]
            state = _request_state()
            requested = (r["enabled"] and r.get("connection-request-enabled") and state.get("pending")
                         and state.get("binding")==_binding(r))
            if requested:
                state["pending"] = False
                storage._write(REQUEST,json.dumps(state).encode())
        if not r["enabled"] or not packages.enabled(PATH):
            # A concurrent re-enable can reuse this worker.
            last, last_time, due, count, event = None, "", 0, 0, "1 BOOT"
            time.sleep(2)
            continue
        if last != r and last is not None:
            due, count, event = 0, 0, "4 VALUE CHANGE"
        if requested:
            due,count,event = 0,0,"6 CONNECTION REQUEST"
        if time.monotonic() < due:
            time.sleep(2)
            continue
        try:
            _session(r, event, count)
        except Exception as exc:
            count = min(count + 1, 65535)
            error = ("Certificate rejected" if isinstance(exc, ssl.SSLCertVerificationError) else
                     "HTTPS connection failed" if isinstance(exc, OSError) else "ACS session failed")
            due = time.monotonic() + min(3600, 5 * 2**min(10, count-1)) + secrets.randbelow(5)
        else:
            count, last_time, error, event = 0, _now(), "", "2 PERIODIC"
            due = time.monotonic() + r["periodic-inform-interval"] if r["periodic-inform-enabled"] else float("inf")
        last = r
        state = {"status": "retry" if error else "idle", "last-session-error": error,
                 "retry-count": count, "last-inform": last_time}
        with provider.locked("cwmp"):
            if DB.load()[PATH][0] == r:
                storage._write(STATUS, json.dumps(state).encode())


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    serve()
