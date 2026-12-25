# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Shared authentication and restricted command translation for OpenROS management."""
import ctypes
import hashlib
import hmac
import ipaddress
import json
import os
import re
import ssl
import subprocess
import threading
import time
from pathlib import Path
import openros_safemode as safe
import openros_sections as sections
import openros_spawn

SHADOW = Path("/etc/shadow")
# crypt(3) returns a pointer to static storage. Serialize the call and copy.
_crypt_lock = threading.Lock()


def _active_root_hash():
    try:
        line = next(s for s in SHADOW.read_text().splitlines() if s.startswith("root:"))
        fields = line.split(":")
        stored = fields[1].encode("ascii")
        if not stored.startswith(b"$"):
            return None
        today = int(time.time() // 86400)
        if len(fields) > 7 and fields[7] and today >= int(fields[7]):
            return None
        if len(fields) > 4 and fields[2]:
            changed = int(fields[2])
            if changed == 0 or (fields[4] and today > changed + int(fields[4])):
                return None
        return stored
    except (OSError, ValueError, StopIteration):
        return None


def account_revision():
    """Keep sessions tied to the active account without retaining the password."""
    stored = _active_root_hash()
    return hashlib.sha256(stored).digest() if stored else None


def verify_password(user, password):
    """Only a provisioned, active root account can administer the appliance."""
    if user != "root" or not password or "\0" in password or len(password.encode()) > 512:
        return False
    stored = _active_root_hash()
    if not stored:
        return False
    try:
        with _crypt_lock:
            crypt = ctypes.CDLL("libcrypt.so.1").crypt
            crypt.restype = ctypes.c_char_p
            crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
            result = crypt(password.encode(), stored)
        return bool(result and hmac.compare_digest(result, stored))
    except (AttributeError, OSError, ValueError):
        return False


def management_config(path=Path("/etc/openros/management.conf")):
    """Parse simple KEY=value settings without shell evaluation."""
    config = {}
    try:
        lines = path.read_text().splitlines()
    except FileNotFoundError:
        lines = []
    for line in lines:
        key, sep, value = line.partition("#")[0].strip().partition("=")
        if sep and key in ("OPENROS_LISTEN", "OPENROS_ALLOW_INSECURE_LAN", "OPENROS_MNDP"):
            if key in config:
                raise SystemExit("Duplicate management setting: " + key)
            config[key] = value.strip()
    for name in ("OPENROS_LISTEN", "OPENROS_ALLOW_INSECURE_LAN", "OPENROS_MNDP"):
        if name in os.environ:
            config[name] = os.environ[name]
    return config


def add_listener_options(parser):
    config = management_config()
    parser.add_argument("--listen", default=config.get("OPENROS_LISTEN", "127.0.0.1"),
                        type=ipaddress.IPv4Address)
    parser.add_argument("--tls-cert")
    parser.add_argument("--tls-key")
    parser.add_argument("--allow-insecure-lan", action="store_true",
                        default=config.get("OPENROS_ALLOW_INSECURE_LAN") == "1",
                        help="Allow cleartext on the configured LAN address in isolated test labs")


def listeners(args, plain_port):
    """Never send credentials over a LAN in cleartext without explicit opt-in."""
    if bool(args.tls_cert) != bool(args.tls_key):
        raise SystemExit("Both TLS certificate and key are required")
    bindings = []
    if args.tls_cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(args.tls_cert, args.tls_key)
        bindings.append((args.tls_port, ctx))
    if (args.listen.is_loopback or args.allow_insecure_lan) and plain_port not in dict(bindings):
        bindings.append((plain_port, None))
    if not bindings:
        raise SystemExit("Refusing to expose plaintext management outside loopback without explicit opt-in")
    return bindings


class ApiError(ValueError):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


class NoSuch(ApiError):
    """A path with a word in it that nothing knows, in the words of the reference. word: that one, or None for a command
    where a menu should be."""
    def __init__(self, path):
        import openros_engine as engine
        words, here = path.strip("/").split("/"), []
        for word in words:
            place = "/".join(here)
            node = engine.menus().get(place) or engine.above().get(place)
            if node is None or word not in node["menus"]:
                break
            here.append(word)
        else:
            word = None
        last, spec = len(here) >= len(words) - 1, engine.menus().get("/".join(here))
        verb = word is None or node and word in node["verbs"]
        self.text = "no such command" + ("" if last or verb else " prefix")
        self.word = None if verb or spec and last else word
        # A menu whose items have no name knows none of them by what follows it.
        unnamed = spec and not last and not spec.get("name") and not spec["menus"]
        super().__init__(self.text if self.word is None or unnamed else f"no such command or directory ({word})")


def cli(*args):
    from openros_admin import ACTOR
    from openros_system_accounts import environment
    try:
        cp = openros_spawn.run([*args, "--json"], {**safe.environment(), **environment()}, 20, ACTOR.get())
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ApiError("Command unavailable or timed out", 503) from exc
    if cp.returncode:
        raise ApiError(cp.stderr.strip()[:240] or "Command failed")
    try:
        return json.loads(cp.stdout)
    except ValueError:
        return cp.stdout.strip()


# The path and verbs are never forwarded verbatim. Every call has an explicit
# command and argument schema, shared by HTTP and the RouterOS sentence API.
READS = {
    "system/identity": "system identity",
    "system/resource": "system resource",
    "system/package": "system package print",
    "system/routerboard": "system routerboard",
    "system/health": "system health",
    "system/license": "system license",
    "interface": "interface print",
    "ip/address": "ip address print",
    "ip/route": "ip route print",
    "ipv6/route": "ipv6 route print",
    "ip/dns": "ip dns print",
    "ip/firewall": "ip firewall print",
    "ip/pool": "ip pool print",
    "ip/dhcp-server/network": "ip dhcp-server network print",
    "ip/service": "service print",
    "routing": "routing print",
    "user": "user print",
    "storage": "storage print",
    "container": "container print",
}
ALIASES = {"routing/route": "ip/route", "service": "ip/service",
           "ip/dhcp-server/option/matcher": "ip/dhcp-server/matcher",
           "ip/dhcp-server/option-set": "ip/dhcp-server/option/sets"}
FIREWALL = {"ip/firewall", "ip/firewall/filter", "ip/firewall/nat", "ip/firewall/address-list"}
VERBS = {"print", "getall", "add", "set", "remove", "enable", "disable", "run", "comment", "unset"} | sections.CUSTOM
DHCP_TABLES = {name for name in sections.NATIVE if name.startswith(("ip/dhcp-server", "ip/dhcp-client")) or name == "ip/dns/static"}
JOBS = {
    "system/script": {"name", "source", "comment", "policy", "owner", "dont-require-permissions"},
    "system/scheduler": {"name", "on-event", "start-date", "start-time", "interval", "days", "disabled", "comment", "policy"},
}
# Translate REST properties to the typed management adapters. Their validation
# and device operations are shared with WinBox, including DHCP conflict checks.
NETWORK = {
    "interface/bridge": {"name": "s10006", "disabled": "bfe000a"},
    "interface/bridge/port": {"interface": "i1", "bridge": "i2"},
    "interface/vlan": {"name": "s10006", "vlan-id": "u7d1", "interface": "i7d2", "disabled": "bfe000a"},
    "interface/wireguard": {"name": "s1", "listen-port": "u2", "disabled": "bfe000a"},
    "interface/wireguard/peers": {"interface": "s1", "allowed-address": "s2", "endpoint": "s3",
                                  "public-key": "s4", "persistent-keepalive": "u5"},
    "ip/dhcp-server": {"name": "s1", "interface": "s2", "address-pool": "s3", "lease-time": "s4",
                       "gateway": "s5", "dns": "s6", "disabled": "bfe000a"},
    "ip/dhcp-server/lease": {"address": "s1", "mac-address": "s2", "server": "s5"},
    "ip/dhcp-client": {"disabled": "bfe000a"},
    "ip/pool": {"name": "sa", "ranges": "rb"},
}


def network_rows(base):
    import openros_winbox_objects as wb
    rows = []
    for record in wb.records(base):
        fields = record.fields
        if base.startswith("ip/dhcp-"):
            row = record.data.copy()
        else:
            row = {}
            for name, spec in NETWORK[base].items():
                value = fields.get(int(spec[1:], 16))
                if value is None:
                    continue
                row[name] = wb.interface_name(value) if spec[0] == "i" else value
            if base == "interface/wireguard":
                row["public-key"] = fields.get(3)
            if fields.has(0x1000E):
                row["running"] = fields.get(0x1000E)
                row["mtu"] = fields.get(0x10064)
        row[".id"] = f"*{record.id:X}"
        rows.append(row)
    return rows


def network_change(base, verb, attrs):
    import openros_winbox_objects as wb
    from openros_network import valid_pool
    attrs = attrs.copy()
    if verb in ("enable", "disable") and base in ("ip/dhcp-server", "ip/dhcp-client"):
        _keys(attrs, {".id"})
        attrs["disabled"] = scalar(verb == "disable")
        verb = "set"
    command = {"add": wb.ADD, "set": wb.SET, "remove": wb.REMOVE}.get(verb)
    if not command or (base in wb.dhcp.WRITABLE and command not in wb.dhcp.WRITABLE[base]):
        raise ApiError("Operation unavailable on this menu", 405)
    req = wb.M2()
    if verb != "add":
        ref = attrs.pop(".id", "")
        if base == "ip/pool":
            ident = wb.number(_find(base, ref)["name"])
        elif re.fullmatch(r"\*[0-9a-fA-F]{1,8}", ref):
            ident = int(ref[1:], 16)
        else:
            raise ApiError("An existing object ID is required")
        req.add(wb.U, wb.STD_ID, ident)
    schema = NETWORK[base]
    _keys(attrs, schema if verb != "remove" else ())
    for key, value in attrs.items():
        spec = schema[key]
        code = int(spec[1:], 16)
        if spec[0] == "s":
            req.add(wb.S, code, value)
        elif spec[0] == "b":
            if value not in ("yes", "true", "no", "false"):
                raise ApiError("Expected a boolean value")
            req.add(wb.B, code, value in ("yes", "true"))
        elif spec[0] == "r":
            req.add(wb.UINTS, code, [wb.ipv4(ip) for ip in valid_pool(value).replace(";", ",").split(",")])
        elif spec[0] == "i":
            req.add(wb.U, code, wb.interface_id(_iface(value)))
        elif value.isdecimal() and int(value) <= 0xffffffff:
            req.add(wb.U, code, int(value))
        else:
            raise ApiError("Expected an unsigned number")
    try:
        with wb.WRITE_LOCK:
            ident = wb.mutate(base, command, req)
    except wb.ObjectError as exc:
        raise ApiError(str(exc), {wb.NO_ITEM: 404, wb.DUPLICATE: 409, wb.DENIED: 403,
                                  wb.UNSUPPORTED: 405}.get(exc.code, 400)) from exc
    if verb == "remove":
        return {}
    if base == "ip/pool":
        return next(row for row in rows_for(base) if row["name"] == attrs["name"])
    return {".id": f"*{ident:X}"}


def job_change(base, verb, attrs):
    from openros_scripts import repository, evaluate
    from openros_scheduler import command as scheduler
    script = base == "system/script"
    attrs = attrs.copy()
    args = [verb]
    if verb != "add":
        ref = attrs.pop(".id", "")
        if not re.fullmatch(r"\*[0-9A-F]{1,8}", ref):
            raise ApiError("An existing job ID is required")
        args.append(ref)
    if verb == "add" or verb == "set":
        _keys(attrs, JOBS[base], {"name", "source" if script else "on-event"} if verb == "add" else ())
        args.extend(f"{k}={v}" for k, v in attrs.items())
    elif attrs or verb not in ({"run", "remove"} if script else {"run", "remove", "enable", "disable"}):
        raise ApiError("Invalid job operation")
    with safe.guard([*base.split("/"), verb]):
        result = (repository if script else scheduler)(args)
        if script and verb == "run":
            output = []
            def emit(line):
                if len(output) < 256:
                    output.append(str(line)[:1024])
            evaluate(result, output=emit)
            return {"output": "\n".join(output)}
        if verb != "run":
            from openros_admin import record
            record(base, verb, "management")
        return result or {}


def menu(path):
    path = path.strip("/").lower()
    return ALIASES.get(path, path)


def read_menu(base):
    if base == "system/sections":
        return sections.inventory()
    if base.startswith("ip/dhcp-") and base in DHCP_TABLES:
        return dhcp_rows(base)
    if base in DHCP_TABLES:
        return cli(*base.split("/"), "print")
    if base in sections.registry() and base not in sections.NATIVE:
        return sections.read(base)
    if base == "system/package":
        return sections.packages.rows()
    if base in NETWORK and base != "ip/pool":
        return network_rows(base)
    if base in JOBS:
        return cli(*base.split("/"), "print")
    if base == "log":
        from openros_logging import STATUS, messages
        recent = messages()
        # Without the collector there are the messages of the kernel. A log that was cleared is empty.
        if recent or STATUS.exists():
            return recent
        cp = subprocess.run(["dmesg"], capture_output=True, text=True, timeout=5, check=True)
        return [{"topics": "system,info", "message": ln} for ln in cp.stdout.splitlines()[-50:]]
    if base == "ip/neighbor":
        from openros_discovery import neighbors
        return neighbors()
    if base == "ipv6/address":
        from openros_ipv6_address import read
        return read()
    if base in FIREWALL and base != "ip/firewall":
        from openros_firewall import shown
        return shown(base.rpartition("/")[2])
    if base not in READS:
        raise ApiError("Unsupported menu", 404)
    return cli(*READS[base].split())


def dhcp_rows(base):
    """The rows of a DHCP menu. Read here, where a command for each menu would take most of the time of an export."""
    from openros_network import load
    _, menu, *rest = base.split("/")
    if menu == "dhcp-client":
        from openros_dhcp_client import edit
        return edit(load(), rest[0] if rest else "print", ["print"] if rest else [], {})
    from openros_dhcp import edit
    return edit(load(), rest[0] if rest else "print", [*rest[1:], "print"] if rest else [], {})[0]


def addresses_off():
    """Addresses the network backend keeps but has on no interface."""
    from openros_network import load
    return [tuple(pair) for pair in load()["addresses-off"]]


def address_peers():
    """The other end of point-to-point links, {interface: {address: other end}}."""
    from openros_network import load
    return load()["address-peers"]


def rows_for(base):
    data = read_menu(base)
    if base == "ip/firewall" and isinstance(data, dict):
        data = data.get("rules", [])
    if not isinstance(data, list):
        data = [data]
    rows = []
    if base == "ip/address":
        from openros_network import load
        config = load()
        managed_addresses = {tuple(pair) for pair in config["addresses"]}
    if base == "interface":
        from openros_ports import numbered
        number = numbered()
    for value in data:
        row = value.copy() if isinstance(value, dict) else {"value": value}
        if base == "ip/address":
            address = row.get("address", "")
            if "/" not in address and row.get("network", "").startswith("/"):
                address += row["network"]
                row["network"] = str(ipaddress.ip_interface(address).network.network_address)
                row["address"] = address
        if base == "interface" and "mac" in row:
            row.setdefault("mac-address", row["mac"])
        if base == "ip/address":
            row["dynamic"] = (row["interface"], row["address"]) not in managed_addresses
        # Use native IDs where available. A stable identity avoids referring to a
        # different interface/address if another row is inserted between calls.
        if ".id" not in row:
            key = {"interface": ("name",), "ip/address": ("interface", "address"),
                   "ip/dhcp-server/network": ("address",),
                   "ipv6/route": ("dst-address", "gateway", "interface"),
                   "ip/route": ("dst-address", "gateway", "detail")}.get(base, ())
            stable = [row.get(k) for k in key] if key else row
            if base == "interface":
                stable = [number(row.get("name"))]
            digest = hashlib.sha256(json.dumps(stable, sort_keys=True).encode()).hexdigest()
            row[".id"] = "*" + digest[:12].upper()
        rows.append(row)
    return rows


def scalar(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, dict)):
        return json.dumps(value, separators=(",", ":"))
    return str(value)


def matches(row, queries):
    """Implement ?key, ?-key, ?key=value, comparisons, and simple stack operators."""
    stack = []
    for q in queries:
        if q.startswith("?#"):
            for op in q[2:]:
                if op == "!" and stack:
                    stack[-1] = not stack[-1]
                elif op in "&|" and len(stack) >= 2:
                    b, a = stack.pop(), stack.pop()
                    stack.append(a and b if op == "&" else a or b)
                else:
                    raise ApiError("Invalid query operator")
            continue
        m = re.fullmatch(r"\?([<>=-]?)([\w.-]+)(?:=(.*))?", q)
        if not m:
            raise ApiError("Invalid query")
        op, key, target = m.groups()
        if target is None and op in ("", "-"):
            stack.append((key in row) != (op == "-"))
        elif target is None or op == "-":
            raise ApiError("Invalid query value")
        elif key not in row:
            stack.append(False)
        else:
            value = scalar(row[key])
            if op in ("<", ">"):
                if value.isdecimal() and target.isdecimal():
                    value, target = int(value), int(target)
                stack.append(value < target if op == "<" else value > target)
            else:
                stack.append(value == target)
    return all(stack)


def _keys(attrs, allowed, required=()):
    for key in attrs:
        if key not in allowed:
            raise ApiError(f"unknown parameter {key}")
    for key in sorted(required):
        if key not in attrs:
            raise ApiError(f"missing ={key}=")


def _iface(name):
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", name):
        raise ApiError("Invalid interface")
    return name


def _find(base, obj_id):
    for item in rows_for(base):
        if item[".id"] == obj_id:
            return item
    raise ApiError("Item not found", 404)


def change(base, verb, attrs):
    from openros_rename import LINKS
    if verb == "set" and base in LINKS and {"name", ".id"} <= attrs.keys():
        from openros_rename import follow
        row = _find(base, attrs[".id"])
        follow(row, attrs, lambda others: change(base, verb, {".id": row[".id"], **{k: scalar(v) for k, v in others.items()}}))
        return next(row for row in rows_for(base) if row["name"] == attrs["name"])
    if base in DHCP_TABLES:
        # All table/verb names come from the local schema. Data is sent to the
        # same network transaction and conflict checks as the local console.
        p = sections.registry()[base]
        if verb not in p["actions"] or verb == "print":
            raise ApiError("Unsupported DHCP or DNS operation", 405)
        attrs = attrs.copy()
        if "dns-server" in attrs and "dns" not in attrs:
            attrs["dns"] = attrs.pop("dns-server")
        args = [*base.split("/"), verb]
        if verb != "add" and not p["single"]:
            ident = attrs.pop(".id", "")
            if not re.fullmatch(r"\*[0-9a-fA-F]{1,16}", ident):
                raise ApiError("Select an existing record")
            if base == "ip/dhcp-client" and verb in ("release", "remove", "disable", "set"):
                row = _find(base, ident)
                address = row.get("address")
                if address and management_config().get("OPENROS_LISTEN") in (
                        "0.0.0.0", str(ipaddress.IPv4Interface(address).ip)):
                    raise ApiError("Change the management interface from the local console", 403)
            args.append("numbers=" + ident)
        if verb not in ("add", "set", "make-static") and attrs:
            raise ApiError("Unexpected action arguments")
        # An empty number or switch is one that is taken away.
        values = sections._validate(p, attrs, clears=True)
        return cli(*args, *(k+"="+scalar(v) for k,v in values.items()))
    if base == "system/package" or base in sections.registry() and base not in sections.NATIVE:
        return sections.change(base, verb, attrs)
    if base in NETWORK:
        return network_change(base, verb, attrs)
    if base in JOBS:
        return job_change(base, verb, attrs)
    if base == "system/identity" and verb == "set":
        _keys(attrs, {"name"}, {"name"})
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", attrs["name"]):
            raise ApiError("Invalid system name")
        return cli("system", "identity", "set", attrs["name"])
    if base == "interface" and verb in ("set", "enable", "disable"):
        _keys(attrs, {"name", ".id", "disabled", "mtu"})
        if ("name" in attrs) == (".id" in attrs):
            raise ApiError("Specify one interface name or ID")
        name = attrs.get("name") or _find(base, attrs.get(".id"))["name"]
        args = ["interface", "set", _iface(name)]
        if verb != "set":
            _keys(attrs, {"name", ".id"})
            args.append("up" if verb == "enable" else "down")
        if "disabled" in attrs:
            if attrs["disabled"] not in ("true", "false", "yes", "no"):
                raise ApiError("Expected a boolean disabled value")
            args.append("down" if attrs["disabled"] in ("true", "yes") else "up")
        if "mtu" in attrs:
            if not attrs["mtu"].isdecimal() or not 68 <= int(attrs["mtu"]) <= 65535:
                raise ApiError("Invalid MTU")
            args.append("mtu=" + attrs["mtu"])
        if len(args) == 3:
            raise ApiError("No interface change specified")
        return cli(*args)
    if base in ("ip/route", "ipv6/route") and verb in ("add", "set", "remove", "enable", "disable"):
        from openros_network import ROUTE_FIELDS
        family = base.split("/")[0]
        values = dict(attrs)
        if verb == "add":
            _keys(values, ROUTE_FIELDS, {"dst-address"})
        elif verb == "remove" and ".id" not in values:
            _keys(values, {"dst-address", "routing-table", "distance", "metric", "gateway", "interface"}, {"dst-address"})
        else:
            _keys(values, {".id"} | (ROUTE_FIELDS if verb == "set" else set()), {".id"})
            ident = values.pop(".id")
            if not isinstance(ident, str) or not re.fullmatch(r"\*[0-9A-F]{12}", ident):
                raise ApiError("Select a managed static route")
            values["numbers"] = ident
        # The network transaction resolves IDs and verifies live ownership
        # under the same lock that protects the saved route and rollback.
        return cli(family, "route", verb, *(k + "=" + scalar(v) for k, v in values.items()))
    if base == "ipv6/address" and verb in sections.NATIVE[base][0].split():
        from openros_ipv6_address import change as address
        fields = {field["key"] for field in sections.registry()[base]["fields"] if not field["ro"]}
        _keys(attrs, {".id"} | (fields if verb in ("add", "set") else set()), {"interface"} if verb == "add" else {".id"})
        return address(verb, {key: value for key, value in attrs.items() if verb != "add" or value != ""})
    if base == "ip/address" and verb in ("add", "remove"):
        family, kind = base.split("/")
        if verb == "remove" and ".id" in attrs:
            _keys(attrs, {".id"})
            item = _find(base, attrs[".id"])
            if item.get("dynamic"):
                raise ApiError("Cannot remove a dynamic or unmanaged entry by ID", 403)
            attrs = {k: item[k] for k in ("interface", "address")}
        if kind == "address":
            _keys(attrs, {"interface", "address"}, {"interface", "address"})
            address = ipaddress.ip_interface(attrs["address"])
            return cli(family, "address", verb, _iface(attrs["interface"]), str(address))
    if base == "ip/dns" and verb == "set":
        _keys(attrs, {"servers", "allow-remote-requests"})
        if not attrs or attrs.get("allow-remote-requests", "no") not in ("true", "false", "yes", "no"):
            raise ApiError("Expected DNS settings")
        if "servers" in attrs:
            attrs["servers"] = ",".join(str(ipaddress.IPv4Address(s.strip())) for s in attrs["servers"].split(","))
        return cli("ip", "dns", "set", *(f"{k}={v}" for k, v in attrs.items()))
    if base in FIREWALL and base != "ip/firewall" and verb in sections.NATIVE[base][0].split():
        from openros_firewall import change as firewall
        page, selector = sections.registry()[base], {".id", "numbers"}
        writable = {field["key"] for field in page["fields"] if not field["ro"]}
        needed = {field["key"] for field in page["fields"] if field.get("required")}
        if verb == "add":
            _keys(attrs, writable, needed)
        elif verb == "reset-counters-all":
            _keys(attrs, ())
        else:
            if len(set(attrs) & selector) != 1:
                raise ApiError("Specify one firewall rule ID or number")
            _keys(attrs, selector | (writable if verb == "set" else {"destination"} if verb == "move" else set()),
                  {"destination"} if verb == "move" else ())
        rows, ident = [], None
        chosen = [attrs[key] for key in (*sorted(selector), "destination") if key in attrs]
        if any(not ref.startswith("*") and ref != "end" for ref in chosen):
            rows = rows_for(base)
        numbered = {ref: rows[int(ref)][".id"] if ref.isdecimal() and int(ref) < len(rows) else ref for ref in chosen}
        if verb not in ("add", "reset-counters-all"):
            ident = numbered[chosen[0]]
        values = {key: value for key, value in attrs.items() if key not in selector}
        if verb == "move":
            values["destination"] = numbered[values["destination"]]
        result = firewall(base.rpartition("/")[2], verb, values, ident)
        return {key: value for key, value in result.items() if key not in ("table", "idle")}
    raise ApiError("Operation unavailable on this menu", 405)


# The reference ends a request after a minute.
REQUEST_TIME = 60
# What a listing takes in the interfaces. The last ones only change how a console shows it.
SHOWN = {".proplist", ".id", "from", "count-only", "detail", "as-value", "brief", "show-ids", "terse", "without-paging"}
ENGINE_VERBS = {"print", "getall", "add", "set", "remove", "enable", "disable", "move", "unset", "comment", "reset"}


def settings(path):
    """True when the command engine serves the path as one settings object, as the reference's REST does."""
    import openros_engine as engine
    return bool(engine.menus().get(menu(path.strip("/").lower()), {}).get("single"))


def _from(rows, attrs, name=None):
    """The rows a listing is for: all, or those that its from names by their ID, name or number."""
    if "from" not in attrs:
        return rows
    chosen = set()
    for ref in filter(None, attrs["from"].split(",")):
        at = next((i for i, row in enumerate(rows) if ref in (row.get(".id"), row.get(name or ".id"))),
                  int(ref) if ref.isascii() and ref.isdecimal() else len(rows))
        if at >= len(rows):
            raise ApiError("no such item (4)" if ref.startswith("*") else "no such item")
        chosen.add(at)
    return [rows[at] for at in sorted(chosen)]


def _engine(base, verb, attrs, queries, reference=False):
    """Serve a menu of the command engine in the reference's own shape. None when the engine has no such menu.
    A menu without rules of its own answers so only to a client of the reference's interfaces: the windows
    read what the backend keeps."""
    import openros_engine as engine
    spec = engine.menus().get(base)
    if spec is None or verb not in ENGINE_VERBS or spec.get("loose") and (
            not reference or verb not in ("print", "getall") and verb not in spec["verbs"]
            or verb == "reset" and verb in sections.registry().get(base, {"actions": ()})["actions"]):
        return None
    router, single = engine.live(), engine.menus()[base]["single"]
    try:
        if verb in ("print", "getall"):
            _keys(attrs, SHOWN - {"from"} if single else SHOWN)
            rows = [r for r in _from(router.table(base, reference), attrs, spec.get("name"))
                    if (".id" not in attrs or attrs[".id"] == r.get(".id")) and matches(r, queries)]
            if "count-only" in attrs:
                return [], str(len(rows))
            if ".proplist" in attrs:
                keys = set(attrs[".proplist"].split(","))
                rows = [{k: v for k, v in r.items() if k in keys} for r in rows]
            return rows, None
        if queries:
            raise ApiError("Query filters are only available for reads")
        attrs = dict(attrs)
        ident = attrs.pop(".id", None) or attrs.pop("numbers", None)
        words = [*base.split("/"), verb]
        if verb == "add" or single:
            if ident is not None:
                raise ApiError("unknown parameter .id")
        elif ident is None:
            raise ApiError("missing =.id=")
        else:
            words.append(ident)
        if verb == "move":
            destination = attrs.pop("destination", "end")
            words += [] if destination == "end" else [destination]
        elif verb in ("comment", "unset", "reset") and verb not in spec["verbs"]:
            raise ApiError("no such command")
        elif verb in ("comment", "unset"):
            name = "value-name" if verb == "unset" else "comment"
            _keys(attrs, {name}, {name})
            if verb == "unset" and attrs[name] not in spec["props"]:
                raise ApiError("input does not match any value of value-name")
            words.append(f"{name}={attrs.pop(name)}")
        _keys(attrs, attrs if verb in ("add", "set", "reset") else ())
        result = router.command(words + [f"{key}={value}" for key, value in attrs.items()])
        if verb == "add":
            return [], next((row for row in router.table(base, reference) if row.get(".id") == str(result)),
                            {".id": str(result)})
        if verb == "set":
            # The reference answers a change with the object as it now is.
            rows = router.table(base, reference)
            return [], rows[0] if single else next((row for row in rows if row.get(".id") == ident), {})
        return [], {}
    except ApiError:
        raise
    except ValueError as exc:
        raise ApiError(refusal(exc) if reference else str(exc)) from None


def extra(path):
    """True for a command the engine has beside the usual ones, such as info of the log."""
    import openros_engine
    stem, _, verb = path.strip("/").lower().rpartition("/")
    return verb not in openros_engine.VERBS and verb in openros_engine.commands(menu(stem))


def root_command(path):
    """True for a command of the console's root, which the reference has in its interfaces too, and for an export."""
    from openros_script_parse import signature
    stem, _, verb = path.strip("/").lower().rpartition("/")
    if verb in ("export", "find", "get") and stem:
        import openros_engine
        return menu(stem) in openros_engine.menus() or verb == "export" and menu(stem) in openros_engine.above()
    return stem in ("", "terminal") and (bool(signature(path.strip("/").lower())) or verb == "export") and verb not in ("exit", "lock", "quit")


def _found(stem, verb, attrs, queries, encrypted):
    """The value of find or get on a menu: what a listing would show."""
    import openros_engine
    spec, attrs = openros_engine.menus()[menu(stem)], dict(attrs)
    if verb == "find":
        if attrs.pop("where", "") or attrs:
            raise ApiError(f"unknown parameter {next(iter(attrs), 'where')}")
        return ";".join(row[".id"] for row in execute(f"{stem}/print", {}, queries, encrypted=encrypted, reference=True)[0] if ".id" in row)
    ident, value = attrs.pop(".id", None) or attrs.pop("numbers", None) or attrs.pop("number", None), attrs.pop("value-name", None)
    if attrs:
        raise ApiError(f"unknown parameter {next(iter(attrs))}")
    if value is not None and value not in spec["props"] and value != ".id":
        raise ApiError("input does not match any value of value-name")
    if ident is None and not spec["single"]:
        raise ApiError("missing =.id=")
    rows = execute(f"{stem}/print", {}, encrypted=encrypted, reference=True)[0]
    if not spec["single"]:
        rows = [row for row in rows if ident in (row.get(".id"), row.get(spec.get("name") or ".id"))]
        if not rows:
            raise ApiError("no such item (4)" if ident.startswith("*") else "no such item")
    row = rows[0] if rows else {}
    return scalar(row.get(value, "")) if value else ";".join(f"{key}={scalar(row[key])}" for key in sorted(row))


def _root(path, attrs, encrypted, stopped, queries=()):
    """Run such a command. One that takes a while is a generator, and its value is what the generator returns."""
    import openros_scripts as scripts
    stem, _, verb = path.rpartition("/")
    if verb in ("find", "get") and stem:
        return [], {"ret": _found(stem, verb, attrs, queries, encrypted)}
    path = f"{menu(stem)}/{verb}" if stem else verb
    if not encrypted and (verb in ("execute", "grep", "import", "password") or "show-sensitive" in attrs):
        raise ApiError("Use encrypted management " + ("for secrets" if verb in ("export", "password") else "to run scripts"), 403)
    attrs = {key: value for key, value in attrs.items() if key != ".proplist"}
    if verb == "export":
        import openros_engine
        known = {"compact", "file", "hide-sensitive", "path", "show-sensitive", "terse", "verbose", "where"}
        wrong = next((key for key in attrs if key not in known), None)
        if wrong:
            raise ApiError(f"unknown parameter {wrong}")
        if attrs.get("file") == "":
            raise ApiError("invalid file name")
    until = time.monotonic() + REQUEST_TIME

    def late():
        return time.monotonic() > until

    def run():
        try:
            return scripts.call(path, attrs, stopped or late, bool(stopped))
        except ValueError as exc:
            if not stopped and late():
                raise ApiError("Session closed") from None
            raise ApiError(refusal(exc)) from None

    def later():
        rows, value = run()
        yield from rows
        return value

    if verb in scripts.SLOW:
        return later(), None
    rows, value = run()
    return rows, None if value is None and rows else {} if value is None else {"ret": value}


def collected(rows):
    """The rows of a command and the value it ends with."""
    rows, found = iter(rows), []
    while True:
        try:
            found.append(next(rows))
        except StopIteration as end:
            return found, end.value


def refusal(exc):
    """Why a command was refused, in the words of the interfaces."""
    text = str(exc)
    if text.startswith("no such item ("):
        return "no such item (4)" if text.startswith(("no such item (*", "no such item (4)")) else "no such item"
    if text.startswith("bad command name "):
        return "no such command"
    if text.startswith("missing value(s) of argument(s) "):
        lacking = text.removeprefix("missing value(s) of argument(s) ").split(" ")
        return "missing =" + (".id" if {"number", "numbers"} & {*lacking} else lacking[0]) + "="
    return "unknown parameter " + text[14:] if text.startswith("bad parameter ") else text


def listed(value):
    """A value of a command as the interfaces write it. A list has commas."""
    return ",".join(map(listed, value)) if isinstance(value, (list, tuple)) else scalar(value)


def running(command, stopped=None):
    """The rows of a command that goes on for a while, as they come. Without a caller that can stop it, it has as long as
    the reference gives a request."""
    until = time.monotonic() + REQUEST_TIME

    def alive():
        if stopped:
            return not stopped()
        if time.monotonic() > until:
            raise ApiError("Session closed")
        return True

    try:
        for row in command.rows(alive):
            yield {key: listed(value) for key, value in row.items()}
    except ApiError:
        raise
    except (OSError, ValueError) as exc:
        raise ApiError(refusal(exc)) from None


# What goes over an encrypted connection only, whatever is asked.
PRIVATE = {
    ("tool/sniffer", "interface/wifi/sniffer", "interface/wireless/wireless-sniff"): "Use encrypted management for trace data",
    ("ip/socks",): "Use encrypted management for SOCKS accounts and connections",
    ("interface/lte/esim", "tool/sms"): "Use encrypted management for SIM profiles and messages",
}


# Settings below such a place that name no peer, account or packet.
OPEN = {"tool/sniffer", "ip/cloud", "ip/cloud/advanced"}


def _permitted(base, verb, attrs=()):
    from openros_rights import check
    try:
        check(base, verb, attrs)
    except ValueError as exc:
        raise ApiError(str(exc), 403) from None


def execute(path, attrs, queries=(), *, encrypted=False, reference=False, stopped=None):
    """Return (object rows, changed object) or raise a non-successful API error.
    reference: the caller speaks an interface of the reference, and every menu answers in its shape.
    stopped: tells whether the caller wants a command that is still running to end."""
    import openros_board_qos as board_qos
    import openros_switch_rules as switch_rules
    path = path.strip("/").lower()
    if reference and root_command(path):
        attrs = {key: scalar(value) for key, value in attrs.items()}
        if any(not re.fullmatch(r"[\w.-]+", key) or "\0" in value for key, value in attrs.items()):
            raise ApiError("Invalid attribute")
        return _root(path, attrs, encrypted, stopped, queries)
    stem, _, verb = path.rpartition("/")
    # A menu can have the same name as an action on a different menu.
    import openros_engine
    # A command the engine has beside the usual ones, such as info of the log.
    own = reference and extra(path)
    if not own and (verb not in VERBS or verb in ("update", "setup", "generate-id", "connect", "download") and path in sections.registry()):
        stem, verb = path, "print"
    if reference and stem == path:
        # A menu alone is no command there.
        raise NoSuch(path)
    base = menu(stem)
    attrs = {key: scalar(value) for key, value in attrs.items()}
    if reference:
        # WinBox and the web interface have asked about their messages before they come here.
        _permitted(base, verb, attrs)
    if base in ("container", "app/network") and "allow-outgoing-access" in attrs and not encrypted:
        raise ApiError("Use encrypted management to change container network access", 403)
    private = not encrypted and next((text for places, text in PRIVATE.items() if base.startswith(places)), None)
    if private and not (reference and base in OPEN and verb in ("print", "getall")):
        # An empty list keeps nothing back. A filter must not tell more than that.
        if (reference and verb in ("print", "getall") and not openros_engine.menus().get(base, {"single": True})["single"]
                and not execute(path, {}, encrypted=True, reference=True)[0]):
            return [], "0" if "count-only" in attrs else None
        raise ApiError(private, 403)
    if reference and base.startswith("dude/") and base in openros_engine.menus():
        if openros_engine.live().table("dude")[0].get("enabled") != "true":
            raise ApiError("dude is disabled")
    if (not encrypted and base.startswith(("system/figman/", "system/cmr-client", "file/cloud-backup", "ip/cloud"))
            and not (reference and base in OPEN and verb in ("print", "getall"))):
        raise ApiError("Peer records and backups require an encrypted management connection", 403)
    # A tool such as ip-scan is a command, and no menu of its own.
    place = f"{base}/{verb}" if own else base
    if (not encrypted and verb not in ("print", "getall") and place.startswith((
            "interface/l2tp-client", "interface/l2tp-server", "ppp/l2tp-secret", "interface/bridge/mvrp",
            "interface/pptp-", "interface/sstp-server",
            "routing/bgp/", "ipv6/dhcp-relay", "interface/macsec", "interface/ovpn-",
            "special-login", "port/remote-access",
            "ppp/pppoe-scan", "ppp/ppp-scanner", "system/keymat-provider",
            "tool/traffic-generator", "tool/ip-scan", "tool/flood-ping", "tool/netwatch",
            "tool/bandwidth-", "tool/ping-speed", "tool/speed-test",
            "tool/mac-server", "tool/romon", "interface/wireless/nstreme-dual", "ip/packing",
            "user-manager/database", "user-manager/router",
            "user/ssh-keys/private", "ip/ipsec/", "ip/traffic-flow", "tool/wol",
            "interface/sstp-client",
            "ip/dns/forwarders", "ip/dns/adlist", "ip/dns/static",
            "ip/firewall/service-port", "ip/port-mapping", "ip/upnp", "ip/nat-pmp",
            "ip/kid-control", "quick-set", "ip/service/web-server", "user/settings", "ipv6/nd/settings",
            "interface/ethernet/switch/port/", "interface/ethernet/switch/qos/settings",
            "user-manager/payment", "user-manager/advanced", "user-manager/session", "radius/incoming",
            "user/aaa", "system/health/settings", "ip/proxy", "ip/firewall/layer7-protocol",
            "partition", "disk/", "system/reset-configuration/settings", "user/skin", "system/console/screen",
            "system/routerboard/poe-settings", "system/routerboard/reset-button",
            "system/routerboard/mode-button", "system/swos",
            "iot/lora/", "iot/wiliot", "tool/apptraffic/"))):
        raise ApiError("Use encrypted management for this operation", 403)
    if (not encrypted and verb not in ("print", "getall") and
            base.startswith(("tool/e-mail", "ip/media", "ip/upnp", "ip/nat-pmp"))):
        raise ApiError("Use encrypted management to change service access", 403)
    if (not encrypted and verb not in ("print", "getall") and
            base.startswith(("ip/reverse-proxy", "interface/ovpn-", "certificate/"))):
        raise ApiError("Use encrypted management to change TLS or VPN settings", 403)
    if not encrypted and base in ("interface/wifi/capsman/routeros/ap", "interface/wifi/capsman/routeros/cap", "quick-set/cap") and verb not in ("print","getall"):
        raise ApiError("Use encrypted management to authorize or provision an access point",403)
    if not encrypted and verb not in ("print", "getall") and base.startswith(("ip/smb", "ip/tftp", "file/rsync", "file/sync")):
        raise ApiError("Use encrypted management to change file sharing", 403)
    if (not encrypted and verb not in ("print","getall") and
            (base.startswith(("system/routerboard/peer","interface/ethernet/switch/devlink/"))
             or base == "interface/ethernet/switch/l3hw-settings"
             or base in board_qos.SCHEMAS or base in switch_rules.SCHEMAS)):
        raise ApiError("Use encrypted management for physical switch changes",403)
    if not encrypted and verb not in ("print", "getall") and base in ("user", "user/group", "user/active", "user/ssh-keys"):
        raise ApiError("Use encrypted management to change users and their keys", 403)
    if not encrypted and any(f.get("secret") and f["key"] in attrs
                             for f in sections.registry().get(base, {}).get("fields", [])):
        raise ApiError("Use an encrypted management connection for credential changes", 403)
    if not encrypted and reference and attrs and base in openros_engine.menus():
        # The reference has some menus at a place of its own. Their stores know which values are secrets.
        if (attrs.keys() | {attrs.get("value-name")}) & getattr(openros_engine.live().stores[base], "hidden", frozenset()):
            raise ApiError("Use an encrypted management connection for credential changes", 403)
    for key, value in attrs.items():
        multiline = ((base == "tool/e-mail" and key=="body") or
                     (base == "iot/mqtt/brokers" and key in ("will-message", "message")) or
                     (base in JOBS and key in ("source", "on-event")) or
                     (base, key) in (("tool/traffic-monitor","on-event"), ("ip/dhcp-server","lease-script"), ("ipv6/dhcp-server","binding-script"),
                                     ("ip/dhcp-client","script"), ("ipv6/dhcp-client","script"),
                                     ("tool/netwatch","up-script"), ("tool/netwatch","down-script"), ("tool/netwatch","test-script"),
                                     ("ppp/profile","on-up"), ("ppp/profile","on-down"), ("interface/vrrp","on-master"),
                                     ("interface/vrrp","on-backup"), ("interface/vrrp","on-fail")) or
                     (base, key) in (("file", "contents"), ("file/sync", "contents"), ("file/sync", "content-base64"), ("system/note", "note"),
                                     ("console", "input"),
                                     ("certificate/crl", "pem"), ("system/figman/store", "blob"), ("ip/ipsec/key", "public-key"),
                                     ("interface/sstp-client", "certificate"), ("user/ssh-keys/private", "encrypted-key")))
        if (not re.fullmatch(r"[\w.-]+", key) or len(value.encode()) > (65536 if base in JOBS else 32768 if multiline else 1024)
                or any(ord(c) < 32 and not (multiline and c in "\r\n\t") for c in value)):
            raise ApiError("Invalid attribute")
    if own:
        keys = attrs.pop(".proplist", "").split(",")

        def only(rows):
            if keys == [""]:
                return rows
            chosen = ({k: v for k, v in row.items() if k in keys} for row in rows)
            return list(chosen) if isinstance(rows, list) else chosen

        from openros_script import Running
        if place == "console/inspect":
            from openros_inspect import PLAIN
            PLAIN.set(not encrypted)
        spec, words = openros_engine.commands(base)[verb], [f"{key}={value}" for key, value in attrs.items()]
        takes = spec[2] if len(spec) > 2 else openros_engine.menus()[base]["args"].get(verb, ())
        if "as-value" in takes and "as-value" not in attrs and not {"count", "duration", "interval"} & set(takes):
            # A command that answers once gives its values, not the lines a console shows.
            words.append("as-value=")
        try:
            result = openros_engine.live().command([*base.split("/"), verb, *words])
        except ValueError as exc:
            raise ApiError(refusal(exc)) from None
        if isinstance(result, Running):
            return only(running(result, stopped)), None
        result = [result] if isinstance(result, dict) else getattr(result, "rows", result)
        if isinstance(result, list) and all(isinstance(row, dict) for row in result):
            # A command that watches something, such as monitor, answers rows.
            return only([{key: listed(value) for key, value in row.items() if key != ".id"} for row in result]), None
        return [], {} if result is None else {"ret": listed(result)}
    served = _engine(base, verb, attrs, queries, reference)
    if (reference and base == "system/backup/cloud" and served and verb in ("print", "getall") and not served[0]
            and os.uname().machine in ("x86_64", "i686")):
        raise ApiError("Cloud services not supported on x86")
    if served is not None:
        return served
    if verb in ("print", "getall"):
        _keys(attrs, SHOWN)
        try:
            kept = rows_for(base)
        except ApiError as exc:
            if reference and exc.status == 404:
                raise NoSuch(path) from None
            raise
        rows = [r for r in _from(kept, attrs)
                if (".id" not in attrs or attrs[".id"] == r[".id"]) and matches(r, queries)]
        if "count-only" in attrs:
            return [], str(len(rows))
        if ".proplist" in attrs:
            keys = set(attrs[".proplist"].split(","))
            rows = [{k: v for k, v in r.items() if k in keys} for r in rows]
        return rows, None
    if queries:
        raise ApiError("Query filters are only available for reads")
    return [], change(base, verb, attrs)
