# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Quick Set for a wired router: the running configuration in one form, changed in one step.

There is no stored copy. The form is read from the ordinary menus and an edit goes through the
same menus, inside a Safe Mode snapshot that puts everything back when any step fails.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import copy_context
import ipaddress as ip
import re
import time

import openros_safemode as safe

NAT_NOTE = "Quick Set: share the internet connection"
MAC = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")
FIELDS = {
    "mode", "acquisition", "pppoe-user", "pppoe-password", "pppoe-service", "wan-address", "wan-netmask", "wan-gateway",
    "wan-dns", "wan-mac", "lan-address", "lan-netmask", "bridge-all", "dhcp-server", "dhcp-range", "nat",
    "bridge-acquisition", "bridge-address", "bridge-netmask", "bridge-gateway", "bridge-dns", "identity", "wireless",
}
TABLES = {
    "links": "interface/ethernet", "members": "interface/bridge/port", "addresses": "ip/address", "routes": "ip/route",
    "clients": "ip/dhcp-client", "servers": "ip/dhcp-server", "networks": "ip/dhcp-server/network", "pools": "ip/pool",
    "nat": "ip/firewall/nat", "pppoe": "interface/pppoe-client", "dns": "ip/dns", "identity": "system/identity",
    "radios": "interface/wifi",
}


def _rows(menu):
    from openros_management import execute
    return execute(menu + "/print", {}, encrypted=True)[0]


def _table(key):
    if key != "radios":
        return _rows(TABLES[key])
    from openros_ports import radios
    try:
        return _rows(TABLES[key]) if radios() else []
    except (ValueError, OSError):
        # The package for radios is off.
        return []


def _do(path, **attrs):
    from openros_management import execute
    attrs = {(".id" if key == "id_" else key.replace("_", "-")): value for key, value in attrs.items()}
    return execute(path, attrs, encrypted=True)[1]


def _cli(*args):
    from openros_management import cli
    return cli(*args)


def _on(value):
    return str(value).lower() in ("true", "yes", "1")


def _off(row):
    return _on(row.get("disabled"))


# ---- reading ----
def _state(*only):
    """The parts of the configuration this form is about. Most menus start a process of their own to answer, so
    they are asked together."""
    with ThreadPoolExecutor(6) as pool:
        asked = {key: pool.submit(copy_context().run, _table, key) for key in only or TABLES}
        now = {key: reply.result() for key, reply in asked.items()}
    if "links" in now:
        now["ports"] = [row["name"] for row in now["links"]]
        if not now["ports"]:
            raise ValueError("Quick Set needs an Ethernet port")
    for key in now.keys() & {"dns", "identity"}:
        now[key] = now[key][0]
    return now


def _client(now, dev):
    return next((row for row in now["clients"] if row.get("interface") == dev), None)


def _dialer(now, dev):
    return next((row for row in now["pppoe"] if dev in str(row.get("interfaces", "")).split(",")), None)


def _static(now, dev):
    """The first IPv4 address somebody set on an interface, enabled and not from DHCP."""
    return next((row for row in now["addresses"] if row.get("interface") == dev and not _off(row)
                 and not _on(row.get("dynamic"))), None)


def _inside(value, network):
    try:
        return ip.ip_address(str(value)) in ip.ip_interface(network).network
    except ValueError:
        return False


def _gateway(now, dev):
    """The default route somebody set that leaves through an interface."""
    address = _static(now, dev)
    for row in now["routes"]:
        if (row.get("dst-address") != "0.0.0.0/0" or row.get("routing-table", "main") != "main"
                or _on(row.get("dynamic")) or _off(row)):
            continue
        through = row.get("interface") or str(row.get("immediate-gw", "")).partition("%")[2]
        if through == dev or not through and address and _inside(row.get("gateway"), address["address"]):
            return row
    return None


def _master(now, dev):
    return next((row["bridge"] for row in now["members"] if row.get("interface") == dev), None)


def _uplink(now):
    """The port that goes to the internet: the one with a connection of its own, or else the first one."""
    if now.get("uplink"):
        return now["uplink"]
    free = [port for port in now["ports"] if not _master(now, port)]
    for port in free:
        if any(row and not _off(row) for row in (_dialer(now, port), _client(now, port))):
            return port
    shared = [row.get("out-interface") for row in now["nat"] if row.get("action") == "masquerade" and not _off(row)]
    return next((port for port in free if _gateway(now, port)), None) or next(
        (port for port in free if port in shared), None) or (free or now["ports"])[0]


def _lan(now, wan):
    """The bridge of the other ports and of the access points, or the one of them that is used without a bridge."""
    others = [port for port in now["ports"] if port != wan]
    points = [row for row in now.get("radios", ()) if row.get("mode") != "station" and not _off(row) and row["name"] != wan]
    return next((_master(now, port) for port in others if _master(now, port)), None) or next(
        (row["bridge"] for row in points if row.get("bridge") and not row.get("master-interface")), None) or next(
        (port for port in (*others, *(row["name"] for row in points)) if _static(now, port)), None)


def _server(now, dev):
    return next((row for row in now["servers"] if row.get("interface") == dev and not _off(row)), None)


def _outside(now, wan):
    """The interface traffic leaves through: the port, or the PPPoE link on it."""
    dialer = _dialer(now, wan)
    # The link has its name before it is connected.
    return dialer["name"] if dialer and not _off(dialer) else wan


def _masquerade(now, dev):
    return next((row for row in now["nat"] if row.get("action") == "masquerade" and row.get("chain") == "srcnat"
                 and row.get("out-interface") == dev and not _off(row)), None)


def _split(address):
    if not address:
        return {}
    value = ip.IPv4Interface(address)
    return {"address": str(value.ip), "netmask": str(value.network.prefixlen)}


def _under(name, values):
    return {name + "-" + key: value for key, value in values.items()}


def describe(now):
    """The form for a state."""
    wan = _uplink(now)
    bridged = _master(now, wan)
    others = [port for port in now["ports"] if port != wan]
    masters = {_master(now, port) for port in others}
    macs = {link["name"]: link.get("mac-address", "") for link in now["links"]}
    # The page takes IPv4 addresses. It leaves the IPv6 servers as they are.
    dns = ",".join(server for server in now["dns"].get("servers", "").split(",") if server and ":" not in server)
    lan = bridged or _lan(now, wan)
    row = {"mode": "bridge" if bridged else "router", "port": wan, "identity": now["identity"]["name"], "wan-dns": dns,
           "bridge-dns": dns, "wan-mac": macs[wan], "lan-mac": macs[others[0] if others else wan],
           "bridge-all": "yes" if None not in masters and len(masters) < 2 else "no"}
    # The connection to the internet, or to the network the bridge is part of.
    outer = bridged or wan
    client, address, dialer, route = _client(now, outer), _static(now, outer), _dialer(now, wan), _gateway(now, outer)
    lease = _split(client.get("address")) if client and not _off(client) else None
    if lease is not None:
        row.update(_under("lease", lease))
        row.update({"lease-gateway": client.get("gateway") or None, "lease-status": client.get("status")})
    held = _split(address["address"]) if address else {}
    shown, way = held or lease or {}, "static" if lease is None else "automatic"
    if bridged:
        row.update({"acquisition": "automatic", "bridge-acquisition": way, "bridge-gateway": route and route["gateway"],
                    **_under("bridge", shown), **_under("lan", held)})
    else:
        row.update({"acquisition": "pppoe" if dialer and not _off(dialer) else way, "bridge-acquisition": "automatic",
                    "wan-gateway": route and route["gateway"], **_under("wan", shown)})
        if lan and _static(now, lan):
            row.update(_under("lan", _split(_static(now, lan)["address"])))
    if dialer:
        row.update({"pppoe-user": dialer.get("user"), "pppoe-service": dialer.get("service"),
                    "pppoe-status": dialer.get("status")})
        link = next((one for one in now["addresses"] if dialer.get("actual-interface")
                     and one.get("interface") == dialer["actual-interface"]), None)
        if link:
            row["pppoe-address"] = _split(link["address"])["address"]
    server = _server(now, lan) if lan else None
    row["dhcp-server"] = "yes" if server else "no"
    if server:
        row["dhcp-range"] = next((pool["ranges"].split(",")[0] for pool in now["pools"]
                                  if pool["name"] == server.get("address-pool")), None)
    row["nat"] = "yes" if not bridged and _masquerade(now, _outside(now, wan)) else "no"
    row["address"] = shown.get("address")
    return {key: value for key, value in row.items() if value is not None}


def read():
    return describe(_state())


# ---- checking an edit ----
def _none(value):
    return None if value in (None, "", "0.0.0.0") else value


def _network(value, prefix, what):
    try:
        address = ip.IPv4Interface(f"{value}/{prefix or 24}")
    except ValueError:
        raise ValueError(f"Enter an IPv4 address and a netmask for the {what}") from None
    if (address.ip.is_unspecified or address.ip.is_multicast or address.ip.is_loopback
            or address.network.prefixlen < 31 and address.ip in (address.network[0], address.network[-1])):
        raise ValueError(f"A router cannot use this address for the {what}")
    return address


def _local(row):
    address = _none(row.get("lan-address"))
    return ip.IPv4Interface(f"{address}/{row.get('lan-netmask', 24)}") if address else None


def _servers(value):
    try:
        found = [ip.IPv4Address(part.strip()) for part in str(value or "").split(",") if part.strip()]
    except ValueError:
        raise ValueError("Enter DNS servers as IPv4 addresses") from None
    return ",".join(str(one) for one in dict.fromkeys(found) if not one.is_unspecified)


def _range(value, address):
    """The addresses DHCP hands out: the given ones, or most of the network."""
    if value:
        try:
            first, last = (ip.IPv4Address(edge.strip()) for edge in (str(value).split("-") * 2)[:2])
        except ValueError:
            raise ValueError("Enter the DHCP range as two IPv4 addresses") from None
    else:
        size = address.network.num_addresses
        if size < 8:
            raise ValueError("This network is too small for a DHCP server")
        first, last = address.network[min(10, size // 4)], address.network[-2]
        if address.ip == first:
            first += 1
        if address.ip == last:
            last -= 1
    if first > last or first <= address.network[0] or last >= address.network[-1]:
        raise ValueError("The DHCP range is outside the local network")
    if address.ip in (first, last):
        raise ValueError("The DHCP range must not start or end with the address of the router")
    return f"{first}-{last}"


def plan(old, attrs):
    """Check an edit and return the complete form it leads to."""
    if attrs.keys() - FIELDS:
        raise ValueError("Unknown Quick Set field")
    want = {**old, **attrs}
    if want["mode"] not in ("router", "bridge") or want["acquisition"] not in ("static", "automatic", "pppoe"):
        raise ValueError("Choose a mode and how the address is acquired")
    if "identity" in attrs and not re.fullmatch(r"[\w .+-]{1,63}", attrs["identity"]):
        raise ValueError("Use 1 to 63 letters, digits, spaces, dots or dashes for the router identity")
    if "wan-mac" in attrs and (not MAC.fullmatch(attrs["wan-mac"]) or int(attrs["wan-mac"][:2], 16) & 1
                               or not int(attrs["wan-mac"].replace(":", ""), 16)):
        raise ValueError("Enter the MAC address of a single device")
    side = "wan" if want["mode"] == "router" else "bridge"
    way = want["acquisition"] if side == "wan" else want.get("bridge-acquisition", "automatic")
    want.update(way=way, outer=None, gateway=None, dns="", inner=None, range=None)
    if way == "static":
        # A router without a connection yet keeps its empty address until one is given.
        given, gateway = _none(want.get(side + "-address")), _none(want.get(side + "-gateway"))
        if given:
            want["outer"] = _network(given, want.get(side + "-netmask"), "internet" if side == "wan" else "bridge")
        if gateway and (not want["outer"] or not _inside(gateway, want["outer"]) or gateway == str(want["outer"].ip)):
            raise ValueError("The gateway must be another address in the same network")
        want["gateway"], want["dns"] = gateway, _servers(want.get(side + "-dns"))
    elif way == "pppoe":
        if not want.get("pppoe-user"):
            raise ValueError("Enter the PPPoE user name")
        if not attrs.get("pppoe-password") and want["pppoe-user"] != old.get("pppoe-user"):
            raise ValueError("Enter the PPPoE password for this user")
    if side == "wan":
        if _none(want.get("lan-address")):
            want["inner"] = _network(want["lan-address"], want.get("lan-netmask"), "local network")
            if want["outer"] and want["inner"].network.overlaps(want["outer"].network):
                raise ValueError("The local network must differ from the network of the internet connection")
        if _on(want.get("dhcp-server")):
            if not want["inner"]:
                raise ValueError("Enter a local IP address before you enable the DHCP server")
            moved = want["inner"] != _local(old) and "dhcp-range" not in attrs
            want["range"] = _range(None if moved else want.get("dhcp-range"), want["inner"])
    return want


# ---- changing ----
def _free(stem, taken):
    return next(name for name in (stem, *(f"{stem}{n}" for n in range(1, 1000))) if name not in taken)


class _Editor:
    """Moves the live configuration to a form, one menu at a time. Every step looks at the current state first."""

    def __init__(self, now):
        self.now, self.lan = now, None

    def look(self, *tables):
        self.now.update(_state(*tables))

    def address(self, dev, wanted):
        """Give an interface this one static address, or none."""
        held = [row for row in self.now["addresses"] if row.get("interface") == dev and not _on(row.get("dynamic"))]
        text = str(wanted) if wanted else None
        for row in held:
            if row["address"] != text:
                _do("ip/address/remove", id_=row[".id"])
        same = next((row for row in held if row["address"] == text), None)
        if text and same is None:
            _do("ip/address/add", interface=dev, address=text)
        elif same and _off(same):
            _do("ip/address/enable", id_=same[".id"])

    def client(self, dev, on):
        row = _client(self.now, dev)
        if row is None:
            if on:
                _do("ip/dhcp-client/add", interface=dev, add_default_route="yes", use_peer_dns="yes")
        elif _off(row) == on:
            _do("ip/dhcp-client/" + ("enable" if on else "disable"), id_=row[".id"])

    def gateway(self, dev, wanted):
        row = _gateway(self.now, dev)
        if row and row["gateway"] == wanted:
            return
        if row:
            _do("ip/route/remove", id_=row[".id"])
        if wanted:
            _do("ip/route/add", dst_address="0.0.0.0/0", gateway=wanted)

    def outer(self, dev, want):
        """The connection to the internet, or to the network the bridge is part of."""
        if want["way"] == "static":
            self.client(dev, False)
            self.address(dev, want["outer"])
            self.look("addresses", "routes")
            self.gateway(dev, want["gateway"])
            old = [server for server in self.now["dns"].get("servers", "").split(",") if server]
            others = [server for server in old if ":" in server]
            if want["dns"] != _servers(",".join(server for server in old if server not in others)):
                _do("ip/dns/set", servers=",".join(filter(None, (want["dns"], *others))))
        else:
            self.gateway(dev, None)
            self.address(dev, None)
            row = _client(self.now, dev)
            if want["way"] == "automatic":
                self.client(dev, True)
            elif row:
                # A PPPoE link wants the port for itself, without even a stopped DHCP client.
                _do("ip/dhcp-client/remove", id_=row[".id"])

    def bridge(self, name, ports):
        """Put ports into a bridge, a new one if there is none, and free them of what they did on their own."""
        if name is None:
            name = _free("bridge", {"bridge", *(row["name"] for row in _rows("interface"))})
            _do("interface/bridge/add", name=name)
        for port in ports:
            if _master(self.now, port) == name:
                continue
            if _master(self.now, port):
                raise ValueError(f"Port {port} belongs to another bridge")
            self.unserve(port)
            self.client(port, False)
            self.gateway(port, None)
            self.address(port, None)
            link = next(row for row in self.now["links"] if row["name"] == port)
            if _off(link):
                _do("interface/ethernet/set", id_=link[".id"], disabled="no")
            _do("interface/bridge/port/add", bridge=name, interface=port)
        self.look("members", "addresses", "routes", "clients", "servers", "networks", "pools")
        return name

    def unserve(self, dev):
        """Take away the DHCP server of an interface, with the pool and the network only it used."""
        server = next((row for row in self.now["servers"] if row.get("interface") == dev), None)
        if server is None:
            return
        held = _static(self.now, dev)
        _do("ip/dhcp-server/remove", id_=server[".id"])
        for row in self.now["networks"]:
            if held and row["address"] == str(ip.IPv4Interface(held["address"]).network):
                _do("ip/dhcp-server/network/remove", id_=row[".id"])
        for row in self.now["pools"]:
            if row["name"] == server.get("address-pool") and not any(
                    other is not server and other.get("address-pool") == row["name"] for other in self.now["servers"]):
                _do("ip/pool/remove", id_=row[".id"])
        self.look("servers", "networks", "pools")

    def serve(self, dev, address, handed):
        """Give the network of an interface a DHCP server."""
        name = _free("dhcp", [row["name"] for row in self.now["pools"]])
        _do("ip/pool/add", name=name, ranges=handed)
        if str(address.network) not in [row["address"] for row in self.now["networks"]]:
            # Clients ask the router for names only if it answers already. This never opens the service.
            dns = self.now["dns"]
            known = str(address.ip) if _on(dns.get("allow-remote-requests")) else ",".join(
                filter(None, (dns.get("servers"), dns.get("dynamic-servers"))))
            _do("ip/dhcp-server/network/add", address=str(address.network), gateway=str(address.ip),
                **({"dns_server": known} if known else {}))
        _do("ip/dhcp-server/add", name=_free("dhcp", [row["name"] for row in self.now["servers"]]), interface=dev,
            address_pool=name, disabled="no")

    def share(self, wanted, *stale):
        """Keep one masquerade rule, for the interface that is the way out now."""
        for dev in set(stale) - {wanted}:
            row = _masquerade(self.now, dev)
            if row:
                _do("ip/firewall/nat/remove", id_=row[".id"])
        if wanted and not _masquerade(self.now, wanted):
            _do("ip/firewall/nat/add", chain="srcnat", action="masquerade", out_interface=wanted, comment=NAT_NOTE)

    def apply(self, old, want, attrs):
        wan = _uplink(self.now)
        others = [port for port in self.now["ports"] if port != wan]
        if want["identity"] != old["identity"]:
            _do("system/identity/set", name=want["identity"])
        if want["wan-mac"].lower() != old["wan-mac"].lower():
            _cli("interface", "set", wan, "mac-address=" + want["wan-mac"].lower())
        if not attrs.keys() - {"identity", "wan-mac"}:
            return
        joined, was = _master(self.now, wan), _outside(self.now, wan)
        if want["mode"] == "bridge":
            lan = joined or _lan(self.now, wan)
            if lan and not joined and lan not in self.now["ports"]:
                # The local services of the router end here. The network has its own from now on.
                self.unserve(lan)
            self.share(None, was)
            self.lan = self.bridge(None if lan in self.now["ports"] else lan, [wan, *others])
            self.outer(self.lan, want)
            return
        if joined:
            # The bridge stays with the local ports, so its own way out ends here.
            self.client(joined, False)
            self.gateway(joined, None)
            _do("interface/bridge/port/remove", id_=next(r[".id"] for r in self.now["members"] if r["interface"] == wan))
            self.look("members", "clients", "routes")
        lan = joined or _lan(self.now, wan)
        ticked = _on(want["bridge-all"]) and not _on(old["bridge-all"])
        radio = lan if any(row["name"] == lan for row in self.now.get("radios", ())) else None
        # A radio and the ports meet in a bridge.
        alone = lan is None or radio or lan in self.now["ports"]
        if ticked or want["inner"] and lan is None or alone and _on(want.get("wireless")):
            lan = self.bridge(None if alone else lan, others)
            if radio:
                self.unserve(radio)
                self.address(radio, None)
        self.lan = lan
        fresh = None
        if lan:
            server, held = _server(self.now, lan), _static(self.now, lan)
            stays = bool(server and want["range"] and held and held["address"] == str(want["inner"]))
            if stays:
                pool = next((row for row in self.now["pools"] if row["name"] == server.get("address-pool")), None)
                if pool and pool["ranges"] != want["range"]:
                    _do("ip/pool/set", id_=pool[".id"], ranges=want["range"])
            else:
                self.unserve(lan)
                fresh = want["range"]
            self.address(lan, want["inner"])
        self.outer(wan, want)
        for row in self.now["networks"]:
            if want["inner"] and row["address"] == str(want["inner"].network) and want["dns"] and row.get("dns-server") and (
                    row["dns-server"] == old["wan-dns"] != want["dns"]):
                _do("ip/dhcp-server/network/set", id_=row[".id"], dns_server=want["dns"])
        if fresh:
            # The names clients ask for go to the servers of the new connection.
            self.look("dns")
            self.serve(lan, want["inner"], fresh)
        self.share(wan if _on(want["nat"]) and want["way"] != "pppoe" else None, was, wan)


def _dial(wan, want, attrs):
    """Create or change the PPPoE client of a port, and start it. A Safe Mode snapshot does not hold these clients,
    so a failure puts the old one back here."""
    import openros_lines as lines
    values = {"user": want["pppoe-user"], "service": want.get("pppoe-service", "")}
    if attrs.get("pppoe-password"):
        values["password"] = attrs["pppoe-password"]
    row = _dialer(_state("pppoe"), wan)
    before = next((one for one in lines.DB.load()[lines.ETHER] if row and one[".id"] == row[".id"]), None)
    if row is None:
        name = _free("pppoe-out", {"pppoe-out", *(link["name"] for link in _rows("interface"))})
        row = _do("interface/pppoe-client/add", interfaces=wan, name=name, disabled="yes", add_default_route="yes", use_peer_dns="yes",
                  **{key: value for key, value in values.items() if value})
    try:
        if before:
            if not before["disabled"]:
                _do("interface/pppoe-client/disable", id_=row[".id"])
            _do("interface/pppoe-client/set", id_=row[".id"], **values)
        _do("interface/pppoe-client/enable", id_=row[".id"])
        now = _state("pppoe", "nat")
        _Editor(now).share(_outside(now, wan) if _on(want["nat"]) else None, *_links(now))
    except BaseException:
        if not _off(next(one for one in _rows("interface/pppoe-client") if one[".id"] == row[".id"])):
            _do("interface/pppoe-client/disable", id_=row[".id"])
        if before:
            _do("interface/pppoe-client/set", id_=row[".id"], **{key: before[key] for key in values})
            if not before["disabled"]:
                _do("interface/pppoe-client/enable", id_=row[".id"])
        else:
            _do("interface/pppoe-client/remove", id_=row[".id"])
        raise


@contextmanager
def _hanging_up(dialer):
    """End a PPPoE connection, which keeps the port from being used in any other way. A failure starts it again."""
    if dialer is None:
        yield
        return
    _do("interface/pppoe-client/disable", id_=dialer[".id"])
    try:
        yield
    except BaseException:
        _do("interface/pppoe-client/enable", id_=dialer[".id"])
        raise


def _links(now):
    return [row["name"] for row in now["pppoe"]]


@contextmanager
def _writing():
    from openros_engine import WRITE_LOCK
    with safe.consistent(), WRITE_LOCK:
        yield


@contextmanager
def _undoing():
    """Put the files and the live network back as they were when a step fails."""
    with safe.consistent():
        files, runtime = safe._files(), safe._runtime()
    try:
        yield
    except BaseException:
        with safe._lock(True):
            current, runtime["network"] = safe._files(), True
            safe._restore_files(current, files)
            safe._restore_runtime(current, files, runtime)
        raise


@contextmanager
def _transaction():
    """All or nothing. While Safe Mode is on the undo is nested, so that leaving it still undoes everything.
    The locks are taken inside, since starting and ending Safe Mode needs the appliance for itself."""
    if safe.status()["active"]:
        with _undoing(), _writing():
            yield
        return
    token = safe.new_owner()
    safe.begin(token)
    try:
        with safe.session(token), _writing():
            yield
        safe.commit(token)
    except BaseException:
        safe.rollback(token)
        raise


def _as_before(old, attrs, key):
    """Whether a value says nothing new. The form shows an address that is not set as zeros, with a usual netmask."""
    if old.get(key, "") == attrs[key] or old.get(key) in ("yes", "no") and _on(old[key]) == _on(attrs[key]):
        return True
    if key in old:
        return False
    address = key.removesuffix("-netmask") + "-address"
    return not _none(attrs[key]) or key.endswith("-netmask") and address not in old and not _none(attrs.get(address))


def change(attrs, now=None, after=None):
    """Bring the router to a form. after(bridge of the local network) makes more changes, and all of it goes back when it
    fails."""
    now = now or _state()
    old, wan = describe(now), _uplink(now)
    attrs = {key: value for key, value in attrs.items() if key == "pppoe-password" or not _as_before(old, attrs, key)}
    if not attrs:
        if after:
            after(_master(now, wan) or _lan(now, wan))
        return
    want = plan(old, attrs)
    dialer = _dialer(now, wan)
    if "pppoe-password" in attrs and want["way"] != "pppoe":
        raise ValueError("Choose PPPoE to use this password")
    if attrs.keys() <= {"identity", "wan-mac"} and not after:
        with _transaction():
            _Editor(now).apply(old, want, attrs)
    elif want["way"] == "pppoe" or dialer and not _off(dialer):
        # Safe Mode takes no part in PPPoE. That step runs last, under an undo of its own.
        with _hanging_up(dialer if want["way"] != "pppoe" else None), _undoing():
            work = _Editor(now)
            with _transaction():
                work.apply(old, want, attrs)
            if want["way"] == "pppoe":
                with _writing():
                    _dial(wan, want, attrs)
            if after:
                after(work.lan)
    elif after:
        work = _Editor(now)
        with _undoing():
            with _transaction():
                work.apply(old, want, attrs)
            after(work.lan)
    else:
        with _transaction():
            _Editor(now).apply(old, want, attrs)


# ---- commands ----
def _lease(verb, now):
    now = now or _state()
    wan = _uplink(now)
    row = _client(now, _master(now, wan) or wan)
    if row is None or _off(row):
        raise ValueError("The address is not acquired automatically")
    _do("ip/dhcp-client/" + verb, id_=row[".id"])


def renew(now=None):
    _lease("renew", now)


def release(now=None):
    _lease("release", now)


def reconnect(now=None):
    now = now or _state()
    row = _dialer(now, _uplink(now))
    if row is None or _off(row):
        raise ValueError("There is no active PPPoE connection")
    _do("interface/pppoe-client/disable", id_=row[".id"])
    time.sleep(.5)
    _do("interface/pppoe-client/enable", id_=row[".id"])
