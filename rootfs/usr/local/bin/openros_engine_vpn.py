# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Live stores of the command engine for the PPP and IPsec menus.

An item with as little as the reference takes is often less than a backend can work with. lacking() tells what is still
missing. Until then the engine keeps the item, and a note says why it does not run. A change of a menu that others wait
for, such as a new PPP secret, tries those items again.
"""
import contextlib
import ipaddress
import time
import zlib

from openros_engine import EngineError, Incomplete, compact, unsupported
from openros_engine_sections import FOREIGN
from openros_engine_system import Menu, ONCE, page, sample, yes
import openros_ipsec as ipsec
import openros_names as other_ends
import openros_ppp_names as entries
from openros_script import nanoseconds
from openros_tools_commands import Block, Turns, TABLE, failed, link as interface, missing, refuses, runs
import openros_winbox_vpn_data as data
import openros_winbox_vpn_ipsec as forms
import openros_winbox_vpn_mpls as wires

FOUR = "pap,chap,mschap1,mschap2"
IDLE_WORDS = ("default", "no")
UNSAFE = "PPTP is easy to break. Choose a newer kind of VPN."
OLD_IP = "The links of this server carry IPv4 only."
# Changes of these menus can complete an item of another one.
SOURCES = {"ppp/secret", "ppp/profile", "ip/ipsec/peer", "ip/ipsec/policy", "ip/ipsec/proposal", "ip/ipsec/profile",
           "ip/ipsec/identity", "ip/ipsec/key/psk", "interface/ovpn-server/server", "interface/pppoe-server/server"}


def settled(engine):
    """Give the backends every item that has all it needs now."""
    kept, found = getattr(engine, "open", None) or {}, True
    if getattr(engine, "settling", False):
        return  # An item that is just made here asks for this again.
    engine.settling = True
    try:
        while found:
            found = False
            for menu in STORES:
                entry = kept.get(menu, {})
                for key, values in list(entry.get("drafts", {}).items()):
                    with contextlib.suppress(ValueError):
                        made = engine.stores[menu].add(dict(values))
                        found = True  # It may be what another one waits for.
                        del entry["drafts"][key]
                        for part in ("extra", "ids"):
                            if key in entry.get(part, {}):
                                entry[part][made] = entry[part].pop(key)
    finally:
        engine.settling = False


class Kept(Menu):
    """wants: the properties the backend needs. waits(values): what else is missing, in words, or None.
    fixed: {property: the only value the router has}, for what the backend does not let anyone choose.
    same: {property: the values that all mean what the router does}, for a property the layout says is stored.
    also: the properties that save() takes though the backend has none of that name.
    ours: {property: the usual value of the backend, where it is not the reference's}. None: there is no such value. note: a warning on every item.
    save(verb, attrs, row): the change function, such as one of the WinBox windows.
    refused: {property: why the router takes no other value}.
    calls: (property, family, word). The property can have the DNS name of the other end, see openros_names."""
    refused = {}

    def __init__(self, name, wants=(), waits=None, fixed=None, ours=None, also=(), note=None, save=None, same=None, calls=None,
                 **more):
        super().__init__(name, **more)
        self.same, self.calls = same or {}, calls
        self.wants, self.waits, self.fixed, self.note, self.save = wants, waits, fixed or {}, note, save
        self.ours = {**(ours or {}), **self.fixed}
        self.refused = {**self.refused, **data.WHY.get(name, {})}
        self.owned |= {*also, *self.fixed}

    def rows(self):
        # The engine adds the items that are not complete yet after these. This mark tells the two apart.
        return [{"_derived": (), **item} for item in super().rows()]

    def lacking(self, values):
        for name in self.wants:
            if values.get(name) in (None, "", "none"):
                return f"the {name} is not set"
        return self.waits(values) if self.waits else None

    def prepare(self, wanted, row, given):
        for key, value in self.fixed.items():
            if key in given and given[key] != value:
                word = {"true": "yes", "false": "no"}.get(value, value)
                raise unsupported(key, given[key], self.refused.get(key) or (f": it is always {word}" if value else ""))
            wanted.pop(key, None)
        for key, words in self.same.items():
            if key in given and given[key] not in words:
                raise unsupported(key, given[key], self.refused.get(key, ""))
        for key, value in self.ours.items():
            if row is not None and value is not None and key not in {*given, *self.fixed} and wanted.get(key) != row.get(key):
                wanted[key] = value  # What a reset or an unset puts back.
        far = given.get(self.calls[0]) if self.calls else None
        if far and not other_ends.is_name(far):
            # The backend sees an item only when nothing is missing, which is too late for this.
            try:
                ipaddress.ip_address(far)
            except ValueError:
                raise EngineError(f"{far} is neither an address nor a DNS name") from None
        return wanted

    def move(self, key, before):
        # An item that is not complete yet stands behind the others, also a copy of one.
        if not key.startswith("draft-"):
            super().move(key, None if (before or "").startswith("draft-") else before)

    def attributes(self, values, names):
        # The backend has no choice in what is fixed, so it is not asked.
        names = [name for name in names if name not in self.fixed or name in values]
        attrs = super().attributes(values, names)
        for name in names:
            key = self.names.get(name, name).lstrip("!")
            if self.spec["props"][name]["k"] in ("bool", "flag") or self.fields.get(key, {}).get("type") == "bool":
                attrs[key] = {"yes": "true", "no": "false", "": "false"}.get(attrs[key], attrs[key])
        return attrs

    def call(self, verb, attrs):
        if not self.save:
            result = super().call(verb, attrs)
        else:
            attrs = dict(attrs)
            if self.writing and verb in ("add", "set"):
                attrs = self.writing(attrs, verb)
            ident = attrs.pop(".id", None)
            if verb == "set" and not attrs:
                return None
            row = None if verb == "add" or self.spec["single"] else next(row for row in self.raw() if row[".id"] == ident)
            result = self.save(verb, attrs, row)
            if verb == "add":
                result = {".id": result.get("_ref") or result[".id"]}
        if self.name in SOURCES:
            settled(self.engine)
        return result

    def add(self, values):
        missing = self.lacking(values)
        if missing:
            raise Incomplete(missing)
        props = self.spec["props"]
        usual = {name: props[name]["d"] for name in self.owned - self.ours.keys() if "d" in props[name]}
        values = {**usual, **values}
        return str(self.call("add", self.attributes(values, list(values)))[".id"])

    def derive(self, row):
        super().derive(row)
        notes = [self.note] if self.note else []
        values = self.draft(row)
        if values is not None:
            # Its listing starts with the usual values of the reference.
            for key, value in self.ours.items():
                if key not in values and key in row:
                    if value is None:
                        del row[key]
                    else:
                        row[key] = value
            if row.get("disabled") != "true" and (missing := self.lacking(values)):
                notes.append(f"Not in use: {missing}.")
        elif self.calls and row.get("disabled") != "true":
            far, family, word = self.calls
            if reason := other_ends.why(row.get(far), family, f"{word} {row['name']}"):
                notes.append(f"Not in use: {reason}.")
        if notes:
            row[".about"] = "\n".join(notes)
        if row.get("disabled") == "true" and "invalid" in row:
            # Nobody asked for it to run, so what it lacks does not matter yet.
            row["invalid"] = "false"

    def draft(self, row):
        """What was given for an item that is not complete yet. None for the items the backend has."""
        if "_derived" in row:
            return None
        kept = (getattr(getattr(self, "engine", None), "open", None) or {}).get(self.name, {}).get("drafts", {})
        return next((values for values in kept.values() if all(
            row.get(key) == value for key, value in values.items() if key not in self.hidden and key in self.owned)), None)


# ---- PPP links ----
def numbers(attrs, verb):
    """The words that stand for no limit and no signs of life are 0 in the backend."""
    for key in ("mrru", "keepalive-timeout"):
        if attrs.get(key) in ("disabled", ""):
            attrs[key] = "0"
    if attrs.get("default-route-distance") == "":  # taken away
        attrs["default-route-distance"] = "1"
    return attrs


def limits(row):
    return {key: str(row.get(key) or "disabled") for key in ("mrru", "keepalive-timeout") if key == "mrru" or key in row}


def methods(row):
    """Without a choice pppd answers every method."""
    return {**limits(row), "allow": row.get("allow") or FOUR, "default-route-distance": row.get("default-route-distance") or 1}


def protected(row):
    return {**methods(row), "allow": row.get("allow") or "mschap2"}


def links(number):
    """The configured links of one kind with what the kernel knows about each."""
    def rows():
        return [{key: value for key, value in {**row, ".id": row["_ref"]}.items() if key != "dynamic" or data.on(value)}
                for row in data.links(number)()]
    return rows


def seconds(value):
    """An uptime as the reference writes it."""
    text = str(value or "0").removesuffix("s")
    return compact(int(text) * 10 ** 9) if text.isdecimal() else str(value)


def session(row):
    """What a link in use tells: {name of the reference: value}."""
    if not data.on(row.get("running")):
        return {}
    return {"uptime": seconds(row.get("link-uptime")), "active-links": row.get("active-links"), "encoding": row.get("encoding"),
            "service-name": row.get("active-service-name"), "ac-name": row.get("active-ac-name"), "ac-mac": row.get("active-ac-mac"),
            "mtu": row.get("actual-mtu"), "mru": row.get("mru"), "local-address": row.get("link-local"), "remote-address": row.get("link-remote"),
            "local-ipv6-address": row.get("link-local6"), "remote-ipv6-address": row.get("link-remote6")}


def watched(store, facts):
    """The monitor command of a menu, one reading at a time. facts(backend row, listed row): what to show."""
    def run(values, rows):
        if not rows:
            raise EngineError("missing value(s) of argument(s) numbers")
        row = next((row for row in store.raw() if str(row[".id"]) == rows[0]["_key"]), {})
        found = {name: str(value) for name, value in facts(row, rows[0]).items() if value is not None}
        if "as-value" in values.values() or values.get("once") == "":
            found = {".id": rows[0][".id"], **found}  # A script tells the items apart by it.
        return sample(found.items)[0](values, rows)
    store.commands["monitor"] = run, ("numbers", *ONCE)
    return store


def dialed(row, item):
    waits = item.get(".about", "").rpartition("Not in use: ")[2].rstrip(".") if "Not in use: " in item.get(".about", "") else ""
    status = "disabled" if item.get("disabled") == "true" else f"waiting, {waits}" if waits else row.get("link-status") or "waiting"
    return {"status": status, **session(row)}


def answered(row, item):
    up, facts = item.get("running") == "true", session(row)
    return {"status": "connected" if up else None, "uptime": facts.get("uptime"), "user": item.get("user"), "service": item.get("service"),
            "caller-id": row.get("link-caller") or None if up else None, **facts}


def negotiated(row, item):
    """What both ends of a wire have told each other, and the way to the other one."""
    if item.get("disabled") == "true":
        return {}
    way = None
    if row.get("transport-interface") and row.get("transport-next-hop"):
        way = f"{{ label={str(row.get('transport-labels') or 'impl-null').replace('/', ',')}; nh={row['transport-next-hop']}%{row['transport-interface']}; interface={row['transport-interface']} }}"
    return {"remote-label": row.get("remote-label"), "local-label": row.get("local-label"),
            "remote-status": "" if row.get("running") else row.get("state"),
            "remote-group": row.get("remote-group"), "nexthops": way}


class Sealed(Kept):
    """The menus of L2TP. Their ipsec-secret is written only, but an undo needs it."""

    def secrets(self, row):
        import openros_routing_l2tp as l2tp
        secret = l2tp.secret_of(self.name, row["_key"])
        return {"ipsec-secret": secret} if secret else {}


def link(name, number, prepare=None, empty=(), read=methods, write=None, kind=Kept, **more):
    """The links this router starts."""
    def words(attrs, verb):
        attrs = numbers(attrs, verb)
        return write(attrs, verb) if write else attrs
    return watched(kind(name, save=data.saver(name, None, prepare, empty), source=links(number), read=read, write=words, **more), dialed)


def server(name, number, prepare=None, read=None, **more):
    """The entries for the users of one server, and a row for every other user who is connected."""
    def listed(row):
        up = data.on(row["running"])
        nameless = number != 45 and not data.on(row.get("dynamic")) and not entries.named(row)
        return {"running": up, "interface": None, ".about": f"No rule can use this interface. {entries.TOO_LONG}." if nameless else None,
                **({"client-address": row.get("link-caller"), "uptime": seconds(row.get("link-uptime")),
                                                      "mtu": row.get("actual-mtu"), "mru": row.get("mru"), "encoding": row.get("encoding")} if up else
                                                     dict.fromkeys(("client-address", "uptime", "mtu", "mru", "encoding"))), **(read(row, up) if read else {})}
    return watched(Kept(name, save=data.saver(name, None, prepare, live=True), source=links(number), read=listed, **more), answered)


def l2tp_policy(values):
    """With IPsec a client needs a secret for it or the policy for its two ends."""
    if values.get("use-ipsec") != "true" or values.get("ipsec-secret"):
        return None
    attrs = {key: values[key] for key in ("connect-to", "src-address", "ipsec-peer", "use-ipsec") if values.get(key)}
    try:
        data.l2tp_client("add", attrs, None)
    except ValueError:
        return f"the ipsec-secret is not set, and there is no IPsec policy for the traffic to {attrs.get('connect-to')}"
    if not attrs.get("ipsec-peer") and values.get("disabled") == "false":
        return f"there is no IPsec policy from {attrs['src-address']} to {attrs['connect-to']}"
    return None


def fits(row):
    """1492 is the largest packet that PPPoE leaves room for on Ethernet, and what auto stands for."""
    return {**methods(row), **{key: "auto" if row.get(key) == 1492 else row.get(key) for key in ("max-mtu", "max-mru")}}


def sized(attrs, verb):
    for key in ("max-mtu", "max-mru"):
        if attrs.get(key) == "auto":
            attrs[key] = "1492"
    return attrs


CIPHERS = {"aes256-sha": "aes256-sha", "aes256-gcm-sha384": "aes256-gcm", "aes128-gcm-sha256": "aes128-gcm"}


def suites(attrs, verb):
    if "ciphers" in attrs:
        names = [CIPHERS.get(name) for name in attrs["ciphers"].split(",")]
        if None in names:
            raise EngineError(f"ciphers={attrs['ciphers']} is not supported by OpenROS: choose aes256-sha, aes256-gcm-sha384 or aes128-gcm-sha256")
        attrs["ciphers"] = ",".join(names)
    return attrs


def tls(row):
    back = {value: name for name, value in CIPHERS.items()}
    return {"ciphers": ",".join(back.get(name, name) for name in str(row.get("ciphers", "")).split(",")), "pfs": row.get("pfs") or "required"}


def sstp_client(row):
    return {**protected(row), **tls(row), "http-proxy": row.get("proxy") or "::", "certificate": "none", "authentication": "mschap2"}


def sstp_words(attrs, verb):
    if attrs.get("proxy") in ("::", "0.0.0.0"):
        attrs["proxy"] = ""
    return suites(attrs, verb)


def sstp_certificate(values):
    if not yes(values.get("verify-server-certificate", "false")):
        return None
    try:
        data.server_certificate(values["connect-to"])
    except ValueError:
        return f"the certificate of {values['connect-to']} is not on this router"
    return None


def serial(attrs, verb):
    """Channel 0 of a new link is the port itself."""
    if verb == "add":
        for key in ("data-channel", "info-channel"):
            if attrs.get(key) == "0":
                del attrs[key]
        if attrs.get("null-modem") == "true":
            for key in ("ring-count", "modem-init", "phone", "apn", "dial-command"):
                attrs.pop(key, None)
    return {key: value for key, value in attrs.items() if verb == "set" or value != ""}


def port(row):
    return {**{key: row.get(key) or 0 for key in ("data-channel", "info-channel")}, "port": row.get("port") or "*FFFFFFFF",
            **{key: row.get(key) or "" for key in ("modem-init", "phone", "user")}, "null-modem": row.get("null-modem", True)}


def attached(values):
    return "the port is not set" if values.get("port", "*FFFFFFFF") == "*FFFFFFFF" else None


def pppoe_server(row):
    broken = data.on(row.get("invalid"))
    return {**limits(row), **fits(row), "allow": None, "accept-empty-service": None, "invalid": broken,
            ".about": f"Not in use: {row.get('state', 'stopped')}." if broken else None,
            "pool-prefix-length": None if row.get("pool-prefix-length") == 24 else row.get("pool-prefix-length"),
            "max-sessions": row.get("max-sessions") or "unlimited"}


def pppoe_words(attrs, verb):
    if attrs.get("max-sessions") in ("unlimited", ""):
        attrs["max-sessions"] = "0"
    return sized(numbers(attrs, verb), verb)


def account(service):
    """The server that a binding of OpenVPN belongs to."""
    def waits(values):
        servers = data.call("interface/ovpn-server/server")
        if not servers:
            return "there is no OpenVPN server"
        return None if len(servers) == 1 or values.get("server") else "the server is not set, and there is more than one"
    return waits


def ovpn_login(values):
    """OpenVPN asks on the console for the part of a login that is missing."""
    missing = [name for name in ("user", "password") if not values.get(name)]
    alone = values.get("certificate") in (None, "", "none", "*0")
    return f"the {missing[0]} is not set" if len(missing) == 1 or missing and alone else None


def ovpn_client(row):
    """What OpenROS has besides the settings of the reference is listed only when it is not the usual."""
    return {"mrru": None, **{key: row.get(key) if row.get(key) != usual else None
                             for key, usual in (("keepalive-timeout", 60), ("key-renegotiate-sec", 3600))}}


def ovpn_account(row, up):
    own = {} if row.get("address") and not data.on(row.get("dynamic")) else {"address": None, "server": None}
    return {**own, "mru": None}


def ovpn_server(row):
    local = data.profile(row.get("default-profile")).get("local-address") or "0.0.0.0"
    derived = str(data.ipaddress.IPv4Network((local, data.ipaddress.ip_network(row["network"]).prefixlen), strict=False)) == row["network"]
    signer = None
    with contextlib.suppress(OSError, ValueError):
        signer = data.authority(row["certificate"])
    return {".about": None if data.shared_name(row) else f"No rule can use the interface of its users. {entries.TOO_LONG}, and no other "
                                                         "interface may have it.",
            "mrru": None, "network": None if derived else row["network"], "local-address": None if row["local-address"] == "0.0.0.0" else row["local-address"],
            "ca-certificate": None if row.get("ca-certificate") == signer else row.get("ca-certificate"), "redirect-gateway": {"both": "def1,ipv6"}.get(row.get("redirect-gateway"), row.get("redirect-gateway")),
            "netmask": data.ipaddress.ip_network(row["network"]).prefixlen, "inactive": False,
            "tun-server-ipv6": row.get("tun-server-ipv6") or "::", "user-auth-method":
            "" if row["user-authentication-method"] == "certificate" else row["user-authentication-method"]}


def ovpn_words(attrs, verb):
    if attrs.get("tun-server-ipv6") == "::":
        attrs["tun-server-ipv6"] = ""
    if attrs.get("user-authentication-method") == "":
        attrs["user-authentication-method"] = "certificate"
    return {key: value for key, value in attrs.items() if verb == "set" or value != ""}


def ovpn_ready(values):
    name = values.get("default-profile") or "default"
    if values.get("certificate") in (None, "", "none", "*0"):
        return "the certificate is not set"
    try:
        data.authority(values["certificate"])
    except ValueError as exc:
        return str(exc)[0].lower() + str(exc)[1:]
    return None if data.profile(name).get("local-address") else f"the PPP profile {name} has no local-address"


# ---- Ethernet over other networks ----
def ethernet(row):
    return {"mtu": "auto" if row.get("max-mtu") == 1400 else row.get("max-mtu"), "l2tp-proto-version": "l2tpv3-" + row["encapsulation"],
            "unmanaged": True, "unmanaged-mode": True, "use-ipsec": False,
            "mac-address": row.get("mac-address") or data.devices().get(row.get("actual-interface"), {}).get("address", "").upper() or None,
            **{key: row.get(key) or None for key in ("send-cookie", "peer-cookie")}}


def ethernet_words(attrs, verb):
    if attrs.get("max-mtu") == "auto":
        attrs["max-mtu"] = "1400"
    if "encapsulation" in attrs:
        attrs["encapsulation"] = attrs["encapsulation"].removeprefix("l2tpv3-")
    attrs.pop("unmanaged-mode", None)
    return attrs


def session_ids(values):
    if not yes(values.get("unmanaged-mode")):
        return "a session with a control connection is not available yet, set unmanaged-mode=yes and the IDs of both ends"
    return next((f"the {name} is not set" for name in ("connect-to", "local-address", "local-tunnel-id", "remote-tunnel-id",
                                                       "local-session-id", "remote-session-id") if not values.get(name)), None)


def wire(verb, attrs, row):
    made = wires.wire(verb, attrs, row)
    if verb == "add":
        ident = next(row[".id"] for row in data.call(wires.vpls.PATH) if wires.wire_id(row) == made[".id"])
        return {".id": ident}
    return made


def labelled():
    """The two ends of a wire agree on its labels with LDP. What this router lacks for it."""
    from openros_routing_policy import LDP
    from openros_winbox_routing_data import configured
    from openros_ldp import families
    if not any("ip" in families(row) and "waiting" not in row and not row["disabled"] for row in configured()[LDP]):
        return "there is no IPv4 instance in /mpls/ldp that works"


class Wires(Kept):
    """What a wire always does is listed once somebody gave it, as on the reference. lack: what the router lacks for it."""
    WHY = {"pw-type": ": the wires of OpenROS carry frames as they are, without a tag of their own",
           "pw-control-word": ": Linux does not put this word into a frame",
           "disable-running-check": ": the port of a wire is there while both ends agree on its labels",
           "vrf": ": the peers of these services are reached through the main table"}
    refused = {"cisco-id": ": OpenROS speaks RFC 4761, where the site ID tells the routers apart",
               "interface-list": ": the wires of a service are ports of its bridge only",
               "bridge-horizon": ": the wires of a service never pass frames to each other"}

    def __init__(self, name, wants, fixed, lack, plain=None, **more):
        """plain: {property: the usual value}, which is listed once somebody gave it, too."""
        super().__init__(name, wants, fixed={**fixed, "pw-control-word": "default"}, **more)
        self.lack, self.plain = lack, plain or {}
        self.spec["explicit"] = sorted(self.fixed | self.plain)
        self.spec.setdefault("export", {})["given"] = sorted(self.fixed)

    def derive(self, row):
        super().derive(row)
        for key in self.fixed.keys() - set(row.get("_explicit", ())):
            row.pop(key, None)
        for key, value in self.plain.items():
            if row.get(key) == value and key not in row.get("_explicit", ()):
                del row[key]
        if row.get("disabled") != "true" and ".about" not in row and (missing := self.lack()):
            row[".about"] = f"Not in use: {missing}."

    def prepare(self, wanted, row, given):
        for key, value in self.fixed.items():
            if given.get(key, value) != value:
                raise unsupported(key, given[key], self.WHY[key])
        if self.plain and given.get("vpls-id"):
            raise unsupported("vpls-id", given["vpls-id"], ": it belongs to the signaling of Cisco. A wire has cisco-static-id")
        kept = {key: wanted[key] for key in self.fixed if key in wanted}
        return {**super().prepare(wanted, row, given), **kept}

    def attributes(self, values, names):
        return super().attributes(values, [name for name in names if name not in self.fixed])


def partnered():
    """The routers of a service find each other with sessions of its own."""
    if not any(not data.on(row.get("disabled")) for row in data.call(wires.bgp.PEER)):
        return "the service has no peer. The shell command openros interface vpls bgp-vpls peer add makes one"


def service(row):
    """A VPLS service whose wires BGP signals. Its labels are listed when they are not those that a new one gets."""
    size, last = int(row["block-size"]), int(data.call(wires.mpls.SETTINGS)[0].get("platform-labels") or wires.mpls.LAST)
    usual = size == wires.bgp.DEFAULTS[wires.bgp.SERVICE]["block-size"] and int(row["label-base"]) in range(last - size, last - 17 * size, -size)
    return {**({"label-base": None, "block-size": None} if usual else {}), "block-offset": None if int(row["block-offset"]) == 1 else row["block-offset"],
            "pw-type": "vpls", "pw-control-word": "default", "vrf": "main", "bridge-pvid": row.get("bridge-pvid") or None,
            "bridge-cost": row.get("bridge-cost") or None, "bridge-horizon": None, "inactive": not int(row.get("forwarding") or 0)}


def services(name):
    return Wires(name, ("name", "rd", "site-id", "import-route-targets", "export-route-targets", "bridge"),
                 {"pw-type": "vpls", "vrf": "main"}, partnered, read=service, at=page(wires.bgp.SERVICE),
                 save=wires.switched_saver(wires.bgp.SERVICE, prepare=wires.service), names={"rd": "route-distinguisher"})


def wired(row):
    return {"pw-type": "raw-ethernet", "pw-control-word": "default", "disable-running-check": "no", "vpls-id": None,
            "bridge-horizon": str(row.get("bridge-horizon") or "") or None, "bridge-pvid": row.get("bridge-pvid") or None,
            "bridge-cost": row.get("bridge-cost") or None, "running": data.on(row.get("running"))}


def singleton(name, prepare, rules=None, read=None, write=None, kind=Kept, **more):
    """The settings of a server that OpenROS has one of."""
    def words(attrs, verb):
        attrs = numbers(attrs, verb)
        return write(attrs, verb) if write else attrs
    return kind(name, save=data.settings(name, rules, prepare), write=words,
                read=lambda row: {**limits(row), **(read(row) if read else {})}, **more)


def l2tp_words(attrs, verb):
    # The backend has a switch of this name, and the reference has a third value.
    if attrs.get("use-ipsec") in ("true", "false"):
        attrs["use-ipsec"] = "yes" if attrs["use-ipsec"] == "true" else "no"
    return attrs


def l2tp_server(row):
    return {"use-ipsec": data.l2tp_sealed(row)}


# ---- users and sessions ----
class Profiles(Kept):
    """The two built-in profiles have fixed numbers, which is what other routers' exports name them by."""
    NUMBERS = {"default": "*0", "default-encryption": "*FFFFFFFE"}

    def rows(self):
        return [{**row, **({"_id": self.NUMBERS[row["name"]]} if row["name"] in self.NUMBERS else {})} for row in super().rows()]

    def prepare(self, wanted, row, given):
        import openros_winbox_vpn_windows as windows
        built_in = row is not None and row.get("default") == "true"
        if "change-tcp-mss" in given and not (built_in and given["change-tcp-mss"] == row.get("change-tcp-mss")):
            windows.segments(given["change-tcp-mss"], {})
        return super().prepare(wanted, row, given)


def profile(row):
    known = row["name"] in Profiles.NUMBERS
    return {"default": known, "change-tcp-mss": "yes" if known else None,
            "use-ipv6": row.get("use-ipv6") or ("yes" if known else "default"),
            "use-encryption": row.get("use-encryption") or "default",
            # A value that was taken away is not listed as an empty one.
            **{key: None for key in ("local-address", "remote-address", "rate-limit", "bridge", "bridge-port-vid", "dns-server", "wins-server",
                                     "incoming-filter", "outgoing-filter", "interface-list", "insert-queue-before", "parent-queue",
                                     "queue-type", "remote-ipv6-prefix-pool", "remote-ipv6-prefix-reuse", "dhcpv6-pd-pool",
                                     "dhcpv6-lease-time", "dhcpv6-use-radius") if row.get(key) == ""},
            **{key: compact(row[key] * 10 ** 9) if row.get(key) else None for key in ("session-timeout", "idle-timeout")}}


def profile_words(attrs, verb):
    # A queue or a pool that is not there would leave the users without their limit or their prefix.
    for key, menu, words in (("queue-type", "queue/type", ()), ("parent-queue", "queue/simple", ("none",)),
                             ("insert-queue-before", "queue/simple", ("first", "bottom")),
                             ("remote-ipv6-prefix-pool", "ipv6/pool", ("none",)), ("dhcpv6-pd-pool", "ipv6/pool", ("none",))):
        names = attrs[key].split("/") if attrs.get(key) and key == "queue-type" else [attrs[key]] if attrs.get(key) else []
        if key == "queue-type" and len(names) == 1:
            raise EngineError("expected value of download-queue")
        if any(name not in words and not known(menu, name) for name in names):
            raise EngineError(f"input does not match any value of {'pool' if 'ipv6' in menu else 'queue'}")
    for key in ("session-timeout", "idle-timeout"):
        if key in attrs:
            attrs[key] = str(nanoseconds(attrs[key]) // 10 ** 9) if attrs[key] else "0"
    return attrs


def secret(row):
    from openros_ppp_follow import left
    when = left().get(row["name"])
    return {"service": "async" if row["service"] == "ppp" else row["service"],
            "last-logged-out": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(when)) if when else None}


def secret_words(attrs, verb):
    if attrs.get("service") == "async":
        attrs["service"] = "ppp"
    return attrs


class Sessions(Menu):
    """The users who are connected. Removing one ends the session."""

    def __init__(self, name):
        super().__init__(name, source=data.sessions, read=self.listed)

    @staticmethod
    def listed(row):
        ident = row.get("session-id")
        return {"uptime": seconds(row.get("uptime")), "session-id": f"0x{ident}" if ident else None, "encoding": row.get("encoding"),
                "caller-id": row.get("caller-id") or "", "service": "async" if row["service"] == "ppp" else row["service"]}

    def rows(self):
        found = super().rows()
        for item in found:
            if number := item.get("session-id"):
                # The number of an item is the one of its session without the 1 in 0x81.
                item["_id"] = f"*{int(number, 16) & ~0x1000000:X}"
        return found

    def remove(self, key):
        data.end_session("remove", {}, next(row for row in self.raw() if str(row[".id"]) == key))


def tunnel_secret(row):
    return {"address": row["address"] if "/" in row["address"] else row["address"] + "/32"}


# ---- IPsec ----
def known(menu, name):
    return any(row["name"] == name for row in data.call(menu))


def with_mask(address):
    """An address of the other end as the reference lists it. A name stays a name."""
    text = str(address or "")
    return text + ("/32" if "." in text else "/128") if "/" not in text and (":" in text or text.replace(".", "").isdigit()) else text


def made(row):
    """The flag of an entry that a tunnel with an ipsec-secret made, and a number away from those the engine gives."""
    if not row.get("dynamic"):
        return {"dynamic": False}
    return {"dynamic": True, "_id": f"*{FOREIGN | zlib.crc32(row['.id'].encode()) >> 4:X}"}


def notes(row):
    """Why a peer is not in use, or whom it cannot serve."""
    if row.get("held"):
        return f"Not in use: {row['held']}."
    if row.get("shared"):
        name, address, here = row["shared"][0]
        return (f"Clients at {address}" + (f" that call {here}" if here else "") + f" get the key of {name}. To tell them apart, set "
                + ("" if here else "local-address on that peer or ") + "a name as my-id on its identity."
                + (f" The same is true of {len(row['shared']) - 1} more." if row["shared"][1:] else ""))
    return None


def peer(row):
    anyone = row["address"] in ("0.0.0.0/0", "::/0")
    return {"address": None if anyone and row.get("dynamic") else with_mask(row["address"]), "passive": row["passive"] or None,
            "responder": row["passive"], "port": row.get("port"), **({} if row.get("dynamic") else {"ppk-secret": ""}),
            ".about": notes(row), **made(row)}


def peer_words(attrs, verb):
    if attrs.get("port") == "":
        attrs["port"] = "0"
    return attrs


class Peers(Kept):
    def prepare(self, wanted, row, given):
        wanted = super().prepare(wanted, row, given)
        if row is None and not wanted.get("address") and "passive" not in given:
            # Nobody to call. It stays like that when an address comes later.
            wanted["passive"] = "true"
        return wanted

    def derive(self, row):
        super().derive(row)
        if row.get("address") in (None, "", "0.0.0.0/0", "::/0"):
            # Without an address the router cannot be the one that calls.
            row.update({"passive": "true", "responder": "true"})
            row.pop("port", None)


def peer_exists(values):
    return None if known(ipsec.PEER, values["peer"]) else f"the peer {values['peer']} is not complete"


NEEDS = {"pre-shared-key": ("secret",), "rsa-key": ("key", "remote-key"), "digital-signature": ("certificate",)}
CREDENTIALS = ("secret", "key", "remote-key", "certificate", "remote-certificate")


# The peer of the L2TP server, which every other router calls so too.
L2TP = "l2tp-in-server"


def identity_ready(values):
    method = values.get("auth-method") or "pre-shared-key"
    if method not in NEEDS:
        raise unsupported("auth-method", method)
    missing = next((name for name in NEEDS[method] if values.get(name) in (None, "", "none")), None)
    return f"the {missing} is not set" if missing else peer_exists(values)


class Identities(Kept):
    def derive(self, row):
        super().derive(row)
        if row.get("generate-policy", "no") == "no" and row.get("policy-template-group") == "default":
            del row["policy-template-group"]  # Nothing is generated from the templates.
        if row.get("my-id") == "address":
            row["my-id"] = "address:0.0.0.0"

    def secrets(self, row):
        secret = ipsec.secret_of(row["_key"])
        return {"secret": secret} if secret else {}


def identity(row):
    server = row.get("dynamic") and row["peer"] == L2TP
    return {"auth-method": row["auth-method"], "generate-policy": "port-strict" if server else "no", "secret": None, **made(row),
            **({"comment": row["peer"]} if server else {}), **({"remote-id": "ignore"} if row.get("dynamic") else {}),
            "policy-template-group": row.get("policy-template-group"), "mode-config": row.get("mode-configuration"),
            "remote-certificate": row.get("remote-certificate") or ("none" if row["auth-method"] == "digital-signature" else None)}


def identity_words(attrs, verb):
    for key in ("my-id", "remote-id"):
        if attrs.get(key) == "auto":
            attrs[key] = ""
        elif attrs.get(key) == "ignore":
            raise EngineError(f"{key}=ignore is not supported by OpenROS: the identity of the other endpoint is always checked")
    for key in ("remote-certificate", "mode-configuration"):
        if attrs.get(key) == "none":
            attrs[key] = ""
    return attrs


PROTOCOL = {"ipencap": "ip-encap"}


def policy(row):
    shown = {"protocol": {value: name for name, value in PROTOCOL.items()}.get(row["protocol"], row["protocol"]), **made(row)}
    if row["template"]:
        built_in = row[".id"] == ipsec.BUILT_IN_TEMPLATE
        # An export leaves out an end that is every address. Only a template has this as its usual value.
        every = tuple(key for key in ("src-address", "dst-address") if row[key] == ipsec.FRESH[key])
        return {**shown, "template": True, "default": built_in, "_derived": every, "_verbose": every,
                **({"_id": "*FFFFFF"} if built_in else {})}
    if row.get("dynamic") and not row["tunnel"]:
        return {**shown, "invalid": False, "template": None, "active": row["active"], "sa-src-address": None, "sa-dst-address": None}
    return {**shown, "invalid": False, "template": None, "active": row["active"],
            "sa-src-address": row["sa-src-address"] or "0.0.0.0", "sa-dst-address": row["sa-dst-address"] or "0.0.0.0",
            "_derived": ("sa-src-address", "sa-dst-address"), "_verbose": ("sa-src-address", "sa-dst-address")}


def policy_words(attrs, verb):
    if "protocol" in attrs:
        attrs["protocol"] = PROTOCOL.get(attrs["protocol"], attrs["protocol"])
    if attrs.get("peer") == "":
        del attrs["peer"]
    return attrs


class OvpnClient(Kept):
    def prepare(self, wanted, row, given):
        wanted = super().prepare(wanted, row, given)
        if row is None and not wanted.get("mac-address"):
            wanted["mac-address"] = data.own_mac().upper()
        # Only a client without a connection of its own has to say that it leaves.
        before, after = (row or {}).get("protocol") == "udp", wanted.get("protocol") == "udp"
        if before != after and "disconnect-notify" not in given:
            wanted["disconnect-notify"] = "true" if after else "false"
        return wanted


class Policies(Kept):
    """The policies and the templates of the policy groups, in one order. Those of the tunnels come after the built-in template."""
    TEMPLATE = {"group", "src-address", "dst-address", "protocol", "proposal", "template", "disabled", "comment"}
    IDLE = {"invalid": "false", "active": "false", "ph2-count": "0", "ph2-state": "no-phase2", "sa-src-address": "0.0.0.0",
            "sa-dst-address": "0.0.0.0"}

    def derive(self, row):
        super().derive(row)
        if row.get("default") != "true":
            row.pop("default", None)
        if row.get("template") != "true":
            row.update({key: value for key, value in self.IDLE.items() if row.get(key) in (None, "")
                        and not (row.get("dynamic") == "true" and key.startswith("sa-"))})

    def rows(self):
        return sorted(super().rows(), key=lambda row: 0 if row.get("default") == "true" else 1 if row.get("dynamic") == "true" else 2)

    def lacking(self, values):
        if yes(values.get("template")):
            return None
        for name in ("src-address", "dst-address", "peer"):
            if not values.get(name):
                return f"the {name} is not set"
        # The template that allows it can come later in the same import. While it is disabled it needs none.
        return peer_exists(values) or (None if yes(values.get("disabled")) else ipsec.unfit(
            {**values, "protocol": PROTOCOL.get(values.get("protocol"), values.get("protocol") or "all")}))

    def prepare(self, wanted, row, given):
        template = yes({**(row or {}), **wanted}.get("template"))
        if row is not None and yes(row.get("template")) and not template:
            raise EngineError("failure: cannot convert template to policy")
        if not template and given.get("group") not in (None, "default"):
            raise EngineError("Only a policy template belongs to a group. Give template=yes as well")
        ends = {"0.0.0.0"}
        for other in data.call(ipsec.PEER) if given.keys() & {"sa-src-address", "sa-dst-address"} else ():
            if other["name"] == wanted.get("peer"):
                # An export with all values has the ends of the tunnel, which come from the peer.
                ends |= {str(other.get("local-address") or "0.0.0.0"), str(other["address"]).partition("/")[0]}
        for key in ("src-address", "dst-address", "sa-src-address", "sa-dst-address"):
            if wanted.get(key) in ends and key.startswith("sa-") or row and key in row and wanted.get(key) == row[key]:
                wanted.pop(key, None)
        if template and row is None:
            for key in set(wanted) - self.TEMPLATE:
                if given.get(key) not in (None, self.spec["props"][key].get("d")):
                    raise EngineError(f"a policy template has no {key}")
                wanted.pop(key, None)
        return super().prepare(wanted, row, given)

    def add(self, values):
        if yes(values.get("template")):
            attrs = {key: value for key, value in values.items() if key in self.TEMPLATE and value is not None}
            return str(self.call("add", self.attributes({"group": "default", **attrs}, ["group", *attrs]))[".id"])
        values = {key: value for key, value in values.items() if key not in ("template", "group")}
        return super().add(values)

    def set(self, key, values, changed):
        if not yes(values.get("template")):
            changed = changed - {"template", "group"}
        elif "template" in changed:
            # A policy becomes a template. It keeps its place and what a template has too.
            changed = {name for name in changed & self.TEMPLATE if values.get(name)}
        return super().set(key, values, changed)


def group(row):
    return {"default": row["name"] == "default"}


# The groups of a key exchange in the order the reference lists them.
GROUPS = ("x25519", "ecp521", "ecp384", "ecp256", "modp8192", "modp6144", "modp4096", "modp3072", "modp2048", "modp1536", "modp1024", "modp768")


def algorithms(row):
    groups = [name for name in str(row.get("dh-group") or "").split(",") if name]
    return {"default": row["name"] == "default" or None, "lifetime": row["lifetime"],
            **({"prf-algorithms": None} if row.get("prf-algorithms") == "auto" else {}),
            **({"dh-group": ",".join(sorted(groups, key=lambda name: GROUPS.index(name) if name in GROUPS else len(GROUPS)))} if groups else {})}


def mode_config(row):
    return {"address-pool": row.get("address-pool") or None, "_usual": {} if row["responder"] else {"use-responder-dns": "exclusively"},
            "address-prefix-length": row["address-prefix-length"] if row["responder"] else None,
            "use-responder-dns": None if row["responder"] else row["use-responder-dns"], "system-dns": row["system-dns"] if row["responder"] else None,
            "static-dns": None if row["system-dns"] or not row.get("static-dns") else row["static-dns"]}


def split(row):
    if row.get("responder") == "true":
        row.setdefault("split-dns", "")
        row.setdefault("system-dns", "true")
        row.pop("connection-mark", None)  # Only the other end marks connections.
        row["_derived"] = (*row.get("_derived", ()), "responder")  # An export of the reference has no word for it.


def mode_words(attrs, verb):
    if attrs.get("address-pool") == "none":
        attrs["address-pool"] = ""
    if attrs.get("address-prefix-length") == "":
        del attrs["address-prefix-length"]
    return attrs


class Modes(Kept):
    """A new router of the reference has an entry that asks the other end for any address. This router asks for an address
    it knows, so that the traffic is covered before the tunnel is up. The entry is listed, and nothing can use it."""
    ASKING = "request-only"

    def rows(self):
        rows = super().rows()
        if any(row["name"] == self.ASKING for row in rows):
            return rows
        note = "Not available: OpenROS asks for one fixed address. Add an entry with responder=no and an address."
        return [{"_key": self.ASKING, "_derived": (), "name": self.ASKING, "default": "true", "responder": "false",
                 "use-responder-dns": "exclusively", ".about": note}, *rows]

    def set(self, key, values, changed):
        if key == self.ASKING:
            raise EngineError(f"{key} cannot be changed on OpenROS yet")
        return super().set(key, values, changed)

    def remove(self, key):
        if key == self.ASKING:
            raise EngineError(f"{key} cannot be removed")
        return super().remove(key)


def range_set(values):
    if values.get("address") or values.get("address-pool") not in (None, "", "none"):
        return None
    return "neither the address nor the address-pool is set"


class Keys(Menu):
    """The key pairs, and the public keys of other routers."""

    def __init__(self, name):
        super().__init__(name, at=page(ipsec.KEY), read=self.listed, commands={
            "generate-key": (self.generate, ("name",)), "export-pub-key": (self.export, ("key",)),
            "import": (self.bring, ("file-name",))})

    @staticmethod
    def listed(row):
        return {"key-size": str(row["key-size"]), "private-key": row["local"], "rsa": row["algorithm"] == "rsa", "public-key": None,
                "algorithm": None if row["algorithm"] == "rsa" else row["algorithm"]}

    def generate(self, values, rows):
        size = values.get("key-size", "2048")
        if not values.get("name"):
            raise EngineError("missing value(s) of argument(s) name")
        if size not in map(str, ipsec.RSA_SIZES):
            raise EngineError("choose a key-size of 2048, 3072 or 4096: a shorter RSA key is not secure")
        self.act(ipsec.change, ipsec.KEY, "generate-key", {"name": values["name"], "algorithm": "rsa", "key-size": int(size)})

    def export(self, values, rows):
        key = next((key for key in data.call(ipsec.KEY) if values.get("key") in (key["name"], key[".id"])), None)
        lacking = [name for name in ("key", "file-name") if not values.get(name)]
        if lacking:
            raise EngineError("missing value(s) of argument(s) " + " ".join(lacking))
        if key is None:
            raise EngineError("input does not match any value of key")
        file = values["file-name"]
        made = data.call(ipsec.KEY, "export-public-key", {".id": key[".id"]})
        self.act(data.call, "file", "add", {"name": file if "." in file else file + ".pem", "contents": made["pem"]})

    def bring(self, values, rows):
        for name in ("file-name", "name"):
            if not values.get(name):
                raise EngineError(f"missing value(s) of argument(s) {name}")
        contents = data.stored(values["file-name"])
        if "PRIVATE KEY-----" in contents:
            self.act(ipsec.import_private, values["name"], contents, values.get("passphrase", ""))
        else:
            self.act(ipsec.change, ipsec.KEY, "import-key", {"name": values["name"], "public-key": contents.strip()})


def ended(name, verb, unnamed=()):
    def run(values, rows):
        kind = values.get("sa-type", "all")
        store.act(ipsec.change, name, verb, {"sa-type": kind} if verb == "flush" else {})
    store = Menu(name, read=ACTIVE[name], commands={verb: (run, unnamed)})
    return store


def active(row):
    tunnel = row.get("tunnel")
    return {**({"id": None, "comment": tunnel if tunnel == L2TP else None} if tunnel else {}), "uptime": seconds(row.get("uptime")), "last-seen": seconds(row["last-seen"]) if row.get("last-seen") else None,
            "responder": row["side"] == "responder", "natt-peer": row["natt-peer"], "ppk": None if tunnel else row["ppk"],
            "port": None if tunnel else row.get("remote-port"), "spii": row.get("initiator-spi"), "spir": row.get("responder-spi")}


def installed(row):
    return {"AH": row["protocol"] == "ah" or None, "ESP": row["protocol"] == "esp" or None, "enc-algorithm": row["encr-algorithm"],
            "enc-key-size": row["encr-key-size"], "addtime": row["current-addtime"], "seen-traffic": bool(row["current-bytes"]),
            "replay": row["replay-window"], "hw-aead": False,
            "expires-in": seconds(row["expires-in"]),
            "add-lifetime": "/".join(seconds(part) for part in row["add-lifetime"].split("/"))}


ACTIVE = {ipsec.ACTIVE: active, ipsec.SA: installed}


# ---- commands besides the usual ones ----
class Offers(Turns):
    """The PPPoE servers that answer on an interface."""
    columns, pace = ("service", "mac-address", "ac-name"), 1

    def start(self, values):
        if "interface" not in values:
            raise missing("interface")
        return {"interface": interface(values)}

    def work(self, task):
        data.pppoe_scan(task)

    def listed(self, rows):
        return [{key: str(row.get(key) or "") for key in self.columns} for row in rows.values()]


class Carriers(Turns):
    """The mobile networks the modem of the router finds."""
    columns, numbers = ("operator", "mcc-mnc", "access-technology", "signal-strength"), {"mcc-mnc": "code"}

    def __init__(self, values, rows):
        self.item = rows[0]["name"]
        super().__init__(values)

    def start(self, values):
        return {"interface": self.item}

    def work(self, task):
        data.ppp_scan(task)

    def listed(self, rows):
        return [{key: str(row.get(self.numbers.get(key, key)) or "") for key in self.columns} for row in rows.values()]


class Modem(Block):
    """What is known of the modem behind a PPP client."""
    columns = ("modem-status", "manufacturer", "model")

    def __init__(self, values, rows):
        self.item = rows[0]["name"]
        super().__init__(values)

    def start(self, values):
        return {"interface": self.item}

    def work(self, task):
        data.ppp_info(task)

    def row(self, task):
        found = {**task.answer, "modem-status": task.answer.get("status")} if task.answer else {}
        return {key: str(found[key]) for key in self.columns if found.get(key)}


def chosen_one(tool):
    """A command for one item. An interface that waits for a value has no modem yet."""
    def run(values, rows):
        if not rows:
            raise missing("number")
        return tool(values, rows)
    return run


class Work:
    """A task without a window: one that ends by itself, and says what it did."""

    def __init__(self, work, **attrs):
        self.attrs, self.answer = {key: value for key, value in attrs.items() if value not in (None, "")}, {}
        try:
            work(self)
        except ValueError as error:
            raise failed(str(error)) from None


def file_of(values, key):
    name = values.get(key)
    if name and all(row["name"] != name for row in data.call("file")):
        raise EngineError(f"input does not match any value of {key}")
    return name


def ovpn_export(values, rows):
    if not values.get("server-address"):
        raise missing("server-address")
    servers = [row["name"] for row in data.call("interface/ovpn-server/server")]
    if values.get("server", next(iter(servers), "")) not in servers:
        raise EngineError("input does not match any value of server" if servers else "failure: there is no OpenVPN server")
    return Work(data.ovpn_export, server=values.get("server", servers[0]), address=values["server-address"], ca=file_of(values, "ca-certificate"),
                cert=file_of(values, "client-certificate"), key=file_of(values, "client-cert-key")).answer


def ovpn_import(values, rows):
    if not values.get("file-name"):
        raise missing("file-name")
    return Work(data.ovpn_import, file=file_of(values, "file-name"), passphrase=values.get("key-passphrase"), user=values.get("ovpn-user"),
                password=values.get("ovpn-password"), skip="true" if yes(values.get("skip-cert-import")) else None).answer


COMMANDS = {
    "interface/pppoe-client": {"scan": (runs(Offers), ("interface",), (*TABLE, "interface", "proplist"))},
    "interface/ppp-client": {
        "info": (chosen_one(Modem), ("number",)), "scan": (chosen_one(Carriers), ("number",)),
        "at-chat": (refuses("OpenROS has no way yet to give a command to the modem of a PPP client"), ("number",)),
        "firmware-upgrade": (refuses("OpenROS has no firmware for modems. Use the program of their maker"), ("number",))},
    "interface/ovpn-client": {"import-ovpn-configuration": (ovpn_import, ("file-name",))},
    "interface/ovpn-server/server": {"export-client-configuration": (ovpn_export, ("server",))},
    "ip/ipsec/key/psk": {"generate": (refuses("OpenROS takes a pre-shared key in the identity and has no list of keys yet"), ("peer",))},
}


def plain(name, **more):
    """A menu that stands for one of the backend as it is, with the reasons of what it refuses."""
    store = Menu(name, **more)
    store.refused = data.WHY.get(name, {})
    return store


MENUS = {
    "ppp/aaa": plain,
    "ppp/active": Sessions,
    "ppp/profile": lambda name: Profiles(name, read=profile, write=profile_words, save=data.by_reference(name),
                                         same={"use-mpls": IDLE_WORDS, "use-compression": IDLE_WORDS, "use-upnp": IDLE_WORDS}),
    "ppp/secret": lambda name: Kept(name, ("password",), read=secret, write=secret_words),
    "ppp/l2tp-secret": lambda name: Kept(name, ("secret",), at=page("interface/l2tp-server/l2tp-secret"), read=tunnel_secret),
    "interface/pptp-client": lambda name: link(
        name, 11, wants=("password",), calls=("connect-to", 4, "pptp"), read=protected, note=UNSAFE, ours={"allow": "mschap2"}),
    "interface/sstp-client": lambda name: link(
        name, 52, data.sstp_client, wants=("password",), calls=("connect-to", 0, "sstp"), waits=sstp_certificate, read=sstp_client, write=sstp_words,
        names={"http-proxy": "proxy", "certificate": "client-certificate"},
        ours={"allow": "mschap2", "ciphers": "aes256-sha,aes256-gcm-sha384"},
        fixed={"authentication": "mschap2", "verify-server-address-from-certificate": "true"}),
    "interface/l2tp-client": lambda name: link(
        name, 34, data.l2tp_client, kind=Sealed, wants=("password",), waits=l2tp_policy, calls=("connect-to", 4, "l2tp"), read=protected,
        fixed={"l2tpv3-cookie-length": "0"},
        ours={"allow": "mschap2"}),
    "interface/pppoe-client": lambda name: link(
        name, 18, wants=("interface", "user", "password"), read=lambda row: {**fits(row), "invalid": False}, write=sized,
        names={"interface": "interfaces", "service-name": "service"}),
    "interface/ppp-client": lambda name: link(
        name, 20, data.ppp_client, wants=("user", "password"), waits=attached, read=lambda row: {**methods(row), **port(row)}, write=serial,
        ours={"dial-on-demand": "false"}),
    "interface/ppp-server": lambda name: link(
        name, 19, waits=attached, read=lambda row: {**limits(row), **port(row)}, write=serial, fixed={"authentication": "mschap2"}),
    "interface/ovpn-client": lambda name: link(
        name, 44, data.ovpn_client, waits=ovpn_login, calls=("connect-to", 0, "ovpn"), read=ovpn_client, kind=OvpnClient,
        names={"route-nopull": "don-t-add-pushed-routes-route-nopull"},
        ours={"cipher": "aes256-gcm", "auth": "sha256"}),
    "interface/pptp-server": lambda name: server(name, 10, read=lambda row, up: {
        ".about": UNSAFE} if up and data.on(row.get("dynamic")) else {}),
    "interface/l2tp-server": lambda name: server(name, 33),
    "interface/sstp-server": lambda name: server(name, 51, read=lambda row, up: {"hw-crypto": False if up else None, "mru": None}),
    "interface/pppoe-server": lambda name: server(name, 16, read=lambda row, up: {
        "remote-address": row.get("link-caller") or None, "client-address": None, "interface": row.get("interface") if up else None}),
    "interface/ovpn-server": lambda name: server(name, 45, data.ovpn_binding, waits=account("ovpn"), read=ovpn_account),
    "interface/pptp-server/server": lambda name: singleton(name, None, read=lambda row: {
        ".about": f"{UNSAFE} {OLD_IP}" if data.on(row["enabled"]) else None}),
    "interface/sstp-server/server": lambda name: singleton(name, None, read=lambda row: {
        **tls(row), ".about": OLD_IP if data.on(row["enabled"]) else None}, write=suites),
    "interface/l2tp-server/server": lambda name: singleton(name, data.l2tp_server, read=l2tp_server, write=l2tp_words, kind=Sealed,
                                                          fixed={"authentication": "mschap2"}),
    "interface/pppoe-server/server": lambda name: Kept(
        name, ("interface",), read=pppoe_server, write=pppoe_words, save=data.saver(name),
        fixed={"authentication": "mschap2", "accept-empty-service": "true"}),
    "interface/ovpn-server/server": lambda name: Kept(
        name, waits=ovpn_ready, read=ovpn_server, write=ovpn_words, save=data.saver(name, None, data.ovpn_server),
        ours={"auth": "sha256", "cipher": "aes256-gcm", "certificate": None}, also=("disabled",)),
    "interface/l2tp-ether": lambda name: watched(Kept(
        name, waits=session_ids, calls=("connect-to", 4, "l2tp-ether"), read=ethernet, write=ethernet_words, save=data.saver(name, None, data.l2tp_ether),
        source=links(73), names={"mtu": "max-mtu", "l2tp-proto-version": "encapsulation"}, also=("unmanaged-mode",)), dialed),
    "interface/vpls": lambda name: watched(Wires(
        name, ("peer", "cisco-static-id"), {"pw-type": "raw-ethernet", "disable-running-check": "false"}, labelled, {"mtu": "1500", "pw-l2mtu": "1500"},
        read=wired, save=wire, at=page(wires.vpls.PATH),
        names={"peer": "remote-peer", "cisco-static-id": "vpls-id"}), negotiated),
    "routing/bgp/vpls": services,
    ipsec.PEER: lambda name: Peers(name, ("address",), read=peer, write=peer_words, ours={"exchange-mode": "ike2", "passive": "false"}),
    ipsec.IDENTITY: lambda name: Identities(
        name, ("peer",), waits=identity_ready, read=identity, write=identity_words, names={"mode-config": "mode-configuration"},
        also=("auth-method",), fixed={"match-by": "remote-id"}, save=forms.saver(ipsec.IDENTITY, forms.identity)),
    ipsec.SETTINGS: plain,
    ipsec.POLICY: lambda name: Policies(name, read=policy, write=policy_words, save=forms.saver(ipsec.POLICY),
                                        ours=dict.fromkeys(("sa-src-address", "sa-dst-address", "template", "group"))),
    ipsec.GROUP: lambda name: Menu(name, read=group),
    ipsec.PROFILE: lambda name: Kept(
        name, read=algorithms, ours={key: ipsec.DEFAULTS[ipsec.PROFILE][own] for key, own in {
            "dh-group": "dh-group", "enc-algorithm": "encryption-algorithm", "hash-algorithm": "hash-algorithms",
            "prf-algorithm": "prf-algorithms"}.items()} | {"prf-algorithm": "auto"},
        names={"enc-algorithm": "encryption-algorithm", "hash-algorithm": "hash-algorithms", "prf-algorithm": "prf-algorithms"}),
    ipsec.PROPOSAL: lambda name: Kept(name, read=algorithms, ours={key: ipsec.DEFAULTS[ipsec.PROPOSAL][own] for key, own in {
        "auth-algorithms": "auth-algorithms", "enc-algorithms": "encr-algorithms", "pfs-group": "pfs-group"}.items()},
                                      names={"enc-algorithms": "encr-algorithms"}),
    ipsec.MODE: lambda name: Modes(name, waits=range_set, read=mode_config, write=mode_words, derive=split),
    ipsec.BASE + "key/rsa": Keys,
    ipsec.ACTIVE: lambda name: ended(name, "kill-connections"),
    ipsec.SA: lambda name: ended(name, "flush", ("sa-type",)),
}
STORES = tuple(MENUS)


class Stores(dict):
    """The stores, each made when its menu is first asked for."""

    def __contains__(self, name):
        return name in MENUS

    def __missing__(self, name):
        self[name] = MENUS[name](name)
        return self[name]


def stores():
    return Stores()
