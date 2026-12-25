# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Live stores of the command engine for the address, certificate, hotspot and login services.

The backends have most properties under the same names. The stores here say where a value has another word, what a new
item of the reference already has, and which commands a menu knows.
"""
import contextvars
import datetime as dt
import ipaddress
import re
import threading
import time

from openros_dialogue import command as setup
from openros_engine import EngineError, Incomplete, Rendered, compact, unsupported
from openros_engine_menus import management
from openros_engine_system import Menu, chosen, page, refuse, span, yes
from openros_script import Running, nanoseconds


def network_write(attrs, _verb):
    if attrs.get("address"):
        try:
            ipaddress.IPv4Network(attrs["address"])
        except ValueError:
            raise EngineError("failure: invalid network") from None
    return attrs


class Own(Menu):
    """A switch that is off, and a value that is not set, are listed only where a new item of the reference lists them.
    actions: commands of the backend that take the numbers of items. usual: what a property that is not listed stands for.
    told: switches that are listed when they are off, because without them they are on. refused: why a property is not taken."""

    def __init__(self, name, *args, actions=(), usual=None, told=(), refused=None, **values):
        super().__init__(name, *args, **values)
        self.told, self.refused = told, {key: ": " + reason for key, reason in (refused or {}).items()}
        self.commands.update({verb: self.action(verb, *(() if verb.endswith("-all") else ("numbers",)))
                              for verb in actions if verb in self.verbs})
        self.usual = usual or {}

    def rows(self):
        props = self.spec["props"]
        return [{key: value for key, value in row.items() if key[0] in "_." or "d" in props[key] or key in row.get("_empty", ())
                 or value not in ("", self.usual.get(key)) and (
                     key in self.told or not (value == "false" and props[key]["k"] in ("bool", "flag")))}
                for row in super().rows()]

    def prepare(self, wanted, row, given):
        # What the backend always does, and the reference does not list, may be asked for.
        # One that is not listed has its usual value, so that is where it goes when it is taken away.
        for key, value in self.usual.items():
            if key in self.owned:
                if key not in wanted and row and row.get(key):
                    wanted[key] = value
            elif wanted.get(key) == value:
                del wanted[key]
        return wanted


# ---- DHCP ----
CLIENT_STATES = {"searching": "searching...", "released": "stopped", "route-error": "error"}


SILENT = ("The interface is off", "The interface has no link")


def quiet(row, words):
    """The note of an item whose interface carries nothing now, in the words of this menu."""
    return words if row.get("about") in SILENT else row.get("about")


def dhcp_client(row):
    return {"status": CLIENT_STATES.get(row.get("status"), row.get("status")), ".about": quiet(row, "Interface not active")}


def dhcp_matcher(row):
    # One from before had no pool of its own, and leaves its clients in the pool of their server.
    return {"address-pool": row.get("address-pool", ""), **({"server": None, "_written": {"server": "all"}} if row.get("server") == "all" else {})}


def short(identity):
    """The number of a client without the zeros in front of each part."""
    if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2})+", identity or ""):
        return identity
    return ":".join(part.removeprefix("0") for part in identity.split(":"))


def lease(row):
    return {**{key: short(row[key]) for key in ("client-id", "active-client-id") if key in row}, "routes": re.sub(r"/32(?=$|[ ,])", "", row.get("routes") or "")}


def queues(attrs):
    """A queue that is not there would leave the clients without their limit."""
    known = {"queue-type": ("queue/type", ()), "parent-queue": ("queue/simple", ("none",)), "insert-queue-before": ("queue/simple", ("first", "bottom"))}
    for key, (menu, words) in known.items():
        if attrs.get(key) and attrs[key] not in words and all(row["name"] != attrs[key] for row in management().rows_for(menu)):
            raise EngineError("input does not match any value of queue")
    return attrs


def limited(attrs, _verb):
    from openros_dhcp import shape
    try:
        attrs.get("rate-limit") and shape(attrs["rate-limit"])
    except ValueError:
        raise EngineError("failure: invalid rate-limit") from None
    return queues(attrs)


def relay(row):
    return {"local-address": row.get("local-address") or "0.0.0.0", "delay-threshold": row.get("delay-threshold") or "none",
            "dhcp-server-vrf": row.get("dhcp-server-vrf") or "main", "invalid": not row.get("disabled") and not row.get("running")}


def relay_write(attrs, _verb):
    for key, usual in (("local-address", "0.0.0.0"), ("delay-threshold", "none"), ("dhcp-server-vrf", "main")):
        if attrs.get(key) == usual:
            attrs[key] = ""
    if "delay-threshold" in attrs and attrs["delay-threshold"]:
        attrs["delay-threshold"] = service_windows().plain_seconds(attrs["delay-threshold"]) + "s"
    return attrs


def relay_facts(_values, rows):
    found = {row[".id"]: row for row in management().rows_for("ip/dhcp-relay")}
    return [{key: found[row["_key"]].get(key, 0) for key in ("requests", "responses")} for row in rows]


MENUS = {
    "ip/dhcp-relay": lambda name: Own(name, read=relay, write=relay_write, commands={
        "monitor": (later(lambda: monitored(relay_facts)), ("numbers", *ONCE)),
        "reset-counters": (lambda values, rows: management().change(name, "reset-counters", {}) and None, ())}),
    "ip/dhcp-client": lambda name: Own(name, read=dhcp_client, actions=("renew", "release"), refused={
        "allow-reconfigure": "the DHCP client takes no message that it did not ask for"}),
    "ip/dhcp-client/option": Own,
    "ip/dhcp-server": lambda name: Own(name, read=lambda row: {".about": quiet(row, "Interface not running")}, write=limited, usual={
        "conflict-detection": "true", "client-mac-limit": "unlimited", "allow-dual-stack-queue": "true",
        "use-framed-as-classless": "true"}, told=("allow-dual-stack-queue",), commands={"setup": setup(name)}, refused={
            "client-mac-limit": "dnsmasq gives a hardware address one lease", "use-radius": "dnsmasq asks no RADIUS server",
            "use-framed-as-classless": "dnsmasq asks no RADIUS server", "support-broadband-tr101": "dnsmasq has no such option",
            "use-reconfigure": "dnsmasq cannot ask a client to renew"}),
    "ip/dhcp-server/network": lambda name: Own(name, write=network_write),
    "ip/dhcp-server/lease": lambda name: Own(name, read=lease, write=limited, told=("allow-dual-stack-queue",),
                                             usual={"use-src-mac": "false"}, actions=("make-static", "check-status"), refused={
        "use-src-mac": "dnsmasq knows a client by the hardware address inside its request"}, commands={
        "send-reconfigure": (refuse("The DHCP server cannot ask a client to renew. A client asks by itself after half of its lease time"),
                             ("numbers",))}),
    "ip/dhcp-server/option": Own,
    "ip/dhcp-server/option/sets": Own,
    "ip/dhcp-server/matcher": lambda name: Own(name, read=dhcp_matcher),
    "ip/dhcp-server/alert": lambda name: Own(name, actions=("reset-alert",)),
}


# ---- hotspot ----
def hotspot(row):
    return {"HTTPS": row.get("https"), "proxy-status": "running" if row.get("running") else ""}


def noted(row):
    """What the backend says about an item stands above it."""
    if row.get("about"):
        row[".about"] = row.pop("about")


# What a profile lists only while the way of signing in needs it.
NEEDED = {"trial": ("trial-uptime-limit", "trial-uptime-reset", "trial-user-profile"), "cookie": ("http-cookie-lifetime",), "mac": ("mac-auth-mode",)}
ASKING = ("nas-port-type", "radius-accounting", "radius-interim-update", "radius-default-domain", "radius-location-id",
          "radius-location-name", "radius-mac-format")


def hotspot_profile(row):
    ways = row.get("login-by", "").split(",")
    hidden = [key for way, keys in NEEDED.items() if way not in ways for key in keys]
    if not row.get("use-radius"):
        hidden += ASKING
    if not row.get("install-hotspot-queue"):
        hidden.append("rate-limit")
    # Without a password there is no name that could have a domain, and without https no certificate.
    if not {"http-chap", "https", "http-pap"} & set(ways):
        hidden.append("split-user-domain")
    order = ("mac", "cookie", "http-chap", "https", "http-pap", "trial", "mac-cookie")
    return {"ssl-certificate": row.get("ssl-certificate") or "none" if "https" in ways else None,
            **dict.fromkeys(hidden), "login-by": ",".join(way for way in order if way in ways)}


def guest(row):
    """The user that stands for all trials lists only its limits."""
    return {"profile": None} if row.get("default") else {}


def binding(row):
    return {word: row.get("type") == word for word in ("blocked", "bypassed")}


def sign_in(values, _rows):
    """Let a guest in from the console."""
    import openros_hotspot as hotspot
    lacks = [name for name in ("user", "ip") if not values.get(name)]
    if lacks:
        raise EngineError("missing value(s) of argument(s) " + " ".join(lacks))
    hotspot.change(hotspot.ACTIVE, "login", dict(values))


def standard_pages(_values, rows):
    """The pages of the sign-in are part of OpenROS and never change, so they are the standard ones already."""
    chosen(rows)


MENUS.update({
    "ip/hotspot": lambda name: Own(name, read=hotspot, derive=noted, commands={
        "setup": setup(name), "reset-html": (standard_pages, ("numbers",))}),
    "ip/hotspot/profile": lambda name: Own(name, read=hotspot_profile, derive=noted, write=limited, usual={"http-proxy": "0.0.0.0:0"}, refused=dict.fromkeys(
        ("html-directory", "html-directory-override"), "the pages of the sign-in are part of the program")),
    "ip/hotspot/user": lambda name: Own(name, read=guest, derive=noted, actions=("reset-counters",), refused={
        "routes": "the hotspot lets no new connection in to a guest or to what is behind it"}),
    "ip/hotspot/user/profile": lambda name: Own(name, write=limited, usual={
        "open-status-page": "always", "advertise-timeout": "1m"}),
    "ip/hotspot/active": lambda name: Own(name, read=lambda row: {"radius": yes(row.get("radius"))}, told=("radius",), commands={"login": (sign_in, ())}),
    "ip/hotspot/host": lambda name: Own(name, read=lambda row: {"bypassed": yes(row.get("bypassed"))}, told=("bypassed",), actions=("make-binding",)),
    "ip/hotspot/ip-binding": lambda name: Own(name, read=binding, usual={"type": "regular"}),
    "ip/hotspot/walled-garden": lambda name: Own(name, usual={"server": "all"}, actions=("reset-counters", "reset-counters-all")),
    "ip/hotspot/walled-garden/ip": lambda name: Own(name, usual={"server": "all", "protocol": "all"}),
    # Nothing looks into the FTP sessions of guests.
    "ip/hotspot/service-port": lambda name: Own(name, source=lambda: [{".id": "*1", "name": "ftp", "ports": 21}], read=lambda row: {"disabled": True},
                                                refused=dict.fromkeys(("ports", "disabled"), "the hotspot does not look into the FTP sessions of guests")),
})


# ---- certificates ----
def service_words(value, source, target):
    """One service has another name in the backend."""
    return ",".join(target if word == source else word for word in (value or "").split(","))


def moment(value):
    return (value or "")[:19].replace("T", " ")


def certificate(row):
    said = row.get("status") or ""
    words = {"trust-store": service_words(row.get("trust-store") or "all", "syslog", "logging"), "usage": None,
             "status": None if not row.get("scep-url") else said if said.startswith("failed") else
             "requesting-pending-certificate" if row.get("template") else "idle"}
    if row.get("template"):
        from openros_certificates import CURVES
        return {**words, "authority": False, "crl": False, "key-type": "ec" if row.get("key-size") in CURVES else "rsa",
                **dict.fromkeys(("trusted", "dynamic", "ca", "revoked", "issued", "expired"))}
    ends, own = row.get("expires-after"), row.get("ca") or row.get("private-key") and not row.get("scep-url") and row.get("akid") in ("", row.get("skid"))
    return {**words, "invalid-before": moment(row.get("invalid-before")), "invalid-after": moment(row.get("invalid-after")),
            # Who signed one that was made here is told by its ca.
            "issuer": None if own else row.get("issuer"), "fingerprint": (row.get("fingerprint") or "").replace(":", ""),
            "skid": (row.get("skid") or "").upper(), "akid": (row.get("akid") or "").upper(), "_empty": ("akid",),
            "revoked": moment(row.get("revoked")) or None, "expires-after": span(ends) if ends else None}


def anchor(row):
    """An authority that the image trusts, the way the reference writes one."""
    return {"invalid-before": moment(row["invalid-before"]), "invalid-after": moment(row["invalid-after"]), "key-size": None,
            "serial-number": row["serial-number"].lower().zfill(len(row["serial-number"]) + 1 & ~1), "skid": row["skid"].upper(), "akid": row["akid"].upper(),
            "_empty": ("akid", "subject-alt-name")}


def certificate_write(attrs, _verb):
    if "trust-store" in attrs:
        attrs["trust-store"] = service_words(attrs["trust-store"], "logging", "syslog")
    return attrs


def known_words(values, *names):
    """The words that say how a command is shown need nothing. Any other one must be known."""
    shown = {"as-value", "once", "interval", "duration", "file", "append", "do", "freeze-frame-interval", "without-paging"}
    unknown = values.keys() - set(names) - shown
    if unknown:
        raise EngineError(f"{min(unknown)} is not supported by OpenROS yet")
    return {key: value for key, value in values.items() if key in names}


def missing(*names):
    return EngineError("missing value(s) of argument(s) " + " ".join(names))


def one(rows):
    if not rows or len(rows) != 1:
        raise EngineError("name one item")
    return {".id": rows[0]["_key"]}


def told(values, result):
    """What a command found out, as values or as lines."""
    return result if "as-value" in values else Rendered("\n".join(f"{key.rjust(26)}: {value}" for key, value in result.items()))


def sign(values, rows):
    given, item = known_words(values, "ca", "ca-crl-host", "name"), one(rows)
    title = given.pop("name", None)
    management().change("certificate", "sign", {**item, **given})
    if title:
        management().change("certificate", "set", {**item, "name": title})
    return Rendered("  progress: done")


def certificate_import(values, _rows):
    given = known_words(values, "file-name", "name", "passphrase", "no-key-export", "trusted", "trust-store")
    if not given.get("file-name"):
        raise EngineError("missing value(s) of argument(s) file-name")
    return told(values, management().change("certificate", "import", certificate_write(given, "import")))


def certificate_named(name):
    item = next((row for row in management().rows_for("certificate") if name and name in (row[".id"], row["name"])), None)
    if item is None:
        raise EngineError("no such item")
    return item[".id"]


def certificate_request(values, rows):
    given = known_words(values, "template", "key-passphrase", "challenge-passphrase")
    if "challenge-passphrase" in given:
        given["challenge-password"] = given.pop("challenge-passphrase")
    management().change("certificate", "create-certificate-request", {".id": certificate_named(given.pop("template", "")), **given})
    return Rendered("  progress: done")


def request_signing(values, _rows):
    given = known_words(values, "ca", "days-valid", "digest-algorithm", "file-name")
    absent = [key for key in ("ca", "file-name") if not given.get(key)]
    if absent:
        raise missing(*absent)
    made = management().change("certificate", "sign-certificate-request", {**given, "days-valid": int(given.get("days-valid", 365))})
    return {"name": made["name"]} if "as-value" in values else None


class Long(Running):
    """A command that waits for another server. work() answers one row."""

    def __init__(self, work, told=None):
        self.work, self.told = work, told

    def wait(self, alive):
        found = {}

        def run():
            try:
                found["row"] = self.work()
            except Exception as error:
                found["error"] = error
        thread = threading.Thread(target=contextvars.copy_context().run, args=(run,), daemon=True)
        thread.start()
        while thread.is_alive():
            alive()
            thread.join(.2)
        if "error" in found:
            raise found["error"]
        return found["row"]

    def rows(self, alive):
        yield self.wait(alive)

    def show(self, put, alive):
        row = self.wait(alive)
        if self.told is None:
            return row
        put(self.told)


def issued_elsewhere(verb, names, *needed):
    def run(values, _rows):
        given = known_words(values, *names)
        absent = [key for key in needed if not given.get(key)]
        if absent:
            raise missing(*absent)
        if verb == "add-scep":
            given = {".id": certificate_named(given.pop("template")), "refresh": True, **given}
            given["refresh"] = given["refresh"] in (True, "yes", "true")
        return Long(lambda: {"name": (management().change("certificate", verb, given) or {}).get("name", "")},
                    None if "as-value" in values else "  progress: done")
    return run, ()


def renew(verb):
    def run(_values, rows):
        return Long(lambda: [management().change("certificate", verb, {".id": row["_key"]}) for row in chosen(rows)] and {}, "  progress: done")
    return run, ("numbers",)


def smart_card(values, _rows):
    """No smart card reader is supported, so there is no card to look at. The original says nothing then."""
    if not known_words(values, "pin").get("pin"):
        raise missing("pin")


def certificate_export(values, rows):
    given = known_words(values, "type", "export-passphrase", "file-name")
    for row in rows or ():
        management().change("certificate", "export-certificate", {".id": row["_key"], **given})


def revocation_list(row):
    known = bool(row.get("fingerprint"))
    issuer = row.get("certificate")
    trust = next((item.get("trust-store") for item in management().rows_for("certificate") if item["name"] == issuer), None) if issuer else None
    return {"cert": issuer or "none", "invalid": not known, "expired": row.get("status") == "expired", "dynamic": not row.get("url"),
            "revoked": row.get("revoked", "unknown"), "trust-store": service_words(trust or "all", "syslog", "logging"),
            "next-update": moment(row.get("next-update")), "last-update": moment(row.get("last-update")),
            "akid": row.get("akid", ""), "fingerprint": row.get("fingerprint", ""), "signature": row.get("signature", ""),
            "about": None if known or row.get("status") == "not downloaded" else row.get("status")}


def every_list(verb):
    """Download or forget each list that has an address. A list of a CA on this router cannot be had again, so it stays."""
    def function(_values, _rows):
        failed = None
        for row in management().rows_for("certificate/crl"):
            if row.get("url") and (verb == "download" or row.get("fingerprint")):
                try:
                    management().change("certificate/crl", verb, {".id": row[".id"]})
                except (ValueError, OSError) as error:
                    failed = error
        if failed:
            raise EngineError(str(failed))
    return function, ()


TRUSTING = "builtin-trust-store"


def trust_read(row):
    group = row.get(TRUSTING + "-group", "default")
    return {TRUSTING: service_words(row[TRUSTING + "-custom"], "syslog", "logging") if group == "custom" else group,
            "current-defaults": service_words(row.get("current-defaults"), "syslog", "logging")}


def trust_write(attrs, _verb):
    if TRUSTING in attrs:
        value = attrs.pop(TRUSTING) or "default"
        group = value if value in ("default", "all", "untrusted") else "custom"
        attrs.update({TRUSTING + "-group": group,
                      TRUSTING + "-custom": service_words(value, "logging", "syslog") if group == "custom" else ""})
    return attrs


class Enrollment(Own):
    """A SCEP server. A new one is at its path of the web service. One with a listener of its own came with OpenROS."""

    def fitting(self, values):
        names = {row["name"] for row in management().rows_for("certificate") if row.get("authority")}
        for key in ("ca-cert", "next-ca-cert"):
            if values.get(key, "none") != "none" and values[key] not in names:
                raise EngineError(f"input does not match any value of {key}")

    def add(self, values):
        self.known()
        from openros_winbox_services_windows import scep_usual
        if not values.get("ca-cert") or not values.get("path"):
            raise missing(*(key for key in ("ca-cert", "path") if not values.get(key)))
        self.fitting(values)
        return self.call("add", scep_usual(self.attributes(values, values)))[".id"]

    def set(self, key, values, changed):
        self.fitting({name: values.get(name, "none") for name in changed})
        super().set(key, values, changed)


def scep_server(row):
    own = row.get("listen-address")
    said = f"Has its own listener on {row['listen-address']}, port {row['port']}" if own else row["status"]
    return {"path": "/" + row.get("path", "").lstrip("/"), "days-valid": row.get("days-valid", 1), "request-lifetime": span(row["request-lifetime"]),
            "next-ca-cert": row.get("next-ca-certificate") or "none", "name": row["name"] if own else None, ".about": None if said in ("listening", "disabled") else said}


def scep_server_write(attrs, _verb):
    if attrs.get("next-ca-certificate") == "none":
        attrs["next-ca-certificate"] = ""
    if "request-lifetime" in attrs:
        attrs["request-lifetime"] = service_windows().plain_seconds(attrs["request-lifetime"])
    if attrs.get("path", "").startswith("/") and not attrs["path"].startswith("/scep/"):
        attrs["path"] = attrs["path"].lstrip("/")
    return attrs


def ago(value):
    return f"{dt.datetime.fromtimestamp(int(value)):%Y-%m-%d %H:%M:%S}" if value else None


def password(row):
    """A password for the web service is told until it ends. A link of the other kind was told once."""
    left = max(0, int(row.get("expires", 0) - time.time()))
    return {"password": row.get("password"), "expires": span(left), "used": bool(row.get("used")), "expired": not left,
            "lifetime": None}


def generate_password(values, _rows):
    made = management().change("certificate/otp", "generate", {"minutes-valid": "5", **known_words(values, "minutes-valid")})
    return {"password": made["password"]} if "as-value" in values else Rendered(f"password: {made['password']}")


# What the reference calls the states of a request.
REQUEST_STATES = {"approved": "granted", "issued": "granted", "submitted": "authorized", "issued by upstream": "granted",
                  "rejected by upstream": "denied", "poll upstream": "pending", "unused": "pending"}


def enrollment(row):
    issuer = next((item.get("ca-certificate") for item in management().rows_for("certificate/scep-server")
                   if item["name"] == row.get("authority")), None)
    return {"created": ago(row.get("created")), "authority": issuer or row.get("authority"),
            "status": REQUEST_STATES.get(row.get("status"), row.get("status")), "transaction-id": None, "_empty": ("subject-alt-name",)}


def upstream(row):
    port = row.get("port", 443)
    return {"server-url": f"https://{row['server']}" + ("" if port == 443 else f":{port}") + row["path"], "ra-path": None,
            "ra-transaction-lifetime": f"{row['ra-transaction-lifetime']}s"}


def upstream_write(attrs, _verb):
    if "server" in attrs:
        found = re.fullmatch(r"https://([^/:\s]+)(?::(\d{1,5}))?(/\S*)", attrs["server"])
        if not found:
            raise EngineError("server-url is an https address with a path")
        attrs.update({"server": found[1], "port": int(found[2] or 443), "path": found[3]})
    if "ra-transaction-lifetime" in attrs:
        attrs["ra-transaction-lifetime"] = service_windows().plain_seconds(attrs["ra-transaction-lifetime"])
    return attrs


class Certificates(Own):
    hidden = frozenset({"eab-key-b64", "challenge-passphrase"})


class Upstream(Own):
    """An authority that this router asks for its clients. OpenROS asks only one whose certificate it knows."""

    def add(self, values):
        raise EngineError("OpenROS asks an authority only when it knows the fingerprint of its certificate. Add it in the menu "
                          "certificate/scep-ra, with ca-fingerprint")


MENUS.update({
    "certificate": lambda name: Certificates(name, read=certificate, write=certificate_write, told=("authority", "crl", "trusted"), commands={
        "sign": (sign, ("number",)), "import": (certificate_import, ("file-name",)),
        "create-certificate-request": (certificate_request, ("template",)),
        "export-certificate": (certificate_export, ("numbers",)), "sign-certificate-request": (request_signing, ("file-name",)),
        "card-verify": (smart_card, ()), "card-reinstall": (smart_card, ()),
        "enable-ssl-certificate": (refuse("add-acme makes these certificates now, in this same menu"), ()),
        "add-acme": issued_elsewhere("add-acme", ("directory-url", "domain-names", "eab-key-b64", "eab-kid", "name"), "domain-names"),
        "add-scep": issued_elsewhere("add-scep", ("ca-identity", "challenge-password", "name", "refresh", "scep-url", "template"),
                                     "scep-url", "template"),
        "acme-renew": renew("acme-renew"), "scep-renew": renew("scep-renew"),
        }, actions=("issued-revoke",)),
    "certificate/builtin": lambda name: Own(name, page("certificate/built-in"), read=anchor),
    "certificate/crl": lambda name: Own(name, read=revocation_list, commands={
        "download": every_list("download"), "flush": every_list("flush")}),
    "certificate/settings": lambda name: Own(name, page(name, add=TRUSTING, without=(TRUSTING + "-group", TRUSTING + "-custom", "scope")),
                                              read=trust_read, write=trust_write),
    "certificate/scep-server": lambda name: Enrollment(name, read=scep_server, write=scep_server_write, told=("disabled",)),
    "certificate/scep-server/otp": lambda name: Own(name, page("certificate/otp"), read=password, told=("used", "expired"), commands={
        "generate": (generate_password, ())}),
    "certificate/scep-server/requests": lambda name: Own(name, page("certificate/scep-request"), read=enrollment, commands={
        "grant": (lambda _values, rows: [management().change("certificate/scep-request", "grant", {".id": row["_key"]})
                                         for row in chosen(rows)] and None, ("numbers",))}),
    "certificate/scep-server/ra": lambda name: Upstream(name, page("certificate/scep-ra"), names={"server-url": "server"}, read=upstream,
                                                        write=upstream_write, commands={
        "renew": (refuse("OpenROS reads the certificate of the authority with every request, so there is nothing to renew"), ("numbers",))}),
})


# ---- User Manager and RADIUS ----
def service_windows():
    """What the windows of WinBox do with the same settings."""
    import openros_winbox_services_windows
    return openros_winbox_services_windows


def row_of(menu, attrs):
    """The item that a change is for, as the backend has it. Empty for a new one."""
    return next((row for row in management().rows_for(menu) if row[".id"] == attrs[".id"]), {}) if ".id" in attrs else {}


def local(value, empty=None):
    """A moment of the backend in the time zone of the router."""
    return dt.datetime.fromisoformat(value).astimezone().strftime("%Y-%m-%d %H:%M:%S") if value else empty


class Server(Own):
    """User Manager counts sessions under a switch of its own. It goes on with the service, and is listed when it differs."""

    def rows(self):
        rows = super().rows()
        for row, found in zip(rows, self.raw()):
            row.pop("accounting-enabled", None)
            if found["enabled"] and not found["accounting-enabled"]:
                row["accounting-enabled"] = "false"
        return rows


def server_read(row):
    return {"certificate": row.get("ttls-certificate") or "none", "require-message-auth": "yes-access-request"}


def server_write(attrs, _verb):
    if attrs.get("ttls-certificate") == "none":
        attrs["ttls-certificate"] = ""
    if attrs.get("enabled") == "yes":
        attrs.setdefault("accounting-enabled", "yes")
    return attrs


def attribute(row):
    from openros_subscriber import VENDORS
    known = not row.get("custom")
    words = {number: word for word, number in VENDORS.items()}
    found = {"vendor-id": words.get(row.get("vendor-id", 0), row.get("vendor-id")), "default": known}
    if known:
        # Such an item has its number from the program, not from the router. One name ends in a space in every listing.
        name = row["name"] + " " * (row["name"] == "Mikrotik-Wireless-Skip-Dot1x")
        found.update({"name": name, "default-name": name, "_id": f"*{int(row['.id'][1:], 16) & 0xFFFFFF:X}"})
    return found


def attribute_write(attrs, _verb):
    from openros_subscriber import VENDORS
    if "vendor-id" in attrs:
        attrs["vendor-id"] = VENDORS.get(attrs["vendor-id"], attrs["vendor-id"])
    return attrs


def group(row):
    return {"default-name": row["name"] if row.get("default") else None}


def user(row):
    # A password that was set is not told. That there is none may be.
    return {"group": row.get("group") or "default", "shared-users": row.get("shared-users") or "unlimited",
            **{key: "" for key in ("password", "otp-secret") if not row.get(key + "-set")}}


def user_write(attrs, _verb):
    if attrs.get("shared-users") == "unlimited":
        attrs["shared-users"] = "0"
    return attrs


# Each of these is one end of a pair of the backend.
PAIRS = {"rx-tx-rate-limit": "rate-limit-{}", "rx-tx-rate-limit-burst": "rate-limit-burst-{}",
         "rx-tx-rate-limit-burst-threshold": "rate-limit-burst-threshold-{}",
         "rx-tx-rate-limit-burst-time": "rate-limit-burst-time-{}", "rx-tx-min-rate": "rate-limit-min-{}"}
UNITS = {"k": 1000, "M": 10 ** 6, "G": 10 ** 9}


def limitation(row):
    start = row.get("reset-counters-start-time")
    found = dict(zip(("download-limit", "upload-limit"), (row.get("download-upload-limit") or "0/0").split("/")))
    for key, name in PAIRS.items():
        for side, value in zip(("rx", "tx"), (row.get(key) or row.get(key + "-limit") or "0/0").split("/")):
            found[name.format(side)] = value + "s" if "time" in key else str(int(value.rstrip("kMG")) * UNITS.get(value[-1], 1))
    return {**found, "uptime-limit": f"{row.get('session-limit') or 0}s", "transfer-limit": row.get("transfer-limit") or 0,
            "rate-limit-priority": row.get("rate-limit-priority") or 0,
            "reset-counters-interval": row.get("reset-counters-interval") or "disabled",
            "reset-counters-start-time": local(start and start.rstrip("Z") + "Z", "1970-01-01 00:00:00")}


def limitation_write(attrs, _verb):
    windows = service_windows()
    attrs = {key: re.sub(r"(?<=\d)B$", "", value) if "limit" in key else value for key, value in attrs.items()}
    now = limitation(row_of("user-manager/limitation", attrs))
    result = {key: value for key, value in attrs.items() if key in (".id", "name", "comment", "rate-limit-priority", "transfer-limit")}
    for key, names, part in (("download-upload-limit", ("download-limit", "upload-limit"), str),
                             *((key, tuple(map(name.format, ("rx", "tx"))), windows.plain_seconds if "time" in key else windows.short)
                               for key, name in PAIRS.items())):
        if attrs.keys() & set(names):
            ends = [part(attrs.get(name, now[name])) for name in names]
            result[key] = "" if ends == ["0", "0"] else "/".join(ends)
    if "uptime-limit" in attrs:
        result["session-limit"] = windows.plain_seconds(attrs["uptime-limit"])
    if "reset-counters-interval" in attrs:
        result["reset-counters-interval"] = attrs["reset-counters-interval"] or "disabled"
    start = attrs.get("reset-counters-start-time")
    if start is not None:
        try:
            moment_ = dt.datetime.strptime(start, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            raise EngineError("reset-counters-start-time is a moment such as 2026-01-31 08:00:00") from None
        result["reset-counters-start-time"] = "" if moment_.year == 1970 else moment_.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return result


def plan(row):
    whole, _, rest = (row.get("price") or "0").partition(".")
    return {"validity": f"{row['validity']}s" if row.get("validity") else "unlimited", "price": ".".join(filter(None, (whole, rest.rstrip("0")))),
            "name-for-users": row.get("name-for-users") or row["name"], "override-shared-users": row.get("override-shared-users") or "off",
            "starts-when": "first-auth" if row.get("starts-when") == "first-accounting" else "assigned"}


class Plan(Own):
    """Users see a profile under its own name, unless it has another one for them."""

    def complete(self, values):
        return super().complete({"name-for-users": values.get("name", ""), **values})


def plan_write(attrs, _verb):
    if "validity" in attrs:
        attrs["validity"] = "0" if attrs["validity"] == "unlimited" else service_windows().plain_seconds(attrs["validity"])
    if attrs.get("starts-when") == "first-auth":
        attrs["starts-when"] = "first-accounting"
    return attrs


WEEK = {name[:3]: name for name in ("sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday")}


def window(row):
    last = row.get("till-time") or "24:00"
    times = [span(3600 * int(at[:2]) + 60 * int(at[3:5])) for at in (row.get("from-time") or "00:00", last)]
    return {"from-time": times[0], "till-time": "23h59m59s" if last.startswith("24") else times[1],
            "weekdays": ",".join(WEEK[day] for day in WEEK if day in (row.get("weekdays") or ",".join(WEEK)).split(","))}


def window_change(verb, attrs):
    if "weekdays" in attrs:
        attrs = {**attrs, "weekdays": ",".join(day[:3] for day in attrs["weekdays"].split(","))}
    return service_windows()._binding_change(verb, attrs, row_of("user-manager/profile-limitation", attrs))


def subscription(row):
    state = service_windows().STATES.get(row.get("state"), row.get("state"))
    return {"state": state, "end-time": local(row.get("end-time"), "unlimited" if state == "running" else "not-yet-running")}


def session(row):
    windows = service_windows()
    kind = windows._port_type(row)
    return {"started": local(row["started"]), "ended": local(row.get("ended")), "active": row.get("status") == "active",
            "last-accounting-packet": local(row.get("last-accounting-packet")), "status": windows._session_state(row),
            "uptime": span(row.get("uptime") or 0), "nas-port-type": kind.replace(" ", "-") if kind else None}


def payment(row):
    return {"trans-start": local(row.get("transaction-start")), "trans-end": local(row.get("transaction-end")),
            "trans-status": "approved" if row.get("transaction-status") == "recorded" else row.get("transaction-status"), "method": None}


def activity(_values, _rows):
    return [{"active-sessions": management().rows_for("user-manager")[0]["active-sessions"]}]


ROUTER_COUNTERS = ("broken-requests", "unknown-requests", "access-requests", "access-failures", "accounting-requests", "accounting-failures",
                   "disconnect-ack", "disconnect-nak", "coa-ack", "coa-nak", "sent-from-cache")


def router_facts(_values, rows):
    found = {row[".id"]: row for row in management().rows_for("user-manager/router")}
    return [{".id": row[".id"], **{key: found[row["_key"]].get(key, 0) for key in ROUTER_COUNTERS}} for row in rows]


def user_facts(_values, rows):
    windows, found = service_windows(), {row[".id"]: row for row in management().rows_for("user-manager/user")}
    kinds = {row["name"]: row["value-type"] for row in management().rows_for("user-manager/attribute")}
    facts = []
    for row in rows:
        item = found[row["_key"]]
        details = windows._details(item, kinds)
        facts.append({".id": row[".id"], "total-uptime": span(item.get("total-uptime") or 0), **{key: item.get(key) or 0 for key in (
            "total-download", "total-upload", "active-sessions", "active-sub-sessions")},
            "actual-profile": item.get("actual-profile") or None, "attributes-details": details.split(",") if details else ""})
    return facts


def incoming_facts(_values, _rows):
    row = management().rows_for("radius/incoming")[0]
    return [{key: row.get(own) or 0 for key, own in (("requests", "requests"), ("bad-requests", "invalid"),
                                                      ("acks", "acknowledged"), ("naks", "rejected"))}]


def radius_facts(_values, rows):
    import openros_radius_counters as counters
    theirs, facts = counters.hostapd(), []
    for row in rows:
        found = counters.read(row["_key"], row["address"], row["authentication-port"], theirs)
        facts.append({**{key: found[key] for key in ("pending", *counters.NAMES)}, "last-request-rtt": compact(found["rtt"] * 10 ** 6)})
    return facts


def radius_reset(_values, _rows):
    import openros_radius_counters as counters
    counters.reset()


def batch_users(values, _rows):
    given = known_words(values, "number-of-users", "username-length", "username-prefix", "username-characters", "password-length",
                        "password-characters", "comment", "profile", "group", "caller-id", "shared-users", "disabled")
    for name in ("number-of-users", "username-length"):
        if not given.get(name):
            raise EngineError("missing value(s) of argument(s) " + name)
    service_windows()._batch(user_write({
        "number": given.pop("number-of-users"), "length": given.pop("username-length"), "prefix": given.pop("username-prefix", ""),
        "characters": given.pop("username-characters", "") or "lowercase,numbers,uppercase", "shared-users": "1", **given}, "add"))


def session_report(values, _rows):
    given = known_words(values, "columns", "report-template")
    if given.pop("report-template", REPORT) != REPORT:
        raise EngineError("the only template is " + REPORT)
    columns = [name for name in given.get("columns", "").split(",") if name]
    names = {old: new for new, old in service_windows().COLUMNS.items()}
    unknown = [name for name in columns if REPORT_COLUMNS.get(name, name) not in names]
    if not columns or unknown:
        raise EngineError("missing value(s) of argument(s) columns" if not columns else "input does not match any value of columns")
    service_windows()._report({"columns": ",".join(names[REPORT_COLUMNS.get(name, name)] for name in columns)})


REPORT = "report_default.html"
REPORT_COLUMNS = {"username": "user", "session-start": "started", "session-end": "ended", "user-ip": "user-address"}


def database(verb, *names):
    def run(values, _rows):
        given = known_words(values, *names)
        if "name" in names and not given.get("name"):
            raise EngineError("missing value(s) of argument(s) name")
        management().change("user-manager/database", verb, {**given, **({"overwrite": "yes"} if verb == "load" else {})})
    return run, tuple(name for name in names if name == "name")


def monitored(facts, *unnamed):
    from openros_interfaces_monitor import monitor
    return monitor(facts, unnamed=unnamed[0] if unnamed else "numbers")


def later(make):
    """A command whose module is loaded when it is first used."""
    def run(values, rows):
        return make()[0](values, rows)
    return run


ONCE = ("once", "as-value", "without-paging")
SIGNED = "an answer without a Message-Authenticator can be forged"


def radius(row):
    # The backend has one service a server.
    timeout = str(row["timeout"])
    return {"service": "" if row.get("service") == "incoming" else row.get("service") or "ppp", "secret": None if row.get("secret-set") else "",
            "timeout": compact(int(timeout[:-2]) * 10 ** 6) if timeout.endswith("ms") else span(timeout)}


def radius_write(attrs, verb):
    if "service" in attrs:
        from openros_access import wanted
        try:
            attrs["service"] = wanted([name for name in attrs["service"].split(",") if name])
        except ValueError as error:
            raise EngineError(str(error)) from None
    if "timeout" in attrs:
        count = nanoseconds(attrs["timeout"]) // 10 ** 6
        attrs["timeout"] = str(count // 1000) if count % 1000 == 0 else f"{count}ms"
    return attrs


MENUS.update({
    "user-manager": lambda name: Server(name, read=server_read, write=server_write, names={"certificate": "ttls-certificate"}, commands={
        "monitor": (later(lambda: monitored(activity, "once")), ONCE),
        "generate-report": (session_report, ("columns",))}, refused={
            "require-message-auth": SIGNED, "radsec-certificate": "the RADIUS server here answers over UDP"}),
    "user-manager/router": lambda name: Own(name, names={"shared-secret": "secret"},
                                            read=lambda row: {} if row.get("secret-set") else {"shared-secret": ""}, commands={
        "monitor": (later(lambda: monitored(router_facts)), ("numbers", *ONCE))}, actions=("reset-counters",)),
    "user-manager/attribute": lambda name: Own(name, read=attribute, write=attribute_write),
    "user-manager/user/group": lambda name: Own(name, read=group),
    "user-manager/user": lambda name: Own(name, read=user, write=user_write, commands={
        "monitor": (later(lambda: monitored(user_facts)), ("numbers", *ONCE)),
        "add-batch-users": (batch_users, ("number-of-users",)),
        "generate-voucher": (refuse("OpenROS does not write the passwords of users into files"), ("numbers",))}),
    "user-manager/limitation": lambda name: Own(name, page(name, add=" ".join((
        "download-limit", "upload-limit", "uptime-limit", *(name.format(side) for name in PAIRS.values() for side in ("rx", "tx")))),
        without=("download-upload-limit", "session-limit", "rx-tx-min-rate-limit", *PAIRS)), read=limitation, write=limitation_write),
    "user-manager/profile": lambda name: Plan(name, read=plan, write=plan_write),
    "user-manager/profile-limitation": lambda name: Own(name, read=window, change=window_change),
    "user-manager/user-profile": lambda name: Own(name, read=subscription, commands={
        "activate-user-profile": (lambda values, rows: [management().change(name, "activate", {".id": row["_key"]})
                                                        for row in chosen(rows)] and None, ("numbers",))}),
    "user-manager/session": lambda name: Own(name, read=session, actions=("close-session",)),
    "user-manager/payment": lambda name: Own(name, read=payment),
    "user-manager/advanced": lambda name: Own(name, names={"paypal-currency": "currency"}, refused={
        **dict.fromkeys(("paypal-allow", "paypal-password", "paypal-signature", "paypal-use-sandbox", "paypal-user"), "User Manager takes no payments here"),
        **dict.fromkeys(("web-private-password", "web-private-username"), "administrators sign in with their accounts of the router")}),
    "user-manager/database": lambda name: Own(name, read=lambda row: {"_usual": {"db-path": row["db-path"]}}, commands={
        "save": database("save", "name", "overwrite"), "load": database("load", "name"), "optimize-db": database("cleanup"),
        "migrate-legacy-db": (refuse("OpenROS has no older database to take over"), ("database-path",))}, refused={
            "db-path": "the users stay with the settings of the router"}),
    "radius": lambda name: Own(name, read=radius, write=radius_write, commands={
        "monitor": (later(lambda: monitored(radius_facts)), ("numbers", *ONCE)), "reset-counters": (radius_reset, ())}, refused={
            "require-message-auth": SIGNED, **dict.fromkeys(("radsec-timeout", "certificate"), "the services here ask RADIUS servers over UDP"),
            **dict.fromkeys(("called-id", "domain"), "the services here ask the servers in their order")}),
    "radius/incoming": lambda name: Own(name, commands={
        "monitor": (later(lambda: monitored(incoming_facts, "once")), ONCE),
        "reset-counters": (lambda values, rows: management().change(name, "reset-status", {}) and None, ())}),
})


# ---- other clients and servers ----
def manager(row):
    return {"client-certificate": row.get("client-certificate") or "none"}


def manager_write(attrs, _verb):
    if attrs.get("client-certificate") == "none":
        attrs["client-certificate"] = ""
    if "periodic-inform-interval" in attrs:
        attrs["periodic-inform-interval"] = service_windows().plain_seconds(attrs["periodic-inform-interval"])
    return attrs


class Port(Own):
    """A wired port with 802.1X. An item without what OpenROS needs for it waits, and its port stays as it is."""

    def __init__(self, name, *needed, **values):
        super().__init__(name, **values)
        self.needed = needed

    def lacks(self, values):
        method = values.get("eap-methods")
        needed = [*(() if method == "eap-mschapv2" else self.needed), *(("password",) if method in ("eap-mschapv2", "eap-peap", "eap-ttls") else ())]
        return [name for name in needed if not values.get(name)]

    def complete(self, values):
        lacks = self.lacks(values)
        if lacks:
            raise Incomplete("missing value(s) of argument(s) " + " ".join(lacks))
        return super().complete(values)

    def derive(self, row):
        super().derive(row)
        if row.get("about"):
            row[".about"] = row.pop("about")
        if "status" in self.spec["props"] and not row.get("status"):
            row["status"] = "disabled" if row.get("disabled") == "true" else "connecting"
            # The row has no password, so what was given is looked up where it waits.
            waiting = (getattr(self.engine, "open", None) or {}).get(self.name, {}).get("drafts", {}).values()
            given = next((values for values in waiting if values.get("interface") == row.get("interface")), row)
            lacks = self.lacks(given)
            if lacks and row["status"] == "connecting":
                row.setdefault(".about", "waits for " + " and ".join(lacks))
        if row.get("eap-methods") == "eap-mschapv2":
            row.setdefault(".about", "without TLS the server is not checked, and the password can be guessed from the exchange")


def supplicant(row):
    return {"certificate": row.get("certificate") or "none"}


def supplicant_write(attrs, _verb):
    if attrs.get("certificate") == "none":
        attrs["certificate"] = ""
    return attrs


def port_read(row):
    # The time has two names. The reference lists the other one.
    return {"reauth-timeout": None}


def port_write(attrs, _verb):
    for key in ("auth-timeout", "interim-update", "reauth-timeout"):
        if attrs.get(key):
            attrs[key] = service_windows().plain_seconds(attrs[key])
    return attrs


def port_states():
    return [row for row in management().rows_for("interface/dot1x/state") if row["role"] == "server" and row["status"] != "disabled"]


def port_state(row):
    """What a port does now, in the words of the reference."""
    return {"interface": row["interface"], "status": "authorized" if yes(row["authorized"]) else
            "un-authorized" if yes(row.get("carrier")) else "iface-down"}


MENUS.update({
    "tr069-client": lambda name: Own(name, read=manager, write=manager_write, usual={"check-certificate": "yes", "connection-request-port": "7547"},
                                     refused={"check-certificate": "without it anyone on the way could configure the router",
                                              "connection-request-port": "the port is part of connection-request-url"},
                                     commands={"reset-tr069-config": (
                                         lambda values, rows: management().change(name, "reset-tr069-config", {}) and None, ())}),
    "interface/dot1x/client": lambda name: Port(name, "ca-certificate", "server-name", read=supplicant, write=supplicant_write),
    "interface/dot1x/server": lambda name: Port(name, names={"reauth-period": "reauth-timeout"}, read=port_read, write=port_write, refused={
        **dict.fromkeys(("guest-vlan-id", "reject-vlan-id", "server-fail-vlan-id"), "hostapd puts no wired port into a VLAN"),
        **dict.fromkeys(("mac-auth-mode", "radius-mac-format"), "hostapd knows no Ethernet addresses on a wired port"),
        "retrans-timeout": "hostapd has a fixed time for it"}),
    "interface/dot1x/server/active": lambda name: Own(name, names={"client-mac": "client-mac-address"}),
    "interface/dot1x/server/state": lambda name: Own(name, read=port_state, source=port_states),
})


class Stores(dict):
    """The stores, each made when its menu is first asked for."""

    def __contains__(self, name):
        return name in MENUS

    def __missing__(self, name):
        self[name] = MENUS[name](name)
        return self[name]


def stores():
    return Stores()


import openros_engine_proxy  # noqa: E402,F401  It adds the stores of /ip/proxy to MENUS.
