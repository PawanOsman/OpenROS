# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Live stores of the command engine for the wireless menus.

A profile holds whatever the reference takes. When it asks for something hostapd or this router cannot do, the engine
keeps it and a note says why no network uses it. Everything else is one of the profiles the WinBox windows show too.
"""
import calendar
import re
import time

from openros_engine import EngineError, Incomplete, unsupported
from openros_engine import menus
from openros_engine_menus import management
from openros_engine_sections import plain
from openros_engine_system import Menu, page, yes
from openros_engine_vpn import Kept
import openros_wifi as wifi
import openros_wifi_profiles as profiles
from openros_winbox_forms import duration, seconds
import openros_winbox_wireless_capsman as manager
import openros_winbox_wireless_legacy as older
import openros_winbox_wireless_wifi as window

BASE, OLD, CAPS = "interface/wifi", "interface/wireless", "caps-man"


class Cannot(ValueError):
    """A value the reference takes and OpenROS has no function for."""


# ---- the words of one property ----
class Everything(tuple):
    """A list of values that has them all."""
    def __contains__(self, value):
        return True

    def __bool__(self):
        return True


class Cell:
    """read(row): the word of the console for what the backend saved. write(value, item): the settings for the backend.
    idle: the values that ask for nothing OpenROS does not do anyway. The engine keeps those. tidy(value): the
    spelling the reference lists. hollow: why a value does nothing. The item works without it, and a note says so."""

    def __init__(self, *keys, read=None, write=None, idle=(), why=None, tidy=None, hollow=None):
        self.keys, self.idle, self.why, self.tidy, self.hollow = keys, Everything() if hollow else idle, why, tidy, hollow
        self.read = read or (lambda row: row.get(keys[0]) if keys else None)
        self.write = write or ((lambda value, item: {keys[0]: value}) if keys else None)


def never(why=None, *idle):
    return Cell(idle=idle, why=why)


def words(key, table, why=None):
    """A property with other words for the same thing. table: {word of the console: word of the backend}."""
    back = {}
    for word, value in table.items():
        back.setdefault(str(value), word)

    def write(value, item):
        if value not in table:
            raise Cannot(why or f"OpenROS cannot work with {key}={value}")
        return {key: table[value]}
    return Cell(key, read=lambda row: back.get(str(row.get(key)), row.get(key)), write=write)


def switch(key):
    """enabled or disabled here, yes or no in the backend."""
    return Cell(key, read=lambda row: None if key not in row else "enabled" if yes(row[key]) else "disabled",
                write=lambda value, item: {key: "yes" if value == "enabled" else "no"})


def span(key, unit="s", why=None):
    """A time. The backend counts whole seconds, or thousandths with unit ms."""
    def write(value, item):
        if not re.search(r"\d", value):
            raise Cannot(why or f"OpenROS cannot work with {key}={value}")
        return {key: str(round(seconds(value) * (1000 if unit == "ms" else 1)))}
    return Cell(key, read=lambda row: None if key not in row else f"{row[key]}{unit}", write=write)


def none(key, why=None):
    """A property whose word for nothing is none."""
    return Cell(key, write=lambda value, item: {key: "" if value == "none" else value}, idle=("none",))


def group(prefix, cells):
    """The same properties inside a configuration or an interface, such as channel.band."""
    def inner(cell):
        def write(value, item):
            return cell.write(value, {name.removeprefix(prefix + "."): text for name, text in item.items() if name.startswith(prefix + ".")})
        return Cell(*cell.keys, read=cell.read, write=write if cell.write else None, idle=cell.idle, why=cell.why, tidy=cell.tidy,
                    hollow=cell.hollow)
    return {f"{prefix}.{name}": inner(cell) for name, cell in cells.items()}


ITEM = {"name": Cell("name"), "comment": Cell("comment"), "disabled": Cell("disabled")}


# ---- channels ----
RADAR = "access points of OpenROS stay off the channels that radar uses"
FIXED = "OpenROS keeps the channel that was chosen"
BAND = "OpenROS radios work up to 802.11ac"


def one_frequency(value, item):
    if not value.isdecimal():
        raise Cannot("OpenROS needs one frequency, it does not look for a free channel by itself")
    return {"frequency": value}


def beside(first, side):
    """The second half of a 40 MHz channel on 2.4 GHz. Without a side it is the one that fits the band."""
    first = int(first)
    return str(first + (20 if side == "Ce" or not side and first <= 2452 else -20))


def width(value, item):
    first = item.get("frequency", "")
    if value == "20mhz":
        return {"channel-width": "20mhz"}
    if value == "20/40/80mhz":
        return {"channel-width": "80mhz"}
    if value.startswith("20/40mhz"):
        if not first.isdecimal():
            raise Cannot("a channel of 40 MHz needs a frequency")
        half = {"secondary-frequency": beside(first, value.removeprefix("20/40mhz-") if "-" in value else "")} if int(first) < 5000 else {}
        return {"channel-width": "40mhz", **half}
    raise Cannot("OpenROS channels are up to 80 MHz wide")


def width_name(row):
    text = window.width_name(row)
    return text and text.replace("-ce", "-Ce").replace("-ec", "-eC")


def second(row):
    """The width says it already on 2.4 GHz."""
    return None if row.get("channel-width") == "40mhz" and int(row.get("frequency") or 0) < 5000 else row.get("secondary-frequency")


CHANNEL = {
    "band": words("band", {"2ghz-g": "2ghz-g", "2ghz-n": "2ghz-n", "5ghz-a": "5ghz-a", "5ghz-n": "5ghz-n", "5ghz-ac": "5ghz-ac"}, BAND),
    "frequency": Cell("frequency", write=one_frequency), "secondary-frequency": Cell("secondary-frequency", read=second, idle=("disabled",)),
    "width": Cell("channel-width", "secondary-frequency", read=width_name, write=width), "skip-dfs-channels": never(RADAR, "all"),
    "deprioritize-unii-3-4": never(FIXED, "false"), "reselect-interval": never(FIXED), "reselect-time": never(FIXED),
    "preamble-puncturing": never("preamble puncturing is a part of 802.11be. " + BAND, "no"),
    "afc": never("OpenROS does not ask a frequency coordination service", "false"),
}
BAND_WORDS = {"2ghz": "2ghz-g", "5ghz": "5ghz-a"}
CHANNEL["band"].read = lambda row: BAND_WORDS.get(row.get("band")) or wifi.STRICT.get(row.get("band"), (row.get("band"),))[0]


# ---- security ----
SUITES = "OpenROS networks use WPA2, WPA3, both of them, or OWE"
VERIFIED = "OpenROS always verifies the certificate of the server"
METHODS = {"tls": "eap-tls", "ttls": "eap-ttls", "peap": "eap-peap"}


def suites(value, item):
    wanted = set(value.split(","))
    known = next((text for text in wifi.AUTH if set(text.split(",")) == wanted), None)
    if known is None:
        raise Cannot(SUITES)
    return {"authentication-types": known}


def domain(value, item):
    return {"ft-mobility-domain": "%04x" % int(value, 0)}


SECURITY = {
    "authentication-types": Cell("authentication-types", write=suites),
    "encryption": never("OpenROS networks encrypt with CCMP", "ccmp"), "group-encryption": never("OpenROS networks encrypt with CCMP", "ccmp"),
    "passphrase": Cell("passphrase"), "group-key-update": span("group-key-update"), "disable-pmkid": Cell("disable-pmkid"),
    "management-protection": Cell("management-protection"), "management-encryption": Cell("management-encryption"),
    "beacon-protection": switch("beacon-protection"), "multi-passphrase-group": Cell("multi-passphrase-group"),
    "wps": never("OpenROS does not hand out keys at the push of a button", "disable"),
    "dh-groups": Cell("dh-groups"), "sae-pwe": Cell("sae-pwe"),
    "sae-anti-clogging-threshold": Cell("sae-anti-clogging-threshold", write=lambda value, item: limit(value)),
    "sae-max-failure-rate": never("hostapd does not count failed attempts", "disabled"),
    "owe-transition-interface": never("OpenROS has no OWE transition networks"),
    "connect-group": never("OpenROS does not hold a station by a connect group"),
    "connect-priority": never("OpenROS does not hold a station by a connect group"),
    "eap-methods": words("eap-methods", METHODS, "OpenROS stations use one of the methods TLS, TTLS and PEAP"),
    "eap-certificate-mode": never(VERIFIED, "verify-certificate"), "eap-tls-certificate": Cell("tls-certificate"),
    "eap-username": Cell("supplicant-identity"), "eap-anonymous-identity": Cell("anonymous-identity"), "eap-password": Cell("eap-password"),
    "eap-accounting": Cell("eap-accounting"),
    "ft": Cell("ft-enabled"), "ft-over-ds": Cell("ft-over-ds"),
    "ft-mobility-domain": Cell("ft-mobility-domain", write=domain, read=lambda row: hexadecimal(row.get("ft-mobility-domain")),
                               tidy=lambda value: hexadecimal(value.lower().removeprefix("0x"))),
    "ft-reassociation-deadline": span("ft-reassoc-deadline", "ms"), "ft-nas-identifier": Cell("ft-nas-identifier"),
    "ft-r0-key-lifetime": span("ft-r0-key-lifetime"), "ft-preserve-vlanid": never("OpenROS does not carry a VLAN from one access point to the next", "false"),
}


def limit(value):
    if not value.isdecimal():
        raise Cannot("hostapd always limits open requests")
    return {"sae-anti-clogging-threshold": value}


def hexadecimal(value):
    return value and "0x" + (value.lstrip("0") or "0").upper()


# ---- datapaths ----
TAGGED = "OpenROS does not hand frames to a virtual switch"
LISTS = "OpenROS puts no wireless interface into an interface list by a profile"
DATAPATH = {
    "bridge": none("bridge"), "bridge-cost": Cell("bridge-cost"), "client-isolation": Cell("client-isolation"), "vlan-id": none("vlan-id"),
    "bridge-horizon": never("OpenROS bridges have no split horizon for wireless ports", "none"), "interface-list": never(LISTS),
    "openflow-switch": never(TAGGED), "traffic-processing": never("a CAP of OpenROS always handles its frames itself", "on-cap"),
}


# ---- RADIUS ----
def called(value, item):
    try:
        attrs = {}
        window.call(value, attrs)
    except ValueError as error:
        raise Cannot(str(error)) from None
    return {key: text for key, text in attrs.items() if text}


def interim(value, item):
    return {} if value == "disabled" else {"interim-update": str(round(seconds(value)))}


FORMATS = "hostapd sends the address of a station in one fixed form"
AAA = {
    "called-format": Cell("called-format", "mac-format", read=window.called, write=called), "nas-identifier": Cell("nas-identifier"),
    "interim-update": Cell("interim-update", "accounting", write=interim, idle=("disabled",),
                           read=lambda row: f"{row['interim-update']}s" if "interim-update" in row else None),
    "calling-format": never(FORMATS), "username-format": never(FORMATS), "password-format": never(FORMATS),
    "mac-caching": never("hostapd keeps an answer of the server for 30 seconds"),
}


# ---- steering ----
def period(key):
    """A time the backend saves with its unit."""
    return Cell(key, write=lambda value, item: {key: f"{round(seconds(value))}s"})


STEERING = {
    "neighbor-group": Cell("neighbor-group"), "rrm": Cell("rrm"), "wnm": Cell("wnm"),
    "2g-probe-delay": never("OpenROS answers a probe on 2.4 GHz at once", "false"),
    "transition-threshold": Cell("transition-threshold"), "transition-threshold-time": period("transition-threshold-time"),
    "transition-request-period": period("transition-request-period"), "transition-request-count": Cell("transition-request-count"),
    "transition-time": words("transition-time", {"unlimited": "unlimited"}, "OpenROS asks a station to move, it does not drop it"),
}
STEERING["transition-request-count"].write = lambda value, item: count(value)


def count(value):
    if not value.isdecimal():
        raise Cannot("OpenROS asks a station a limited number of times")
    return {"transition-request-count": value}


# ---- interworking ----
def dashed(names):
    return {name.replace(" ", "-"): str(number) for number, name in (names.items() if isinstance(names, dict) else enumerate(names))}


VENUES = {name.replace(" ", "-"): number for number, name in window.VENUE_NAMES.items()}
STATES = ("closed", "open", "unknown")


def login(value, item):
    try:
        attrs = {}
        window.login(value, attrs)
    except ValueError as error:
        raise Cannot(str(error)) from None
    return {key: text for key, text in attrs.items() if text}


def ports_in(value, item):
    """protocol:port:state. The backend has a number for the state."""
    result = []
    for entry in value.split(","):
        protocol, port, state = (entry.split(":") + ["0", "closed"])[:3] if entry.count(":") < 2 else entry.split(":", 2)
        result.append(f"{protocol}:{port}:{STATES.index(state) if state in STATES else state}")
    return {"connection-capabilities": ",".join(result)}


def ports_out(row):
    text = row.get("connection-capabilities")
    return text and ",".join(":".join((*entry.split(":")[:2], STATES[int(entry[-1])])) for entry in text.split(","))


def realm(value, item):
    attrs = {}
    window.realm(value, attrs)
    if any(method and method not in ("not-specified", *window.METHODS.values())
           for method in (entry.partition(":")[2] for entry in value.split(","))):
        raise Cannot("OpenROS names a realm with the methods TLS, SIM and AKA, or without one")
    return attrs


def piped(key):
    """Texts with a language. The backend separates them with a line."""
    return Cell(key, read=lambda row: row.get(key) and row[key].replace("|", ","),
                write=lambda value, item: {key: value.replace(",", "|")})


CELLULAR = "OpenROS does not announce mobile networks"
INTERWORKING = {
    **{key: Cell(key) for key in ("internet", "esr", "uesa", "hessid", "domain-names", "roaming-ois", "realms-raw", "wan-symmetric",
                                  "wan-at-capacity", "wan-downlink", "wan-downlink-load", "wan-uplink", "wan-uplink-load",
                                  "wan-measurement-duration", "operational-classes")},
    "network-type": words("network-type", dashed(window.NETWORKS)), "ipv4-availability": words("ipv4-availability", dashed(window.IPV4)),
    "ipv6-availability": words("ipv6-availability", dashed(window.IPV6)), "venue": words("venue", VENUES, "OpenROS has no number for this venue"),
    "hotspot20": Cell("hotspot-2-0"), "hotspot20-dgaf": Cell("dgaf"), "venue-names": piped("venue-names"), "operator-names": piped("operator-names"),
    "authentication-types": Cell("authentication-types", "redirect-url", read=window.logins, write=login),
    "realms": Cell("realms", read=window.realms, write=realm), "3gpp-info": never(CELLULAR), "3gpp-info-raw": never(CELLULAR),
    "wan-status": words("wan-status", {"up": "up", "down": "down", "test": "test"}, "a reserved state of the uplink cannot be announced"),
    "connection-capabilities": Cell("connection-capabilities", read=ports_out, write=ports_in),
}


# ---- configurations ----
def country(value, item):
    try:
        return {"country": window.country_code(value)}
    except ValueError:
        raise Cannot(f"the kernel has no radio rules for {value}") from None


COUNTRY = Cell("country", read=lambda row: window.country_name(row.get("country")) or row.get("country"), write=country)
MODES = words("mode", {"ap": "ap", "station": "station"}, "a station that is part of a bridge is set up under /interface wireless connect-list")
INLINE = "OpenROS takes these settings from a profile"
NETWORK = {
    **{key: Cell(key) for key in ("aaa", "channel", "datapath", "interworking", "security", "steering", "antenna-gain", "chains", "tx-chains",
                                  "dtim-period", "hide-ssid", "max-clients", "ssid", "tx-power")},
    "mode": MODES, "country": COUNTRY, "beacon-interval": span("beacon-interval", "ms"), "multicast-enhance": switch("multicast-enhance"),
    "distance": never("the driver of the radio sets its own time limits"),
    "installation": never("the kernel decides by the country alone what a radio may do"),
    "qos-classifier": never("the kernel sorts frames by their priority", "priority"),
    "station-roaming": never("OpenROS stations stay with their network", "false"),
    "hw-protection-mode": never("the driver of the radio protects its frames itself", "none"),
    "manager": never("a radio goes to a CAPsMAN with /interface wifi cap", "local"),
}
INSIDE = {**group("channel", CHANNEL), **group("security", SECURITY), **group("datapath", DATAPATH),
          **{f"{kind}.{name}": never(f"{INLINE}, in /interface wifi {kind}") for kind, cells in
             (("aaa", AAA), ("steering", STEERING), ("interworking", INTERWORKING)) for name in cells}}


# ---- items ----
class Profile(Kept):
    """The items of one table of the wireless backend. menu: the older menu they were made in. own: the settings only
    OpenROS has. secrets: the settings nobody can read back. shape(row): the row of the backend by the names of its menu.
    always: settings a new item gets when nothing says otherwise. full: a new item has the usual values of the reference.
    title(values): the name of an item that gets none. renamed: {setting: its name in the older menu of the backend}."""

    def __init__(self, name, cells, own=(), menu="", secrets=(), at=None, default=False, shape=None, always=None, full=False, title=None,
                 renamed=None, **more):
        fields = [field for field in page(at or name)["fields"] if field["key"] in own]
        super().__init__(name, at={**page(at or name), "fields": fields}, **more)
        self.path = {**wifi.ALIASES, wifi.LEGACY_ACL: wifi.ACL, **caps_aliases()}.get(self.base, self.base)
        self.cells = {key: cell for key, cell in {**ITEM, **cells}.items() if key in self.spec["props"]}
        self.own, self.menu, self.default, self.shape, self.always, self.full = own, menu, default, shape, always or {}, full
        self.title, self.renamed = title, renamed or {}
        self.all = self.owned = frozenset(self.cells) | frozenset(own)
        self.hidden = frozenset(secrets)
        self.keys = {key for cell in self.cells.values() for key in cell.keys} | set(own)

    # What the backend has.
    def saved(self):
        rows = [self.shape(row) if self.shape else row for row in wifi.kept(self.path) if row.get("menu", "") == self.menu]
        if self.default and not any(row["name"] == "default" for row in rows):
            rows.insert(0, profiles.DEFAULT_SECURITY)
        return rows

    def shown(self, row):
        """The console's values of a row of the backend."""
        item = {name: cell.read(row) for name, cell in self.cells.items() if name not in self.hidden}
        item.update({name: "yes" if row.get(name) is True else "no" if row.get(name) is False else row.get(name) for name in self.own})
        if self.default and row["name"] == "default":
            item["default"] = "true"
        return {name: plain(self.spec["props"][name], value) for name, value in item.items() if value not in (None, "")}

    def rows(self):
        return [{"_key": row[".id"], "_derived": (), **self.shown(row), **self.secret_marks(row)} for row in self.saved()]

    def secrets(self, row):
        """The keys of an item, for the history of changes. A client never gets them."""
        saved = wifi.secrets_of(self.path, row["_key"])
        found = {name: saved[name] for name in self.hidden & saved.keys()}
        found.update({name: saved[key] for name in self.hidden & self.cells.keys() for key in self.cells[name].keys[:1] if key in saved})
        return found if len(set(found.values())) == len(set(saved.values())) else None

    def secret_marks(self, row):
        """A secret that is set has no usual value to show."""
        marks = {name: "a key is never shown" for name in self.hidden & self.cells.keys() if set(self.cells[name].keys) & set(row.get("secrets", ()))}
        return {"_hidden": marks} if marks else {}

    def derive(self, row):
        super().derive(row)
        for name in row.get("_hidden", ()):
            row.pop(name, None)
        idle = [f"{name} has no effect: {cell.hollow}." for name, cell in self.cells.items()
                if cell.hollow and row.get(name) not in (None, "", self.spec["props"][name].get("d"))]
        if idle:
            row[".about"] = "\n".join([*([row[".about"]] if row.get(".about") else []), *idle])

    # What the console asks for.
    def call(self, verb, attrs):
        return super().call(verb, {self.renamed.get(key, key): value for key, value in attrs.items()})

    def prepare(self, wanted, row, given):
        if self.title and not wanted.get("name"):
            wanted["name"] = self.title(wanted)
        for name, value in wanted.items():
            if value and name in given and name in self.cells and self.cells[name].tidy:
                wanted[name] = self.cells[name].tidy(value)
        # The engine keeps the values that ask for nothing. The others are for the backend to judge.
        self.owned = self.all - {name for name, value in wanted.items() if name in self.cells and value in self.cells[name].idle
                                 and name in self.spec.get("stored", ())}
        return wanted

    def wanted(self, values):
        """The settings the backend needs for these values. Cannot: there are none."""
        props, result = self.spec["props"], dict(self.always)
        if self.full:
            values = {**{name: props[name]["d"] for name in self.cells if "d" in props[name]}, **values}
        for name, value in values.items():
            cell = self.cells.get(name)
            if value == "":
                continue
            if cell is None:
                result[name] = value
            elif value not in cell.idle:
                if cell.write is None:
                    raise Cannot(cell.why or f"OpenROS has no function for {name}")
                result.update(cell.write(value, values))
        return {key: {"true": "yes", "false": "no"}.get(value, value) for key, value in result.items()}

    def lacking(self, values):
        """Why no network can use this. The backend checks it without saving it."""
        try:
            attrs = self.wanted(values)
            from openros_sections import _validate
            attrs = {self.renamed.get(key, key): value for key, value in attrs.items()}
            for field in page(self.base)["fields"]:
                if field.get("required") and not attrs.get(field["key"]):
                    return f"the {next((name for name, cell in self.cells.items() if field['key'] in cell.keys), field['key'])} is not set"
            self.tried(_validate(page(self.base), attrs, creating=True), values)
        except ValueError as error:
            text = str(error).rstrip(".")
            return text if text[:2].isupper() or text.startswith("OpenROS") else text[:1].lower() + text[1:]
        return None

    def tried(self, attrs, values):
        """Ask the backend about a new item without saving it."""
        wifi.change(self.path if self.base in caps_aliases() else self.base, "add", attrs, trial=True)

    def add(self, values):
        missing = self.lacking(values)
        if missing:
            raise Incomplete(missing)
        made = str(self.call("add", self.wanted(values))[".id"])
        self.note_made(made)
        again(self.engine)
        return made

    def note_made(self, key):
        pass

    KEY = ".id"

    def set(self, key, values, changed):
        row = next((row for row in self.saved() if row[self.KEY] == key), None)
        if row is None:
            raise EngineError("no such item")
        try:
            wanted, attrs = self.wanted(values), {}
            secrets = {part for name in self.hidden & self.cells.keys() for part in self.cells[name].keys}
            asked = {part for name in set(changed) & self.cells.keys() for part in self.cells[name].keys}
            for part in self.keys:
                new, old = wanted.get(part), row.get(part)
                old = "yes" if old is True else "no" if old is False else None if old in (None, "") else str(old)
                if part in secrets and part not in asked or new is None and old is None and part not in secrets:
                    continue
                # Nobody can read a secret, so whether one goes away is not known here.
                if new != old or part in secrets:
                    attrs[part] = "" if new is None else new
            if "frequency" in attrs and "secondary-frequency" in wanted:
                attrs["secondary-frequency"] = wanted["secondary-frequency"]
            if attrs:
                self.call("set", {".id": key, **attrs})
        except ValueError as error:
            return self.aside(key, values, str(error).rstrip("."))
        again(self.engine)
        return key

    def aside(self, key, values, why):
        """The engine takes an item back when its new values ask for something OpenROS cannot do."""
        saved = wifi.secrets_of(self.path, key)
        values = {**{name: saved[key] for name in self.hidden & self.cells.keys() for key in self.cells[name].keys[:1] if key in saved}, **values}
        try:
            self.call("remove", {".id": key})
        except ValueError:
            raise EngineError(f"{why}. The item is in use, so it stays as it was") from None
        counters = self.engine.open.setdefault("next", {})
        counters["drafts"] = counters.get("drafts", 0) + 1
        self.engine.open.setdefault(self.name, {}).setdefault("drafts", {})[f"draft-{counters['drafts']}"] = values
        return f"draft-{counters['drafts']}"

    def draft(self, row):
        if "_derived" in row:
            return None
        kept = ((getattr(self, "engine", None) and self.engine.open) or {}).get(self.name, {}).get("drafts", {})
        return next((values for values in kept.values() if all(
            row.get(key) == value for key, value in values.items() if key not in self.hidden)), None)


def caps_aliases():
    import openros_capsman as capsman
    return capsman.PROFILES


class Interfaces(Profile):
    """The radios, and the further networks on them. What the configuration of an interface says stays there."""
    KEY = "name"

    def __init__(self, name, cells, **more):
        super().__init__(name, cells, **more)
        # Which radio it is stays as it is, so the backend is never asked to change that.
        self.keys -= {"radio-mac"}
        self.reasons = {}

    def saved(self):
        own = {row[".id"]: row for row in wifi.stored(BASE)}
        rows = []
        for live in management().rows_for(BASE):
            row = {**{key: live[key] for key in (".id", "name", "mac-address", "disabled", "running", "master-interface", "about") if key in live},
                   **{key: value for key, value in own.get(live[".id"], {}).items() if key != "disabled"}}
            row["secrets"] = ["passphrase"] if row.pop("has-passphrase", False) else []
            row["own"] = live[".id"] in own
            row["radio-mac"] = "" if row.get("master-interface") else row["mac-address"]
            rows.append(row)
        return rows

    def shown(self, row):
        return {**super().shown(row), "_row": row}

    def call(self, verb, attrs):
        if ".id" in attrs:
            attrs = {**attrs, ".id": next((row[".id"] for row in self.saved() if row["name"] == attrs[".id"]), "")}
        return super().call(verb, attrs)

    def rows(self):
        from openros_engine_interfaces import numbered
        from openros_ports import defaults
        before, rows = defaults(), super().rows()
        ids = numbered(self.engine, [item["name"] for item in rows])
        for item in rows:
            row = item.pop("_row")
            item.update({"_key": row["name"], "_id": ids[row["name"]]}, **({".about": row["about"]} if row.get("about") else {}))
            first, off = not row.get("master-interface"), yes(row["disabled"])
            item.update({"bound": "true", "running": "true" if row["running"] else "false", "disabled": "true" if off else "false",
                         "inactive": "true" if not off and not row["running"] else "false", "master": "true" if first else "false"})
            if first:
                known = before.get(row["name"], row["name"])
                item.update({"radio-mac": row["mac-address"], "default-name": known, "_head": f"[ find default-name={known} ]",
                             # Whether a radio runs that its CAP serves is no setting of the interface.
                             "_usual": {"name": known, "radio-mac": row["mac-address"], "mac-address": row["mac-address"],
                                        "disabled": "true" if row["own"] else item["disabled"], "arp-timeout": "auto"}})
        return rows

    def lacking(self, values):
        rows, master = self.saved(), values.get("master-interface", "none")
        if master in ("none", "", "*FFFFFFFF"):
            address = values.get("radio-mac", ZERO).lower()
            owner = next((row["name"] for row in rows if row["radio-mac"].lower() == address), None)
            return f"the radio {address} belongs to {owner}" if owner else far("radio")(values)
        if not any(row["name"] == master for row in rows):
            return f"there is no interface {master}"
        try:
            self.wanted({key: value for key, value in values.items() if key != "radio-mac"})
        except ValueError as error:
            return str(error).rstrip(".")
        return self.reasons.get(values.get("name"))

    def add(self, values):
        if sum(values.get(key) not in (None, "", "none") for key in ("radio-mac", "master-interface", "mld-name")) != 1:
            raise EngineError("failure: must specify exactly one of radio-mac, master-interface or mld-name")
        self.reasons.pop(values.get("name"), None)
        missing = self.lacking(values)
        if not missing:
            try:
                return self.call("add", self.wanted({key: value for key, value in values.items() if key != "radio-mac"}))["name"]
            except ValueError as error:
                missing = self.reasons[values.get("name")] = str(error).rstrip(".")
        raise Incomplete(missing)

    def set(self, key, values, changed):
        row = next((row for row in self.saved() if row["name"] == key), None)
        if row is None:
            raise EngineError("no such item")
        for name in changed:
            # An interface that is there is in use, so a value without a function is refused.
            try:
                self.wanted({name: values.get(name, ""), **{other: values[other] for other in ("frequency", "channel.frequency") if other in values}})
            except Cannot as error:
                raise unsupported(name, values[name], f": {error}") from None
        if "name" in changed and values["name"] != row["name"]:
            from openros_rename import rename
            rename(row["name"], values["name"])
            key = row["name"] = values["name"]
        if "radio-mac" in changed and values.get("radio-mac", "").lower() != row["radio-mac"].lower():
            raise EngineError("failure: an interface stays with its radio")
        rest = [name for name in changed if name not in ("name", "radio-mac")]
        # A value that asks for nothing is not among the changed ones, and the backend may still have another.
        return super().set(key, {name: value for name, value in values.items() if name != "radio-mac"}, rest)

    def aside(self, key, values, why):
        raise EngineError("failure: " + why)

    def remove(self, key):
        result = super().remove(key)
        again(self.engine)
        return result

    def derive(self, row):
        super().derive(row)
        if "_derived" not in row:
            first = row.get("master-interface", "none") in ("none", "", "*FFFFFFFF")
            row.update({"bound": "false", "running": "false", "inactive": "true"}, **({"master": "true"} if first else {}))
            row.setdefault("mac-address", row.get("radio-mac", ZERO))


def again(engine):
    """An item that waited for a profile may have it now."""
    kept = getattr(engine, "open", None) or {}
    for menu, store in MADE.items():
        entry = kept.get(menu, {})
        if not isinstance(store, Profile):
            continue
        # A store that nobody has asked for yet does not know its engine.
        store.engine = engine
        for key, values in list(entry.get("drafts", {}).items()):
            if store.lacking(values) is None:
                try:
                    made = str(store.call("add", store.wanted(values))[".id"])
                except ValueError:
                    continue
                store.note_made(made)
                del entry["drafts"][key]
                for part in ("extra", "ids"):
                    if key in entry.get(part, {}):
                        entry[part][made] = entry[part].pop(key)


class Idle(Kept):
    """Items for hardware or a function this router does not have. The engine keeps them, and a note says so."""

    def __init__(self, name, why, derived=None, tidy=None, **more):
        super().__init__(name, at={"path": name, "actions": ["print"], "fields": []}, **more)
        self.why, self.derived, self.tidy = why, derived, tidy or {}
        self.owned = frozenset(self.spec["add"])

    def raw(self):
        return []

    def prepare(self, wanted, row, given):
        return {name: self.tidy[name](value) if value and name in given and name in self.tidy else value for name, value in wanted.items()}

    def lacking(self, values):
        return self.why(values) if callable(self.why) else self.why

    def derive(self, row):
        super().derive(row)
        if self.derived:
            self.derived(row)


# ---- extra keys ----
def moment(value, item):
    """The time of this router. The backend saves it as UTC."""
    for form in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return {"expires": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.mktime(time.strptime(value, form))))}
        except ValueError:
            continue
    raise Cannot("the moment a key expires is a date and a time, such as 2030-01-31 12:00:00")


def moment_out(row):
    found = row.get("expires")
    return found and time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(calendar.timegm(time.strptime(found, "%Y-%m-%dT%H:%M:%SZ"))))


def tidy_moment(value):
    """A number counts the seconds since 1970."""
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(value))) if value.isdecimal() else value


KEYS = {"group": Cell("group"), "passphrase": Cell("passphrase"), "isolation": Cell("isolation"),
        "expires": Cell("expires", read=moment_out, write=moment, tidy=tidy_moment),
        "vlan-id": never("a key of OpenROS does not choose the VLAN of a station", "none")}


def late(row):
    if row.get("expires", "") > "" and row["expires"] <= time.strftime("%Y-%m-%d %H:%M:%S"):
        row["expired"] = "true"


# ---- rules for stations ----
ANY = Cell("interface", read=lambda row: None if row["interface"] == "all" else row["interface"], idle=("any", "all"))
RADIUS = "accounting is a part of the AAA profile, for a whole network"
TAGS = "a rule of OpenROS does not choose the VLAN of a station"


def opened(row):
    """The backend saves whether stations reach each other."""
    if "forwarding" in row:
        row["client-isolation"] = not row.pop("forwarding")
    return row


def hours(value, item):
    days = item.get("days", "")
    return {"time": ",".join(filter(None, (item.get("time") or "0s-1d", days)))}


def hours_of(part):
    def read(row):
        found, _, days = str(row.get("time", "")).partition(",")
        return (days if part == "days" else "" if found == "0s-1d" and days else found) or None
    return read


RULE = {
    "action": Cell("action"), "interface": ANY, "mac-address": Cell("mac-address"), "mac-address-mask": Cell("mac-address-mask"),
    "signal-range": Cell("signal-range"), "allow-signal-out-of-range": Cell("allow-signal-out-of-range"), "ssid-regexp": Cell("ssid-regexp"),
    "time": Cell("time", read=hours_of("time"), write=hours), "days": Cell("time", read=hours_of("days"), write=hours),
    "client-isolation": Cell("client-isolation"), "passphrase": Cell("passphrase"), "radius-accounting": never(RADIUS, "false"),
    "vlan-id": never(TAGS, "none"), "multi-passphrase-group": never("a rule of OpenROS holds one passphrase"),
}


# ---- the older words ----
OLD_BANDS = {label: word for word, label in older.OLD_BANDS.items()}
NO_WORD = "OpenROS has networks with 802.11a, 802.11g and later"


def placed(value, item):
    attrs = {}
    older.widen(value.lower(), attrs, {"frequency": item.get("frequency") if item.get("frequency", "").isdecimal() else 0})
    return {key: text for key, text in attrs.items() if text}


def place_of(row):
    return older.extension(row) if row.get("channel-width") else None


OLD_CHANNEL = {
    "band": words("band", OLD_BANDS, NO_WORD), "frequency": CHANNEL["frequency"],
    "secondary-frequency": Cell("secondary-frequency", read=second, idle=("disabled",)),
    "extension-channel": Cell("channel-width", "secondary-frequency", read=place_of, write=placed),
    "control-channel-width": never("the control channel of OpenROS is 20 MHz wide", "20mhz"),
    "tx-power": never("the transmit power is a part of the configuration"), "save-selected": never(FIXED, "false", "true"),
    "reselect-interval": never(FIXED), "skip-dfs-channels": never(RADAR, "true"),
}
ARP = "a CAP of OpenROS bridges its stations, so their ARP requests are answered by the bridge"


def crossing(value, item):
    return {"client-isolation": "no" if value == "true" else "yes"}


def crossed(row):
    return None if "client-isolation" not in row else "false" if yes(row["client-isolation"]) else "true"


def tagged(value, item):
    if item.get("vlan-mode", "use-tag") != "use-tag":
        raise Cannot("the VLAN ID counts with vlan-mode=use-tag only")
    return {"vlan-id": value}


OLD_DATAPATH = {
    "bridge": Cell("bridge"), "bridge-cost": Cell("bridge-cost"), "mtu": Cell("mtu"), "vlan-id": Cell("vlan-id", write=tagged),
    "vlan-mode": never("OpenROS tags frames with 802.1Q", "no-tag", "use-tag"), "l2mtu": never("the driver of the radio sets the size of its frames"),
    "arp": never(ARP, "enabled"), "bridge-horizon": DATAPATH["bridge-horizon"], "interface-list": never(LISTS), "openflow-switch": never(TAGGED),
    "client-to-client-forwarding": Cell("client-isolation", read=crossed, write=crossing),
    "local-forwarding": never("a CAP of OpenROS puts its stations in its own bridge", "true"),
}
AES = never("OpenROS networks encrypt with CCMP", "aes-ccm")
OLD_SECURITY = {
    **{key: SECURITY[key] for key in ("authentication-types", "passphrase", "group-key-update", "disable-pmkid")},
    "encryption": AES, "group-encryption": AES, "eap-methods": never("a RADIUS server chooses the method", "passthrough"),
    "eap-radius-accounting": Cell("eap-accounting"),
    "tls-mode": never("a RADIUS server checks the certificates", "no-certificates"), "tls-certificate": never("a RADIUS server has the certificate", "none"),
}


def old_country(value, item):
    code = next((code for code, name in window.countries().items() if name.lower() == value.lower()), None)
    if code is None:
        raise Cannot(f"the kernel has no radio rules for {value}")
    return {"country": code}


def copies(value, item):
    if value == "dhcp":
        raise Cannot("OpenROS sends either all multicast frames to each station, or none")
    return {"multicast-enhance": "yes" if value == "full" else "no"}


RETRIES = "the driver of the radio decides how long it tries"
OLD_NETWORK = {
    **{key: Cell(key) for key in ("channel", "datapath", "security", "ssid", "hide-ssid", "load-balancing-group", "tx-chains")},
    "mode": Cell("mode"), "max-sta-count": Cell("max-clients"), "rx-chains": Cell("chains"), "rates": Cell("rate"),
    "country": Cell("country", read=lambda row: (window.country_name(row.get("country")) or "").lower() or None, write=old_country,
                    idle=("no_country_set",)),
    "multicast-helper": Cell("multicast-enhance", write=copies, idle=("default",),
                             read=lambda row: None if "multicast-enhance" not in row else "full" if row["multicast-enhance"] else "disabled"),
    "distance": never(RETRIES, "dynamic"), "guard-interval": never(RETRIES, "any"), "frame-lifetime": never(RETRIES),
    "hw-retries": never(RETRIES), "disconnect-timeout": never(RETRIES), "hw-protection-mode": NETWORK["hw-protection-mode"],
    "installation": never("the kernel decides by the country alone what a radio may do", "any"),
    "keepalive-frames": never("hostapd always asks a silent station whether it is there", "enabled"),
}
OLD_INSIDE = {**group("channel", {**OLD_CHANNEL, "tx-power": Cell("tx-power")}), **group("security", OLD_SECURITY),
              **group("datapath", {**OLD_DATAPATH, "mtu": never("the MTU is a part of a named datapath")}),
              **{f"rates.{name}": never("OpenROS takes the rates of a CAP from /caps-man rates") for name in (
                  "basic", "supported", "ht-basic-mcs", "ht-supported-mcs", "vht-basic-mcs", "vht-supported-mcs")}}
MCS = "OpenROS access points offer every MCS rate their radio has"
RATES = {"basic": Cell("basic-rates"), "supported": Cell("supported-rates"),
         **{key: never(MCS) for key in ("ht-basic-mcs", "ht-supported-mcs", "vht-basic-mcs", "vht-supported-mcs")}}
OLD_RULE = {
    **{key: cell for key, cell in RULE.items() if key not in ("client-isolation", "passphrase", "vlan-id")},
    "ap-tx-limit": Cell("ap-tx-limit"), "client-tx-limit": Cell("client-tx-limit"), "private-passphrase": Cell("passphrase"),
    "client-to-client-forwarding": Cell("client-isolation", read=crossed, write=crossing),
    "vlan-mode": never(TAGS, "no-tag"), "vlan-id": never(TAGS),
    "action": Cell("action", read=lambda row: None if row["action"] == "accept" else row["action"], idle=("accept",)),
}


# ---- the oldest package ----
def entitled(values):
    """The name the reference gives a channel: its frequency, width and band."""
    letters = values.get("band", "").partition("-")[2].replace("b/", "").replace("/", "").replace("only", "")
    side = values.get("extension-channel", "disabled")
    return f"{values.get('frequency', '')}/{values.get('width', '20')}{'' if side == 'disabled' else '-' + side}/{letters}(0dBm)"


STATION_CHANNEL = {
    "band": OLD_CHANNEL["band"], "frequency": CHANNEL["frequency"], "list": Cell("list"),
    "extension-channel": Cell("channel-width", "secondary-frequency", read=place_of, write=placed),
    "width": never("the control channel of OpenROS is 20 MHz wide", "20", "20mhz"),
}
ZERO = "00:00:00:00:00:00"
STATION_RULE = {
    "interface": ANY, "mac-address": Cell("mac-address", idle=(ZERO,)), "authentication": Cell("authentication"),
    "forwarding": Cell("forwarding", idle=("true",)), "signal-range": Cell("signal-range", idle=("-120..120",)),
    "allow-signal-out-of-range": Cell("allow-signal-out-of-range", idle=("always", "10s")), "time": Cell("time"),
    "ap-tx-limit": Cell("ap-tx-limit", idle=("0",)), "client-tx-limit": Cell("client-tx-limit", idle=("0",)),
    "private-pre-shared-key": Cell("private-pre-shared-key"), "private-algo": never("a private key works with AES in WPA2 only", "none"),
    "private-key": never("a private key works with AES in WPA2 only"), "vlan-mode": never(TAGS, "default", "no-tag"),
    "vlan-id": never(TAGS, "1"), "management-protection-key": never("the frames of the network are protected with its own keys"),
}


def older_rule(row):
    row["authentication"] = row.pop("action") != "reject"
    return row


def key_mode(value, item):
    if value == "none" and item.get("authentication-types"):
        raise Cannot("key types count with mode=dynamic-keys only")
    if value == "dynamic-keys" and not item.get("authentication-types"):
        raise Cannot("mode=dynamic-keys needs a key type")
    if value not in ("none", "dynamic-keys"):
        raise Cannot("OpenROS does not use WEP, which protects nothing")
    return {}


def older_suites(value, item):
    if item.get("mode", "none") == "none":
        raise Cannot("key types count with mode=dynamic-keys only")
    if "wpa-psk" in value.split(",") or "wpa-eap" in value.split(","):
        raise Cannot("OpenROS does not offer the first WPA, which is broken")
    return suites(value, item)


def old_method(value, item):
    if value != "eap-tls":
        raise Cannot("OpenROS stations use EAP-TLS here. The other methods are set in /interface wifi security")
    return {"eap-methods": value}


WEP = "OpenROS does not use WEP, which protects nothing"
MAC_LOGIN = "the RADIUS login of a station by its address is an access list rule with action=query-radius in /interface wifi"
STATION_SECURITY = {
    "mode": Cell("authentication-types", read=lambda row: "dynamic-keys" if row.get("authentication-types") else "none", write=key_mode),
    "authentication-types": Cell("authentication-types", write=older_suites), "wpa2-pre-shared-key": Cell("passphrase"),
    "wpa-pre-shared-key": never("OpenROS does not offer the first WPA, which is broken"),
    "unicast-ciphers": AES, "group-ciphers": AES, "group-key-update": span("group-key-update"), "disable-pmkid": Cell("disable-pmkid"),
    "management-protection": Cell("management-protection", idle=("disabled",)), "management-protection-key": never("frames are protected with the keys of the network"),
    "eap-methods": Cell("eap-methods", write=old_method, idle=("passthrough",)),
    "tls-mode": never(VERIFIED, "no-certificates", "verify-certificate"), "tls-certificate": Cell("tls-certificate", idle=("none",)),
    "supplicant-identity": Cell("supplicant-identity", idle=("MikroTik",)), "mschapv2-username": never("OpenROS stations use EAP-TLS here"),
    "mschapv2-password": never("OpenROS stations use EAP-TLS here"),
    **{key: never(MAC_LOGIN, *idle) for key, *idle in (("radius-mac-authentication", "false"), ("radius-mac-accounting", "false"),
                                                       ("radius-mac-format", "XX:XX:XX:XX:XX:XX"), ("radius-mac-mode", "as-username"),
                                                       ("radius-mac-caching", "disabled"), ("radius-called-format", "mac:ssid"))},
    "radius-eap-accounting": Cell("eap-accounting", idle=("false",)),
    "interim-update": never("the time between two reports is set in the AAA profile of /interface wifi", "0s"),
    **{f"static-key-{n}": never(WEP) for n in range(4)}, **{f"static-algo-{n}": never(WEP, "none") for n in range(4)},
    "static-transmit-key": never(WEP, "key-0"), "static-sta-private-algo": never(WEP, "none"), "static-sta-private-key": never(WEP),
}
OLD_INTERWORKING = {
    **{key: cell for key, cell in INTERWORKING.items() if key not in ("3gpp-info", "3gpp-info-raw")}, "asra": Cell("asra"),
    "3gpp-raw": never(CELLULAR), "3gpp-info": never(CELLULAR), "hessid": Cell("hessid", idle=(ZERO,)),
    "venue": Cell("venue", read=INTERWORKING["venue"].read, write=INTERWORKING["venue"].write, idle=("disabled", "unspecified")),
    "wan-status": Cell("wan-status", idle=("reserved",)),
    **{key: Cell(key, idle=("0",)) for key in ("wan-downlink", "wan-downlink-load", "wan-uplink", "wan-uplink-load", "wan-measurement-duration")},
    **{key: Cell(key, idle=("false",)) for key in ("wan-symmetric", "wan-at-capacity")},
    "connection-capabilities": Cell("connection-capabilities", read=ports_out, write=ports_in, tidy=lambda value: ",".join(
        ":".join([*entry.split(":"), "0", "closed"][:3] if ":" not in entry else [*entry.split(":"), "closed"][:3]) for entry in value.split(","))),
    "realms": Cell("realms", read=window.realms, write=realm, tidy=lambda value: ",".join(
        entry if ":" in entry else entry + ":not-specified" for entry in value.split(","))),
}


# ---- rules for CAPs ----
class Provisioning(Profile):
    """The rules of the controller. The older menu lists the ones it made, the other one the rest."""
    DATA = "made"

    def __init__(self, name, cells, sibling, **more):
        super().__init__(name, cells, **more)
        self.sibling = sibling

    def made(self, name):
        return ((getattr(self, "engine", None) and self.engine.open) or {}).get(name, {}).get(self.DATA, [])

    def saved(self):
        import openros_capsman as capsman
        with capsman.provider.locked("capsman"):
            rows = capsman.DB.load()[capsman.RULE]
        if self.sibling:
            others = self.made(self.sibling)
            return [row for row in rows if row[".id"] not in others]
        mine = self.made(self.name)
        return [row for row in rows if row[".id"] in mine]

    def note_made(self, key):
        if not self.sibling:
            own = {row[".id"] for row in self.saved()}
            self.engine.open.setdefault(self.name, {})[self.DATA] = [*(old for old in self.made(self.name) if old in own), key]

    def tried(self, attrs, values):
        import openros_capsman as capsman
        capsman.check(attrs)

    def aside(self, key, values, why):
        self.call("remove", {".id": key})
        counters = self.engine.open.setdefault("next", {})
        counters["drafts"] = counters.get("drafts", 0) + 1
        self.engine.open.setdefault(self.name, {}).setdefault("drafts", {})[f"draft-{counters['drafts']}"] = values
        return f"draft-{counters['drafts']}"


CAPS_BANDS = "a CAP of OpenROS reports the bands 2ghz-g and 5ghz-a"
RADIO_NAMES = "a radio of an OpenROS CAP keeps the name it has there"


def bands(table):
    back = {value: word for word, value in table.items()}

    def write(value, item):
        if set(value.split(",")) - table.keys():
            raise Cannot(CAPS_BANDS)
        return {"supported-bands": ",".join(table[word] for word in value.split(","))}
    return Cell("supported-bands", write=write,
                read=lambda row: ",".join(back.get(word, word) for word in str(row.get("supported-bands", "")).split(",")) or None)


def assigned(value, item):
    if value == "use-network-config":
        raise Cannot("OpenROS sets up a CAP with a configuration")
    if value != "none" and item.get("master-configuration", "*FFFFFFFF") == "*FFFFFFFF":
        raise Cannot("the rule names no master-configuration")
    return {"action": value}


PROVISIONING = {
    "action": Cell("action", write=assigned), "radio-mac": Cell("radio-mac", read=lambda row: None if row["radio-mac"] == ZERO else row["radio-mac"],
                                                             idle=(ZERO,)),
    "master-configuration": Cell("master-configuration", idle=("*FFFFFFFF",)), "identity-regexp": Cell("identity-regexp"),
    "common-name-regexp": Cell("common-name-regexp"), "address-ranges": Cell("address-ranges"), "supported-hw-caps": Cell("supported-hw-caps"),
    "supported-bands": bands({"2ghz-g": "2ghz-g", "5ghz-a": "5ghz-a"}), "multi-link-mode": never("CAPs of OpenROS have no multi-link radios", "disabled"),
    "name-format": Cell(hollow=RADIO_NAMES), "slave-name-format": Cell(hollow=RADIO_NAMES),
    "slave-configurations": never("OpenROS gives a CAP one network for each radio"),
}
OLD_PROVISIONING = {
    **{key: PROVISIONING[key] for key in ("action", "radio-mac", "master-configuration", "identity-regexp", "common-name-regexp", "slave-configurations")},
    "ip-address-ranges": Cell("address-ranges"), "hw-supported-modes": bands({"g": "2ghz-g", "a": "5ghz-a"}),
    "name-format": Cell(hollow=RADIO_NAMES), "name-prefix": Cell(hollow=RADIO_NAMES),
}


# ---- interfaces ----
OWN_ARP = "the kernel answers ARP requests on a wireless interface as it does on every other one"
INTERFACE = {
    **{key: Cell(key) for key in ("mac-address", "master-interface", "mtu", "configuration", "aaa", "channel", "datapath", "interworking",
                                  "security", "steering")},
    "radio-mac": Cell("radio-mac"), "l2mtu": never("the driver of the radio sets the size of its frames"),
    "arp": never(OWN_ARP, "enabled"), "arp-timeout": never(OWN_ARP, "auto"),
    "disable-running-check": never("an interface runs when its network does", "false"),
    **group("configuration", {key: cell for key, cell in NETWORK.items() if key not in wifi.profiles.REFERENCES and key not in ("channel", "security", "datapath")}),
    **INSIDE,
}


def width_of(row):
    place = place_of(row)
    return place and ("20mhz" if place == "disabled" else f"20/40mhz-{place}" if len(place) == 2 else f"20/40/80mhz-{place}")


def old_width(value, item):
    if value == "20mhz":
        return {"channel-width": "20mhz"}
    found = re.fullmatch(r"20/40(?:/80)?mhz-([CeX]{2}|[CeX]{4})", value)
    if not found:
        raise Cannot("OpenROS access points use channels of 20, 40 and 80 MHz")
    return placed(found[1], item)


def own_profile(value, item):
    known = value != "default" or any(row["name"] == "default" for row in wifi.kept(BASE + "/security"))
    return {"security": value if known else ""}


STATE_OF = {"ap-bridge": "ap", "bridge": "ap", "station": "station"}
RADIO = {
    **{key: Cell(key) for key in ("mtu", "ssid", "hide-ssid", "antenna-gain", "tx-chains", "tx-power", "frequency")},
    "mac-address": Cell("mac-address"), "master-interface": Cell("master-interface"), "band": OLD_CHANNEL["band"],
    "mode": words("mode", STATE_OF, "OpenROS radios are access points or stations. A bridged station is set up in the connect list"),
    "channel-width": Cell("channel-width", "secondary-frequency", read=width_of, write=old_width), "country": OLD_NETWORK["country"],
    "rx-chains": Cell("chains"), "max-station-count": Cell("max-clients"), "interworking-profile": Cell("interworking", idle=("disabled",)),
    "security-profile": Cell("security", read=lambda row: row.get("security") or (None if row.get("authentication-types") else "default"), write=own_profile),
    "default-forwarding": Cell("client-isolation", read=crossed, write=crossing, idle=("true",)),
    "default-authentication": never("a rule without conditions in the access list decides that", "true"),
    "wireless-protocol": never("Linux has no Nstreme and no NV2", "802.11", "any"), "wps-mode": never("OpenROS does not pair stations at the push of a button", "disabled"),
    "arp": never(OWN_ARP, "enabled"), "arp-timeout": never(OWN_ARP, "auto"), "frequency-mode": never("OpenROS keeps to the rules of the country", "regulatory-domain"),
}


class Radios(Interfaces):
    """The same radios with the words of the older package."""

    def __init__(self, name):
        rest = {key: never("the driver of the radio decides that") for key in menus()[name]["set"] if key not in {*RADIO, *ITEM}}
        super().__init__(name, {**rest, **RADIO}, at=BASE)
        self.base = BASE

    def rows(self):
        return [{key: value for key, value in {**row, "interface-type": "virtual" if row["master"] == "false" else None}.items()
                 if value is not None and key not in ("bound", "inactive", "master")} for row in super().rows()]


# ---- the connect list ----
def link_rule(row):
    return {"connect": "true", "wireless-protocol": "802.11", "signal-range": row.get("signal-strength-range")}


# ---- controllers and CAPs ----
def listed(name, key):
    return lambda row: {name: row.get(key) or None}


def auto(row, word):
    """A certificate this router made for itself is one the reference calls by a word."""
    found = row.get("certificate") or ""
    return word if re.fullmatch(r"openros-cap(sman)?-[0-9a-f]+", found) else found


def controller(name, *more):
    none = "none" if name == CAPS + "/manager" else None

    def read(row):
        found = {"certificate": auto(row, "auto") or none, "require-peer-certificate": "true"}
        return found if none else {**found, "interfaces": row.get("interfaces") or None}

    def write(attrs, verb):
        if attrs.get("certificate") == "none":
            attrs["certificate"] = ""
        # Always yes, and checked before: the backend has no setting for it.
        attrs.pop("require-peer-certificate", None)
        return attrs
    return Kept(name, at=page(name), read=read, write=write, save=lambda verb, attrs, row: window.controller("set", attrs, row),
                fixed={"require-peer-certificate": "true"}, same={"ca-certificate": ("", "none", "auto"), "package-path": ("",),
                                                                  "upgrade-policy": ("", "none")}, names={})


def point(name):
    old = name.startswith(OLD)
    names = {"caps-man-" + key: "capsman-" + key for key in ("addresses", "names", "certificate-common-names")}

    def read(row):
        found = {"certificate": auto(row, "request") or ("none" if old else None)}
        if not old:
            return {**found, **{word: row.get(key) or None for word, key in names.items()}}
        return {**found, "bridge": row.get("bridge") or "none", "interfaces": row.get("interfaces") or "",
                "lock-to-caps-man": "true" if row.get("peer-certificate") else "false"}

    def write(attrs, verb):
        for key, empty in (("certificate", "none"), ("bridge", "none")):
            if attrs.get(key) == empty:
                attrs[key] = ""
        if attrs.get("certificate") == "request":
            attrs["certificate"] = "auto"
        return attrs

    def save(verb, attrs, row):
        row = window.printed(name)[0]
        if attrs.get("certificate") == "auto" and row.get("certificate"):
            attrs = {key: value for key, value in attrs.items() if key != "certificate"}
        return window.access_point("set", attrs, row, name) if attrs else row
    same = {"discovery-interfaces": ("",), "slaves-static": ("", "false"), "slaves-datapath": ("",), "mld-static": ("", "false"),
            "mld-datapath": ("",), "static-virtual": ("", "false"), "lock-to-caps-man": ("", "true")}
    return Kept(name, at=page(name), read=read, write=write, save=save, names=names, same=same)


def aaa_read(row):
    return {"called-format": {"default": "mac:ssid"}.get(row.get("called-id-format"), row.get("called-id-format")),
            "interim-update": row.get("interim-update") or None}


def aaa_write(attrs, verb):
    """Accounting runs as long as reports are asked for."""
    if "called-format" in attrs:
        attrs["called-id-format"] = attrs.pop("called-format")
    if "interim-update" in attrs:
        off = attrs["interim-update"] in ("", "disabled")
        attrs.update({"interim-update": "" if off else str(int(float(seconds(attrs["interim-update"])))), "accounting": "no" if off else "yes"})
    return attrs


def listeners():
    return [{"interface": row["interface"], ".id": "chosen", "disabled": False, "forbid": False, "dynamic": False} for row in manager.listening()]


class Listeners(Kept):
    """OpenROS listens on one interface. The others stay in the engine, and so does the preset for all of them."""
    PRESET = {"_key": "preset", "_id": "*1", "interface": "all", "forbid": "false", "disabled": "false", "dynamic": "false", "default": "true"}

    def __init__(self, name):
        super().__init__(name, at={"path": name, "actions": ["print"], "fields": []}, source=listeners, save=manager.listen, also=("interface", "disabled", "forbid"),
                         read=lambda row: {key: row[key] for key in ("interface", "disabled", "forbid")})

    def waits_for(self, values):
        if values.get("forbid") == "true":
            return "OpenROS answers only on the interface that is chosen here, so nothing has to be forbidden"
        if values.get("interface") == "all":
            return "OpenROS listens on one interface"
        if manager.listening():
            return "OpenROS listens on one interface, and another one is chosen"
        return None

    def lacking(self, values):
        return "it is disabled" if values.get("disabled") == "true" else self.waits_for(values)

    def add(self, values):
        missing = self.lacking(values)
        if missing:
            raise Incomplete(missing)
        try:
            manager.listen("add", {"interface": values["interface"]}, None)
            return "chosen"
        except ValueError as error:
            raise Incomplete(str(error)) from None

    def rows(self):
        return [{**self.PRESET, **self.engine.open.get(self.name, {}).get("preset", {})}, *super().rows()]

    def set(self, key, values, changed):
        if key == "preset":
            if any(values.get(name, self.PRESET[name]) != self.PRESET[name] for name in ("interface", "disabled")):
                raise EngineError("failure: not allowed to change preset properties")
            self.engine.open.setdefault(self.name, {})["preset"] = {name: values[name] for name in ("forbid", "comment") if values.get(name)}
            return key
        if values.get("disabled") == "true" or self.name and values.get("forbid") == "true":
            raise EngineError("failure: remove the entry to stop listening on its interface")
        if "interface" in changed:
            manager.listen("set", {"interface": values["interface"]}, {".id": key})
        return key

    def remove(self, key):
        if key == "preset":
            raise EngineError("failure: not allowed")
        manager.listen("remove", {}, None)


# ---- what is on the air ----
def radio(row):
    return {"2g-channels": row["2g"] or None, "5g-channels": row["5g"] or None, "6g-channels": row["6g"] or None, "60g-channels": row["60g"] or None,
            "local": "true" if row["local"] else "false", "cap": row["cap"] or None, "current-country": row["country"], "hw-type": row.get("driver") or None}


def radios():
    """The radios in the order of their interfaces, and numbered like that."""
    rows = sorted(window.radio_rows(), key=lambda row: (not row.get("interface"), str(row.get("interface"))))
    return [{**row, "_id": f"*{number:X}"} for number, row in enumerate(rows, 1)]


def station(row):
    return {"packets": row["packets"], "bytes": row["bytes"], "tx-bits-per-second": row.get("tx-bps"), "rx-bits-per-second": row.get("rx-bps"),
            "band": str(row.get("band") or "").lower().replace(" ", "-") or None, "authorized": yes(row.get("authorized")),
            **{key: lasting(row.get(key)) for key in ("uptime", "last-activity")}}


def pace(text):
    """A rate of iw in the words of the older package: 300Mbps-40MHz/2S/SGI."""
    found = re.match(r"([\d.]+) MBit/s", str(text or ""))
    if not found:
        return None
    index, streams = re.search(r"\bMCS (\d+)", text), re.search(r"NSS (\d+)", text)
    if not index:
        return f"{float(found[1]):g}Mbps"
    wide = re.search(r"\b(\d+)MHz", text)
    parts = [f"{wide[1] if wide else 20}MHz", f"{streams[1] if streams else int(index[1]) // 8 + 1}S", *(["SGI"] if "short GI" in text else [])]
    return f"{float(found[1]):g}Mbps-{'/'.join(parts)}"


def lasting(text):
    return duration(seconds(re.sub(r" (ms|s)[a-z]*$", r"\1", str(text)))) if text else None


def level(row):
    found = re.match(r"-?\d+", str(row.get("signal") or row.get("rx-signal") or ""))
    return found and found[0]


def old_station(row):
    ends = {f"{part}signal-strength{chain}": (str(row.get("tx-rx-signal-strength" + chain) or ",").split(",") + [""])[at] or None
            for chain in ("", "-ch0", "-ch1", "-ch2", "-ch3") for at, part in ((0, "tx-"), (1, ""))}
    return {**ends, "signal-strength": ends["signal-strength"] or level(row), "packets": row.get("tx-rx-packets"), "bytes": row.get("tx-rx-bytes"),
            "802.1x-port-enabled": yes(row.get("authorized")), "management-protection": yes(row.get("mfp")), "ap": "encryption" not in row,
            "wds": yes(row.get("wds")), "wmm-enabled": yes(row.get("wmm-enabled")), "uptime": lasting(row.get("uptime")),
            "last-activity": lasting(row.get("last-activity")), **{key: pace(row.get(key)) for key in ("tx-rate", "rx-rate")}}


def cap_station(row):
    return {"packets": row.get("tx-rx-packets"), "bytes": row.get("tx-rx-bytes"), "rx-signal": level(row), "uptime": lasting(row.get("uptime")),
            **{key: pace(row.get(key)) for key in ("tx-rate", "rx-rate")}}


def gone(verb, attrs):
    """Removing a station ends its connection. It can come back, as an access rule is what keeps it out."""
    row = next((row for row in window.printed(BASE + "/registration-table") if row[".id"] == attrs[".id"]), None)
    if row is None:
        raise EngineError("no such item")
    own = next((radio for radio in window.interface_rows() if radio["name"] == row["interface"]), {})
    if own.get("mode-used") != "station":
        return window.forget(verb, {}, row)
    # The access point this router is a station of. The station looks for its network again.
    for order in ("DISCONNECT", "RECONNECT"):
        if wifi.ports._control(wifi.ports.RUN / own[".id"][1:], own["name"], order) != ["OK"]:
            raise EngineError("failure: the station did not answer")


def stations(name, **more):
    return Menu(name, at={**page(name), "actions": ["print", "remove"]}, change=gone, **more)


def tool(name, **parts):
    """The settings of a radio tool, which its command uses."""
    path = OLD + "/" + name
    from openros_sections import fields
    return Kept(path, at={"path": path, "actions": ["print", "set"], "fields": fields(parts.pop("keys"))}, **parts)


def sniffer_words(attrs, verb):
    if attrs.get("channel-time"):
        attrs["channel-time"] = str(round(float(seconds(attrs["channel-time"])) * 1000))
    return attrs


def tools_():
    import openros_wireless_status as status

    def save(name):
        return lambda verb, attrs, row: status.choose(OLD + "/" + name, attrs)

    def snooping(verb, attrs, row):
        return management().change(older.SNOOPER + "-settings", "set", attrs)

    def millis(row):
        return {"channel-time": f"{row['channel-time']}ms"}
    return [
        tool("sniffer", keys="multiple-channels channel-time only-headers receive-errors memory-limit file-name file-limit streaming-enabled "
                               "streaming-server streaming-max-rate", source=lambda: older.settings_of("sniffer"), read=millis,
             write=sniffer_words, save=save("sniffer")),
        tool("align", keys="active-mode frame-size frames-per-second receive-all ssid-all filter-mac", source=lambda: older.settings_of("align"),
             read=lambda row: {"filter-mac": row.get("filter-mac") or ZERO, "audio-min": None, "audio-max": None},
             write=lambda attrs, verb: {**attrs, **({"filter-mac": ""} if attrs.get("filter-mac") == ZERO else {})}, save=save("align")),
        tool("snooper", keys="multiple-channels channel-time receive-errors", source=lambda: management().rows_for(older.SNOOPER + "-settings"), read=millis,
             write=sniffer_words, save=snooping),
        Menu(OLD + "/sniffer/packet", at={"path": OLD + "/sniffer/packet", "actions": ["print"], "fields": []}, source=older.captured,
             read=lambda row: {"interface": row["interface"], "time": row["time"], "channel": str(row["channel"]), "src": row["src"], "dst": row["dst"],
                               "signal-at-rate": f"{row['signal']}dBm@{row['rate']}" if row["rate"] else f"{row['signal']}dBm",
                               "type": (row["kind"] or "").replace(" ", "-") or None, "crc-error": "true" if row["error"] else "false"}),
    ]


# ---- what this router has no radio for ----
def far(kind):
    def why(values):
        address = values.get("radio-mac", ZERO)
        if values.get("master-interface", "none") not in ("none", "*FFFFFFFF"):
            return f"there is no interface {values['master-interface']}"
        return f"there is no {kind} with the address {address}" if address != ZERO else f"no {kind} is chosen"
    return why


def radio_state(row):
    """An interface without its radio."""
    if row.get("_derived") is None:
        first = row.get("master-interface", "none") in ("none", "", "*FFFFFFFF")
        row.update({"bound": "false", "running": "false"}, **({"master": "true"} if first else {}))
        if row.get("disabled") != "true":
            row["inactive"] = "true"
        row.setdefault("mac-address", row.get("radio-mac", ZERO))


def served():
    """The radios of CAPs that a rule of the controller has set up."""
    from openros_engine_interfaces import foreign
    rows = []
    for row in window.printed(CAPS + "/interface"):
        if row.get("configuration"):
            up = row.get("current-state") == "running"
            rows.append({"_key": row[".id"], "_id": foreign(row[".id"]), "_derived": (), "_configuration": row["configuration"], "name": row["radio-name"],
                         "mac-address": row["mac-address"], "radio-mac": row["radio-mac"], "dynamic": "true", "master": "true", "disabled": "false",
                         "bound": "true", "running": "true" if up else "false", "inactive": "false" if up else "true"})
    return rows


class CapRadios(Idle):
    """The interfaces of the controller. The rules make them, and one that a user adds waits for its radio."""

    def rows(self):
        live = {row[".id"]: row for row in window.printed(CAPS + "/interface")}
        return [{**{key: value for key, value in row.items() if key != "_configuration"}, "configuration": row["_configuration"], **{
            key: str(live[row["_key"]][key]) for key in ("current-state", "current-channel", "current-registered-clients", "current-authorized-clients")
            if live[row["_key"]].get(key) not in (None, "")}} for row in served()]


class Actual(Menu):
    """What the interfaces of the controller got from their configuration."""

    def __init__(self, name, words):
        super().__init__(name, at={"path": name, "actions": ["print"], "fields": []})
        self.words = words

    def rows(self):
        known, rows = {row["name"]: row for row in management().rows_for(BASE + "/configuration")}, []
        for row in served():
            shown = self.words.shown(known.get(row.pop("_configuration"), {"name": ""}))
            shown = {key if "." in key else "configuration." + key: value for key, value in shown.items()}
            rows.append({**row, **{key: value for key, value in shown.items() if key in self.spec["props"]}})
        return rows


MADE = {}


def __getattr__(name):
    """The commands of the menus, which only a command needs."""
    if name == "COMMANDS":
        from openros_wireless_commands import COMMANDS
        return COMMANDS
    raise AttributeError(name)


def stores():
    older_words = Profile(CAPS + "/configuration", {**OLD_NETWORK, **OLD_INSIDE}, menu=CAPS, secrets=("security.passphrase",))
    made = [
        Profile(BASE + "/channel", CHANNEL, own=("country", "chains", "tx-chains")),
        Profile(BASE + "/security", SECURITY, own=("ca-certificate", "server-name"), secrets=("passphrase", "eap-password")),
        Profile(BASE + "/datapath", DATAPATH, own=("mtu", "wds-peer", "allowed-stations")),
        Profile(BASE + "/configuration", {**NETWORK, **INSIDE}, own=("rate", "load-balancing-group"),
                secrets=("security.passphrase", "security.eap-password")),
        Profile(BASE + "/aaa", AAA, own=("address", "src-address", "authentication-port", "accounting", "accounting-port", "allow-cap", "secret"),
                secrets=("secret",)),
        Profile(BASE + "/steering", STEERING, own=("transition-threshold-period",)),
        Profile(BASE + "/interworking", INTERWORKING, own=("asra",)),
        Profile(BASE + "/security/multi-passphrase", KEYS, own=("security", "mac-address"), secrets=("passphrase",), derive=late),
        Profile(BASE + "/access-list", RULE, own=("ap-tx-limit", "client-tx-limit"), secrets=("passphrase",), shape=opened,
                always={"interface": "all", "action": "accept"}),
        Profile(CAPS + "/access-list", OLD_RULE, menu=CAPS, secrets=("private-passphrase",), shape=opened,
                always={"interface": "all", "action": "accept"}),
        Profile(CAPS + "/channel", OLD_CHANNEL, menu=CAPS), Profile(CAPS + "/datapath", OLD_DATAPATH, menu=CAPS),
        Profile(CAPS + "/security", OLD_SECURITY, menu=CAPS, secrets=("passphrase",)),
        older_words, Actual(CAPS + "/actual-interface-configuration", older_words),
        Profile(CAPS + "/rates", RATES, menu=CAPS),
        Profile(OLD + "/channels", STATION_CHANNEL, menu="wireless", title=entitled, renamed={"channel-width": "width"}),
        Profile(OLD + "/security-profiles", STATION_SECURITY, menu="wireless", default=True, secrets=(
            "wpa2-pre-shared-key", "wpa-pre-shared-key", "management-protection-key", "mschapv2-password", "static-sta-private-key",
            *(f"static-key-{n}" for n in range(4)))),
        Profile(OLD + "/interworking-profiles", OLD_INTERWORKING, menu="wireless", full=True),
        Profile(OLD + "/access-list", STATION_RULE, menu="wireless", shape=older_rule, always={"interface": "all", "authentication": "yes"},
                secrets=("private-pre-shared-key", "private-key", "management-protection-key")),
        Provisioning(BASE + "/provisioning", PROVISIONING, CAPS + "/provisioning", always={"disabled": "no", "action": "none"}),
        Provisioning(CAPS + "/provisioning", OLD_PROVISIONING, None, always={"disabled": "no", "action": "none"}),
        Idle(BASE + "/network", "OpenROS sets up a radio with a configuration",
             tidy={"security.ft-mobility-domain": SECURITY["ft-mobility-domain"].tidy}),
        Idle(BASE + "/network/radio", "OpenROS sets up a radio with a configuration"),
        CapRadios(CAPS + "/interface", far("radio of a CAP"), radio_state),
        Interfaces(BASE, INTERFACE, own=("rate", "load-balancing-group"), secrets=("security.passphrase", "security.eap-password")),
        Kept(OLD + "/connect-list", names={"signal-range": "signal-strength-range"}, read=link_rule,
             save=older.in_range("signal-strength-range", older.connecting),
             same={"connect": ("true",), "wireless-protocol": ("", "any", "802.11"), "area-prefix": ("",), "3gpp": ("",), "interworking": ("", "any", "no"),
                   **{"iw-" + key: ("", "any") for key in ("asra", "authentication-types", "connection-capabilities", "esr", "hessid", "hotspot20", "hotspot20-dgaf",
                                                           "internet", "ipv4-availability", "ipv6-availability", "network-type", "realms", "roaming-ois", "uesa", "venue")}}),
        controller(BASE + "/capsman"), controller(CAPS + "/manager"), point(BASE + "/cap"), point(OLD + "/cap"),
        Kept(CAPS + "/aaa", at=page(CAPS + "/aaa"), names={"called-format": "called-id-format"}, read=aaa_read, write=aaa_write,
             same={"mac-mode": ("as-username-and-password",), "mac-caching": ("", "disabled")}),
        Listeners(CAPS + "/manager/interface"), *tools_(),
        Radios(OLD), Menu(BASE + "/radio/settings", read=lambda row: {"wifi-band": None if row["wifi-band"] == "any" else row["wifi-band"]}),
        Menu(BASE + "/radio", source=radios, read=lambda row: {**radio(row), "_id": row["_id"]}),
        stations(BASE + "/registration-table", source=window.station_rows, read=station), stations(OLD + "/registration-table", read=old_station),
        Menu(CAPS + "/registration-table", read=cap_station),
        Menu(CAPS + "/radio", read=lambda row: {
            "local": "false", "provisioned": "true" if str(row.get("state", "")).lower() == "running" else "false"}),
        Menu(CAPS + "/remote-cap", read=listed("name", "identity")),
        Idle(OLD + "/nstreme-dual", "no radio of this router speaks Nstreme"),
        Idle(OLD + "/wds", "no radio of this router works with WDS interfaces", lambda row: row.pop("disable-running-check", None)),
    ]
    MADE.update({store.name: store for store in made})
    return MADE
