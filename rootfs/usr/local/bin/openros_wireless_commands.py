# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The commands of the wireless menus on the console and for REST and the API: scan, monitor, sniffer and the like.

The radio tools of the WinBox windows do the work."""
import re
import struct
import time

from openros_engine import EngineError
from openros_engine_menus import management
from openros_engine_system import yes
from openros_interfaces_monitor import act, chosen, monitor
from openros_tools_commands import BLOCK, Block, Turns, chosen as columns_of, failed, missing, refuses, table, truth, whole
import openros_winbox_wireless_legacy as older
import openros_winbox_wireless_wifi as window

BASE, OLD, CAPS = "interface/wifi", "interface/wireless", "caps-man"


# ---- which radio ----
def one(rows, key="number"):
    """The interface a command with one item is for."""
    if not rows:
        raise missing(key)
    if len(rows) > 1:
        raise EngineError("ambiguous value of number, more than one possible value matches input")
    if rows[0].get("bound") == "false":
        raise failed("no radio belongs to this interface")
    return rows[0]["name"]


def named(values):
    """The radio that an argument names."""
    if not values.get("interface"):
        raise missing("interface")
    if not any(row["name"] == values["interface"] for row in window.printed(BASE)):
        raise EngineError("input does not match any value of interface")
    return values["interface"]


def ranged(values, key):
    """The frequencies an argument allows, as pairs. None: all of them."""
    if not values.get(key):
        return None
    pairs = []
    for part in values[key].split(","):
        found = re.fullmatch(r"([0-9]{3,5})(?:-([0-9]{3,5}))?(?::[0-9.]+)?", part)
        if not found:
            raise EngineError(f"invalid value for argument {key}")
        pairs.append((int(found[1]), int(found[2] or found[1])))
    return pairs


def told(row, names):
    """The values of a row by the names of the reference. names: {name: key of the row}."""
    return {name: str(row[key]) for name, key in names.items() if row.get(key) not in (None, "", (), False)}


class Tidy:
    """The tool puts the radio back as it was. That must not end with the console that asked for it."""

    def updates(self, alive, pause=0.05):
        task = None
        try:
            for task in super().updates(alive, pause):
                yield task
        finally:
            if task:
                task.stop()
                task.thread.join(5)


class Radio(Tidy, Turns):
    """A tool of one radio. runs(rows, values) starts it for the item or the interface the command names."""
    waits, pace, names, wide = False, 1, {}, ()

    def __init__(self, values, name):
        self.name = name
        super().__init__(values)

    def start(self, values):
        return {"interface": self.name}

    def found(self, alive):
        # Some of the tools change their table in place. A single reading listens for a second.
        seen, due, once = None, None, truth(self.values, "once")
        for task in self.updates(alive):
            now, mark = time.monotonic(), (id(task.rows), task.count)
            if due is None:
                due = now + (1 if once else 0)
            if task.rows and mark != seen and (now >= due or task.done):
                seen, due = mark, now + self.pace
                yield self.lined(self.listed(dict(task.rows)))
                if once:
                    return
            if once and now >= due + 1:
                return

    def listed(self, rows):
        return [told(row, self.names) for row in rows.values()]

    def text(self, rows, columns):
        if "proplist" not in self.values and self.wide:
            columns = [name for name in columns if name in self.wide]
        return table(rows, columns, self.numbered, getattr(self, "flags", ()))

    def rows(self, alive):
        # A client reads the flags too.
        wanted = {*columns_of(self.values, self.columns), ".section", *(name for _, name in getattr(self, "flags", ()))}
        for found in self.found(alive):
            for row in found:
                yield {key: value for key, value in row.items() if key in wanted}


def by_item(tool, key="number"):
    return lambda values, rows: tool(values, one(rows, key))


def by_name(tool):
    return lambda values, rows: tool(values, named(values))


# ---- networks around a radio ----
class Scan(Radio):
    names = {key: key for key in ("address", "ssid", "channel", "security", "signal", "sta-count")}
    columns = ("address", "ssid", "channel", "security", "signal", "sta-count", "nf")
    flags = (("A", "active"),)

    def start(self, values):
        self.only, self.rounds = ranged(values, "frequency"), int(whole(values, "rounds", 0, 4294967295) or 0)
        self.file = values.get("save-file")
        return super().start(values)

    def work(self, task):
        import openros_wireless_status as status
        import openros_wifi_monitor as radio
        output = radio.create(self.file, b"") if self.file else None
        rounds, seen = 0, {}
        try:
            while not task.stopped.is_set():
                found = {}
                for rows in status.survey(self.name, task.stopped.is_set):
                    for row in rows:
                        if self.only is None or any(low <= int(row.get("frequency") or 0) <= high for low, high in self.only):
                            found[row["address"]] = seen[row["address"]] = {**row, "active": True}
                    task.rows = {address: {**row, "active": address in found} for address, row in seen.items()}
                rounds += 1
                if rounds == self.rounds or task.wait(1):
                    break
        finally:
            if output:
                with output:
                    for row in seen.values():
                        output.write((",".join((row["address"], "'" + str(row.get("ssid") or "").replace("'", "") + "'", str(row.get("channel") or ""),
                                                str(row.get("signal") or ""))) + "\n").encode())

    def listed(self, rows):
        return [{**told(row, self.names), **({"active": "true"} if row.get("active") else {})} for row in rows.values()]


class OldScan(Scan):
    """The same with the names of the older package."""
    names = {"address": "address", "ssid": "ssid", "channel": "channel", "sig": "signal", "nf": "noise-floor", "snr": "signal-to-noise",
             "radio-name": "radio-name"}
    columns = ("address", "ssid", "channel", "sig", "nf", "snr", "radio-name", "routeros-version")
    flags = (("A", "active"), ("P", "privacy"))

    def start(self, values):
        for key in ("background", "passive"):
            if truth(values, key):
                raise failed(f"the driver of the radio decides how it scans, so {key} cannot be chosen")
        return super().start(values)

    def listed(self, rows):
        return [{**item, **({"privacy": "true"} if row.get("security") else {})} for item, row in zip(super().listed(rows), rows.values())]


class Usage(Radio):
    """How busy each frequency is, as far as the driver of the radio counts it."""
    names = {"channel": "frequency", "networks": "networks", "load": "load", "nf": "nf", "max-signal": "max-signal", "min-signal": "min-signal"}
    columns = ("channel", "networks", "load", "nf", "max-signal", "min-signal")
    flags = (("P", "primary"),)

    def start(self, values):
        self.only, self.rounds = ranged(values, "frequency"), int(whole(values, "rounds", 0, 4294967295) or 0)
        if values.get("save-file"):
            raise failed("the usage of frequencies cannot go to a file. Use as-value")
        return super().start(values)

    def work(self, task):
        rounds = 0
        while not task.stopped.is_set():
            found = window.observed(BASE + "/freq-usage", self.name)
            task.rows = {row["frequency"]: row for row in found
                         if self.only is None or any(low <= int(row["frequency"]) <= high for low, high in self.only)}
            rounds += 1
            if rounds == self.rounds or task.wait(1):
                return

    def listed(self, rows):
        return [{**told(row, self.names), **({"primary": "true"} if row.get("in-use") and "primary" in dict(map(reversed, self.flags)) else {})}
                for row in rows.values()]


class OldUsage(Usage):
    names, columns, flags = {"freq": "frequency", "use": "load", "nf": "nf"}, ("freq", "use", "nf"), ()

    def listed(self, rows):
        return [{**item, **({"use": item["use"].rstrip("%") + "%"} if "use" in item else {}), **({"freq": item["freq"] + "MHz"})}
                for item in super().listed(rows)]


# ---- frames ----
class Frames(Radio):
    """The frames a radio hears, each in a line of its own."""
    names = {"wlan.addr1": "addr1", "wlan.addr2": "addr2", "wlan.addr3": "addr3", "size": "size", "type": "kind", "ssid": "ssid"}
    columns = ("num", "wlan.addr1", "wlan.addr2", "wlan.addr3", "size", "type", "ssid", "raw")

    def start(self, values):
        if values.get("show-frame", "no") != "no":
            raise failed("the contents of a frame go to a file or a program, with pcap-file or stream-address")
        return {**super().start(values), "stream-address": values.get("stream-address"), "stream-rate": whole(values, "stream-rate", 1, 4294967295),
                "file": values.get("pcap-file"), "file-limit": whole(values, "pcap-size-limit", 0, 4294967295), "filter": values.get("filter")}

    def work(self, task):
        window.sniffer(task)

    def found(self, alive):
        last = 0
        for task in self.updates(alive, .2):
            fresh = [{"num": str(number), **told(row, self.names)} for number, row in list(task.rows.items()) if number > last]
            if fresh:
                last = int(fresh[-1]["num"])
                yield self.lined(fresh)

    def show(self, put, alive):
        columns, every, first = columns_of(self.values, self.columns), [], True
        try:
            for rows in self.found(alive):
                every = (every + rows)[-2000:]
                if "as-value" not in self.values:
                    lines = table(rows, columns).split("\n")
                    put("\n".join(lines if first else lines[-len(rows):]) + "\n")
                    first = False
        except KeyboardInterrupt:
            pass
        return self.value(every) if "as-value" in self.values else None



class Flat(Radio):
    """What the frames in the air say about frequencies, networks and stations."""
    names = {"address": "address", "bss-address": "bss-address", "ssid": "ssid", "frequency": "frequency", "signal": "signal", "rate-mbps": "rate",
             "beacon-interval": "beacon-interval", "beacon-size": "beacon-size", "basic-rates-mbps": "basic-rates", "supported-rates-mbps": "supported-rates",
             "seen-frame-count": "seen", "country": "country", "erp-info": "erp", "rsn": "rsn", "rsn-akms": "akms", "rsn-capab": "rsn-capabilities",
             "pairwise-ciphers": "pairwise", "group-data-cipher": "group", "group-mgmt-cipher": "management", "sta-count": "sta-count",
             "bss-count": "bss-count", "first-beacon": "first", "bss-on-time": "clock"}
    columns = ("type", *names, "last-seen")
    wide = ("type", "address", "bss-address", "ssid", "frequency", "signal", "seen-frame-count", "sta-count", "bss-count", "last-seen")
    KINDS = {1: "frequency", 2: "bss", 4: "sta"}

    def start(self, values):
        words = {"frequency": "freq", "bsss": "bss", "stas": "sta"}
        asked = [word for word in values.get("filter-type", "").split(",") if word]
        if set(asked) - words.keys():
            raise EngineError("input does not match any value of filter-type")
        return {**super().start(values), "filter": ",".join(words[word] for word in asked) or None}

    def work(self, task):
        window.snoop(task)

    def listed(self, rows):
        return [{"type": self.KINDS[row["kind"]], **told(row, self.names), "last-seen": f"{row['last']:.1f}s"} for row in rows.values()]


class Snoop(Radio):
    """How much of the air each frequency, network and station uses."""
    COMMON = {"channel": "channel", "use-of-freq": "of-freq", "use-of-traffic": "of-traf", "bitrate": "bandwidth", "supported-rates": "rates",
              "basic-rates": "basic-rates"}
    KINDS = {11: ("freq", {"frequency-network-count": "networks", "frequency-station-count": "stations"}),
             12: ("net", {"address": "net-address", "network-ssid": "ssid", "network-station-count": "net-stations", "ssid-source": "ssid-source",
                          "network-capabilities": "capabilities", "beacon-seen": "beacon", "beacon-hides-ssid": "hides", "beacon-interval": "beacon-interval",
                          "beacon-rate": "beacon-rate", "beacon-strength": "beacon-signal", "last-beacon": "last-beacon", "active": "net-active"}),
             13: ("sta", {"address": "sta-address", "network-ssid": "ssid", "signal-strength": "signal", "seen-wep": "wep", "station-capabilities": "capabilities",
                          "assoc-id": "number", "last-seen": "last-seen", "active": "sta-active"})}
    columns = ("type", "address", "channel", "network-ssid", "signal-strength", "use-of-freq", "use-of-traffic", "bitrate", "frequency-network-count",
               "frequency-station-count", "network-station-count", "ssid-source", "network-capabilities", "beacon-seen", "beacon-hides-ssid",
               "beacon-interval", "beacon-rate", "beacon-strength", "last-beacon", "seen-wep", "station-capabilities", "assoc-id", "last-seen",
               "supported-rates", "basic-rates", "active")
    wide = ("type", "address", "channel", "network-ssid", "signal-strength", "use-of-freq", "use-of-traffic", "bitrate", "network-station-count")

    def work(self, task):
        task.page = {"_all": True}
        older.snoop(task)

    def listed(self, rows):
        found = []
        for row in rows.values():
            word, names = self.KINDS[row["kind"]]
            item = {"type": word, **told(row, {**self.COMMON, **names})}
            for key in ("use-of-freq", "use-of-traffic"):
                if key in item:
                    item[key] = f"{float(item[key]):.1f}%"
            found.append({key: {"True": "true"}.get(value, value) for key, value in item.items()})
        return found


class Capture(Tidy, Block):
    """Collect frames as the settings of the menu say."""
    names_ = {"processed-packets": "processed", "memory-size": "memory-size", "memory-saved-packets": "memory-saved",
              "memory-over-limit-packets": "memory-over", "file-size": "file-size", "file-saved-packets": "file-saved",
              "file-over-limit-packets": "file-over", "stream-dropped-packets": "dropped", "stream-sent-packets": "sent",
              "real-file-limit": "file-limit", "real-memory-limit": "memory-limit"}
    columns = tuple(names_)

    def __init__(self, values, name):
        self.name = name
        super().__init__(values)

    def start(self, values):
        for key in ("do", "file", "append"):
            if key in values:
                raise failed(f"{key} is not available here")
        return {"interface": self.name}

    def work(self, task):
        older.capture(task)

    def row(self, task):
        return {name: str(task.answer[key]) for name, key in self.names_.items()} if task.answer else None


class Align(Radio):
    names = {"address": "address", "ssid": "ssid", "rxq": "rx-quality", "avg-rxq": "avg-rx-quality", "last-rx": "last-rx", "txq": "tx-quality",
             "last-tx": "last-tx", "correct": "correct"}
    columns = tuple(names)

    def work(self, task):
        older.align(task)


# ---- the state of a radio ----
LETTERS = {"2ghz-g": "g", "2ghz-n": "n", "2ghz": "g", "5ghz-a": "a", "5ghz": "a", "5ghz-n": "n", "5ghz-ac": "ac",
           "2ghz-onlyg": "g", "2ghz-g/n": "n", "2ghz-onlyn": "n", "5ghz-onlyn": "n", "5ghz-n/ac": "ac", "5ghz-onlyac": "ac"}


def channel(row):
    """The channel an interface is on: its frequency, the kind of radio and where the rest of a wide one is."""
    found = re.match(r"\d+", str(row.get("current-channel") or ""))
    if not found:
        return None
    place = older.extension({**row, "frequency": row.get("frequency") or found[0]})
    return "/".join(filter(None, (found[0], LETTERS.get(row.get("band")), "" if place == "disabled" else place)))


def live(rows):
    known = {row["name"]: row for row in window.interface_rows()}
    # An interface that still waits for a value may have no name.
    return [(row, known.get(row.get("name"), {})) for row in chosen(rows)]


def state(values, rows):
    result = []
    for row, now in live(rows):
        station = now.get("mode-used") == "station"
        item = {".id": row[".id"], "state": now.get("status") or "unavailable"}
        if yes(now.get("running")):
            item.update({"channel": channel(now), "tx-power": (str(now.get("current-tx-power") or "").split(".")[0]) or None})
            item.update({"ap-address": now.get("ap-address")} if station else
                        {"registered-peers": now.get("peers", 0), "authorized-peers": now.get("authorized", 0)})
        result.append(item)
    return result


def old_state(values, rows):
    result = []
    for row, now in live(rows):
        station, runs = now.get("mode-used") == "station", yes(now.get("running"))
        word = ("connected-to-ess" if station else "running-ap") if runs else "disabled" if yes(row.get("disabled")) else "searching-for-network"
        item = {".id": row[".id"], "status": word}
        if runs:
            peers = [peer for peer in window.printed(older.STATIONS) if peer.get("interface") == row["name"]]
            item["channel"] = channel(now)
            if station and peers:
                item.update({"bssid": peers[0]["mac-address"], "signal-strength": older.number_in(peers[0], "signal"),
                             "tx-rate": older.rate_of(peers[0], "tx-rate"), "rx-rate": older.rate_of(peers[0], "rx-rate"),
                             "encryption": peers[0].get("encryption"), "authentication-type": peers[0].get("authentication-type")})
            elif not station:
                item.update({"registered-clients": now.get("peers", 0), "authenticated-clients": now.get("authorized", 0)})
        result.append(item)
    return result


# ---- countries ----
FLAGS = ((1, "no-ofdm"), (2, "indoor"), (4, "dfs"), (8, "passive"))


def rules(code):
    """[(low, high, width, dBm, flags)] of a country, in MHz, from the database of the kernel."""
    raw, spot = window.REGULATORY.read_bytes(), 8
    while raw[:4] == b"RGDB" and spot + 4 <= len(raw):
        found, at = struct.unpack_from(">2sH", raw, spot)
        if not at:
            break
        if found.decode("latin-1") == code:
            size, count = struct.unpack_from(">BB", raw, at * 4)
            result = []
            for place in struct.unpack_from(f">{count}H", raw, at * 4 + (size + 1 & ~1)):
                _, flags, power, low, high, width = struct.unpack_from(">BBHIII", raw, place * 4)
                result.append((low // 1000, high // 1000, width // 1000, power // 100, [word for bit, word in FLAGS if flags & bit]))
            return result
        spot += 4
    return []


def modes(low, width):
    if low < 3000:
        return ["b", "g", "gn20", *(["gn40"] if width >= 40 else [])]
    return ["a", "an20", *(["an40"] if width >= 40 else []), "ac20", *(f"ac{wide}" for wide in (40, 80, 160) if width >= wide)]


def ranges(code, whole_country=True):
    return [f"{low}-{high}/{','.join(modes(low, width)) if whole_country else width}({power}dBm)" + ("/" + ",".join(flags) if flags else "")
            for low, high, width, power, flags in rules(code) if low < 7200]


def country(values, small=False):
    if not values.get("country"):
        raise missing("country")
    wanted = values["country"].lower()
    code = next((code for code, name in window.countries().items() if name.lower() == wanted), None)
    if code is None:
        raise EngineError("input does not match any value of country")
    return code


def answer(facts):
    """A command that answers once: {name: value or list}. A script gets the values."""
    def run(values, rows):
        found = {key: value for key, value in facts(values, rows).items() if value not in (None, "", [])}
        if "as-value" in values:
            return {key: value if isinstance(value, str) else list(value) for key, value in found.items()}
        from openros_interfaces_monitor import listing
        return listing([found])
    return run


def registry(values, rows):
    row = rows[0] if rows else None
    if row is None:
        raise missing("number")
    return {"number": "0", "country": window.countries()[country(values)], "ranges": ranges(country(values), False)}


# ---- what a radio can do ----
def of_radio(name):
    return next((row for row in window.printed(BASE + "/radio") if row.get("interface") == name), None)


def allowed(row):
    """[(frequency, marks)] of the channels a radio may use now."""
    return [(int(entry.split("/")[0]), entry.split("/")[1:]) for entry in str(row.get("current-channels", "")).split(",") if entry]


def channels(values, rows, usable=False):
    for key in ("antenna-gain", "band", "channel-width", "country", "dfs-mode", "frequency-mode", "installation"):
        if values.get(key):
            raise failed(f"the kernel tells this for the present settings only, so {key} cannot be chosen")
    return [(mhz, marks) for mhz, marks in allowed(of_radio(named(values)) or {}) if not usable or "no-ir" not in marks]


def spans(found):
    """Frequencies in short: neighbours with the same step stand together."""
    parts = []
    for mhz in found:
        step = 5 if mhz < 3000 else 20
        if parts and mhz - parts[-1][1] == step:
            parts[-1][1] = mhz
        else:
            parts.append([mhz, mhz])
    return ",".join(str(low) if low == high else f"{low}-{high}" for low, high in parts)


def hardware(values, rows):
    row = of_radio(named(values)) or {}
    return capable(row)


def capable(row):
    found = sorted({"2ghz": "2.4GHz", "5ghz": "5GHz", "6ghz": "6GHz"}.get(band, band) for band in str(row.get("bands", "")).split(",") if band)
    return {"bands": found, "ranges": [part for part in spans([mhz for mhz, _ in allowed(row)]).split(",") if part], "hw-caps": str(row.get("hw-caps", "")).split(","),
            "tx-chains": str(row.get("available-tx-chains") or row.get("tx-chains") or ""), "rx-chains": str(row.get("available-rx-chains") or row.get("rx-chains") or ""),
            "max-interfaces": str(row.get("max-interfaces") or "")}


# ---- radios of CAPs ----
def of_cap(values):
    if not values.get("interface"):
        raise missing("interface")
    row = next((row for row in window.printed(CAPS + "/interface") if row.get("name", row.get("radio-name")) == values["interface"]), None)
    if row is None:
        raise EngineError("input does not match any value of interface")
    return next((radio for radio in window.printed(CAPS + "/radio") if radio.get("radio-mac") == row.get("radio-mac")), row)


def of_radio_refused(text):
    def run(values, rows):
        of_cap(values)
        raise failed(text)
    return run


class CapScan(Radio):
    """What the CAPs report. Their radios stay on the channel they serve."""
    names, columns, flags = OldScan.names, OldScan.columns, OldScan.flags

    def work(self, task):
        while not task.stopped.is_set():
            task.rows = {row["address"]: {**row, "active": True} for row in window.printed(CAPS + "/caps-scanner") if row.get("address")}
            if task.wait(1):
                return

    listed = Scan.listed


def cap_scan(values, rows):
    of_cap(values)
    return CapScan(values, values["interface"])


# ---- changes ----
def each(work):
    def run(values, rows):
        for row in chosen(rows):
            act(work, values, row)
    return run


def provision(menu):
    return each(lambda values, row: management().change(menu, "provision", {".id": row["_key"]}))


def said(function):
    """A button of a window that says why it does nothing."""
    def run(values, row):
        try:
            function(None, None, row)
        except ValueError as error:
            raise failed(str(error)) from None
    return each(run)


def factory(values, row):
    """The address of a radio is the one from its factory already. A further network gets one from its master again."""
    if row.get("master-interface", "none") not in ("none", ""):
        raise failed("give a further network its address with set mac-address")


def restore(values, row):
    """Take back every setting of a radio."""
    import openros_wifi as wifi
    own = next((entry for entry in wifi.stored(BASE) if entry["name"] == row["name"]), None)
    if own is None:
        return
    if own.get("master"):
        raise failed("a further network has no factory settings. Remove it")
    keep = {".id", "name", "mac-address", "configuration", "disabled", "has-passphrase", "secrets"}
    cleared = {key: "" for key in own if key not in keep} | ({"passphrase": ""} if own.get("has-passphrase") else {})
    ident = own[".id"]
    if not own["disabled"]:
        wifi.change(BASE, "disable", {".id": ident})
    wifi.change(BASE, "set", {".id": ident, **cleared, "configuration": ""})


def roam(values, rows):
    """Send a station to another access point of its network."""
    import openros_wifi as wifi
    name, address = one(rows), str(values.get("addr", "")).lower().replace("-", ":")
    if not wifi.MAC.fullmatch(address):
        raise missing("addr") if not address else EngineError("invalid value for argument addr")
    row = next((row for row in window.interface_rows() if row["name"] == name), {})
    if row.get("mode-used") != "station" or not yes(row.get("running")):
        raise failed("the interface is not a connected station")
    try:
        reply = wifi.ports._control(wifi.ports.RUN / row[".id"][1:], name, "ROAM " + address)
    except OSError:
        raise failed("the station did not answer") from None
    if reply != ["OK"]:
        raise failed("the station has not heard this access point. Scan first")


def forgotten(values, row):
    management().change(older.STATIONS, "reset-counters", {".id": row["_key"]})


def save(values, rows):
    if not values.get("file-name"):
        raise missing("file-name")
    older.write(values["file-name"])


PAIRING = "OpenROS does not pair stations at the push of a button. Give them the passphrase"
SPECTRUM = "the driver of this radio gives no spectral samples"
TABLE = ("as-value", "duration", "freeze-frame-interval", "proplist", "without-paging")
ITEM = ("number", "duration")
CHANNELS = ("antenna-gain", "as-value", "band", "channel-width", "country", "dfs-mode", "frequency-mode", "installation", "interface")


def never(text, key="number"):
    """A command this router has no function for. It still tells an item that is missing."""
    def run(values, rows):
        if rows is None:
            raise missing(key)
        raise failed(text)
    return run


def silent(facts):
    """The monitor of an item without its hardware."""
    return monitor(lambda values, rows: [{".id": row[".id"], **facts} for row in chosen(rows)])


WITH_INTERFACE = ("interface",)
COMMANDS = {
    BASE: {
        "monitor": monitor(state), "scan": (by_item(Scan), ITEM), "frequency-scan": (by_item(Usage), ITEM), "sniffer": (by_item(Frames), ITEM),
        "flat-snoop": (by_item(Flat), ITEM), "roam": (roam, ("number", "addr")), "liberate": (said(window.liberate), ("numbers",)),
        "reset-mac-address": (each(factory), ("numbers",)), "wps-push-button": (never(PAIRING, "numbers"), ("numbers",)),
        "wps-client": (never(PAIRING), ITEM), "devel": (never("this is for the makers of drivers"), ITEM),
        "spectral-scan": (never(SPECTRUM), ITEM), "spectral-history": (never(SPECTRUM), ITEM)},
    BASE + "/radio": {"provision": (provision(BASE + "/radio"), ("numbers",)), "reg-info": (answer(registry), ("number", "country"))},
    BASE + "/capsman/remote-cap": {"provision": (provision(BASE + "/capsman/remote-cap"), ("numbers",)),
                                   "set-identity": (said(window.rename_cap), ("numbers", "name")), "upgrade": (said(window.upgrade_cap), ("numbers",))},
    CAPS + "/remote-cap": {"provision": (provision(BASE + "/capsman/remote-cap"), ("numbers",)),
                           "set-identity": (said(window.rename_cap), ("numbers", "identity")), "upgrade": (said(window.upgrade_cap), ("numbers",))},
    CAPS + "/radio": {"provision": (provision(CAPS + "/radio"), ("numbers",)),
                      "hw-info": (answer(lambda values, rows: capable(chosen_radio(rows))), ("number",))},
    CAPS + "/interface": {
        "scan": (cap_scan, WITH_INTERFACE), "hw-info": (answer(lambda values, rows: capable(of_cap(values))), WITH_INTERFACE),
        "possible-channels": (of_radio_refused("a CAP of OpenROS reports the bands of its radio and not the channels"), WITH_INTERFACE),
        "reselect-channel": (of_radio_refused("OpenROS access points stay on the channel their configuration names"), WITH_INTERFACE)},
    OLD: {
        "monitor": monitor(old_state), "scan": (by_item(OldScan), ITEM), "frequency-monitor": (by_item(OldUsage), ITEM),
        "reset-configuration": (each(restore), ("numbers",)), "reset-mac-address": (each(factory), ("numbers",)),
        "setup-repeater": (never("add the network to the connect list, then turn on its access point under /interface wifi"), ITEM),
        "wps-client": (never(PAIRING), ITEM), "wps-push-button": (never(PAIRING, "numbers"), ("numbers",)),
        "spectral-scan": (never(SPECTRUM), ITEM), "spectral-history": (never(SPECTRUM), ITEM)},
    OLD + "/align": {"monitor": (by_name(Align), WITH_INTERFACE, (*TABLE, "interface", "once")),
                     "test-audio": (refuses("this router has no beeper for the radio tools"), ("test-value",), ("as-value", "test-value"))},
    OLD + "/info": {
        "country-info": (answer(lambda values, rows: {"ranges": ranges(country(values))}), ("country",), ("as-value", "country")),
        "country-list": (answer(lambda values, rows: {"countries": [row["name"] for row in older.old_countries()]}), (), ("as-value",)),
        "hw-info": (answer(hardware), WITH_INTERFACE, ("as-value", "interface")),
        "allowed-channels": (answer(lambda values, rows: {"channels": [
            "/".join([str(mhz), *("passive" if mark == "no-ir" else mark for mark in marks)]) for mhz, marks in channels(values, rows)]}), WITH_INTERFACE, CHANNELS),
        "default-scan-list": (answer(lambda values, rows: {"scan-list": spans([mhz for mhz, _ in channels(values, rows)])}), WITH_INTERFACE, CHANNELS),
        "scan-list": (answer(lambda values, rows: {"scan-list": spans([mhz for mhz, _ in channels(values, rows)])}), WITH_INTERFACE, CHANNELS)},
    OLD + "/nstreme-dual": {"monitor": silent({"connected": False}), "reset-counters": (each(lambda values, row: None), ("numbers",))},
    OLD + "/wds": {"monitor": silent({"active": False})},
    OLD + "/registration-table": {"reset-counters": (each(forgotten), ("numbers",))},
    OLD + "/sniffer": {"sniff": (by_name(Capture), WITH_INTERFACE, (*BLOCK, "append", "do", "file", "interface")),
                       "save": (save, ("file-name",), ("file-name",))},
    OLD + "/snooper": {"snoop": (by_name(Snoop), WITH_INTERFACE, ("append", "duration", "file", "freeze-frame-interval", "interface", "interval", "once")),
                       "flat-snoop": (by_name(Snoop), WITH_INTERFACE, (*TABLE, "interface"))},
}


def chosen_radio(rows):
    row = (rows or [None])[0]
    if row is None:
        raise missing("number")
    return next((radio for radio in window.printed(CAPS + "/radio") if radio.get(".id") == row["_key"]), row)
