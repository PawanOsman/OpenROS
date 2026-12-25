# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Live stores of the command engine for /ip/proxy and the lists below it. The backend, openros_webproxy.py, has every
property under the name the reference uses. openros_engine_services.py imports this module."""
from openros_engine_menus import management
from openros_engine_services import MENUS, ONCE, Own, later
from openros_engine_system import span

RESETS = ("reset-counters", "reset-counters-all")
KIB = ("cache-used", "received-from-servers", "sent-to-clients", "hits-sent-to-clients", "total-ram-used")


def facts(_values, _rows):
    from openros_webproxy import monitor
    found = monitor()
    if "uptime" in found:
        return [{**found, "uptime": span(found["uptime"])}]
    # A proxy that is off has no cache to speak of.
    return [{key: value for key, value in found.items() if key not in ("cache-used", "hits")}]


def monitored():
    from openros_interfaces_monitor import monitor
    return monitor(facts, show=dict.fromkeys(KIB, "{}KiB".format), unnamed="once")


def command(name, verb):
    def run(_values, _rows):
        management().change(name, verb, {})
    return run, ()


def sized(row):
    size = str(row["max-cache-size"])
    return {"max-cache-size": size + "KiB" if size.isdigit() else size}


def sized_write(attrs, _verb):
    if "max-cache-size" in attrs:
        attrs["max-cache-size"] = attrs["max-cache-size"].removesuffix("KiB")
    return attrs


class Settings(Own):
    def rows(self):
        from openros_webproxy import warning
        rows, note = super().rows(), warning()
        if note:
            rows[0][".about"] = note
        return rows


class Links(Own):
    """The connections of the proxy, each with the address of its other end."""

    def rows(self):
        rows = super().rows()
        for row in rows:
            far = row.pop("dst-address", None)
            if far and row.get("server") == "true":
                row["src-address"] = far
        return rows


MENUS.update({
    "ip/proxy/connections": Links,
    "ip/proxy": lambda name: Settings(name, read=sized, write=sized_write, commands={
        "monitor": (later(monitored), ONCE), "clear-cache": command(name, "clear-cache"), "reset-html": command(name, "reset-html")}),
    **dict.fromkeys(("ip/proxy/access", "ip/proxy/direct", "ip/proxy/cache"), lambda name: Own(name, actions=RESETS)),
    **dict.fromkeys(("ip/proxy/cache-contents", "ip/proxy/inserts", "ip/proxy/lookups",
                     "ip/proxy/refreshes"), Own),
})
