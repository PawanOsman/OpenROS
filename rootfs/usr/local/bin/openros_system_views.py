# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""What the System menus show beyond the values of their backends: for the windows, the console and the API alike."""
import os
import re


def management():
    """Read when a menu needs it: the windows of the menus import this file."""
    import openros_management
    return openros_management


def rows(path):
    return management().rows_for(path)


def direction(value, scale):
    """Chrony writes "2.5 ppm slow". What has to be added to the local clock is positive."""
    words = value.split()
    return f"{float(words[0]) * scale * (-1 if 'fast' in words else 1):.6f}" if words else None


def ntp_state(row):
    if row["status"] == "synchronized":
        return "synchronized"
    server = rows("system/ntp/server")[0]
    if server["use-local-clock"] and server["status"] == "running":
        return "using local clock"
    return "stopped" if row["status"] in ("disabled", "stopped") else "waiting"


def screen_lines(row):
    """The lines of the first screen, when the client has a name for that many."""
    try:
        with open("/dev/tty1", "rb", buffering=0) as screen:
            lines = str(os.get_terminal_size(screen.fileno()).lines)
    except OSError:
        return ""
    return lines if lines in ("50", "40", "25") else ""


def regulatory():
    """What the kernel's radio rules say, in place of the statement for the original's hardware."""
    found = rows("system/regulatory")
    lines = [] if any(radio["radio"] != "global" for radio in found) else ["This router has no radio.", ""]
    for radio in found:
        lines += [f"{radio['radio']}: country {radio['country'] or 'not set'}, DFS region {radio['dfs'] or 'none'}",
                  *re.split(r"\s+(?=\([0-9]+ - )", str(radio.get("rules") or "").strip())]
    return [{"text": "\r\n".join(lines)}]


def wireguard_side(attrs, row):
    """Remote access runs inside a WireGuard tunnel. Its interface and peer follow from the local address."""
    if row is not None and "local-address" not in attrs:
        return attrs
    local = attrs.get("local-address")
    if not local:
        raise ValueError("Give the local address of a WireGuard interface")
    port = next((item["interface"] for item in rows("ip/address") if item["address"].split("/")[0] == local), None)
    peers = [peer for peer in rows("interface/wireguard/peers") if peer["interface"] == port]
    single = [peer for peer in peers if peer["allowed-address"].endswith("/32")]
    if len(single) != 1:
        raise ValueError("The address must belong to a WireGuard interface with one peer that has one allowed /32 address")
    peer = single[0]
    return {**attrs, "interface": port, "peer-public-key": peer["public-key"],
            "allowed-addresses": peer["allowed-address"]}


def manager_address(row):
    return row.get("address", "") + ("" if row["port"] == 443 else f":{row['port']}")


def manager_place(value, attrs):
    attrs["address"], _, port = value.partition(":")
    attrs["port"] = port or "443"


def led(attrs, row):
    """The words for the entry of one LED."""
    if attrs.get("leds", row["leds"]) != row["leds"]:
        raise ValueError("Each LED of the router has one entry. Change the entry of the other LED")
    attrs = {key: value for key, value in attrs.items() if key != "leds"}
    if attrs.get("type", "").startswith("interface-") and "interface" not in attrs:
        attrs["interface"] = row["interface"]
    if "interface" in attrs and "type" not in attrs:
        attrs["type"] = row["type"]
    return attrs
