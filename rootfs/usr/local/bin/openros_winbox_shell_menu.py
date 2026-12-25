# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The WinBox menu: icon, place and conditions of every entry.

Windows come from many modules. What the client needs to list them the way RouterOS lists them is kept here, so
a window module describes nothing but its window. The client itself tests the conditions against the login reply."""

# Entry of the top level: icon and place. An entry without a place comes after those with one.
ENTRIES = {
    "Quick Set": (19, 10), "WiFi": (42, 97), "User Manager": (38, 98), "Interfaces": (5, 99), "WireGuard": (39, 100),
    "Bridge": (1, 101), "PPP": (17, 101), "Mesh": (13, 102), "OpenFlow": (45, 110), "Queues": (18, 130),
    "Dot1X": (43, None), "Files": (2, None), "LCD": (30, None), "Log": (8, None), "New Terminal": (16, None),
    "RADIUS": (20, None), "TR069": (25, None), "App": (14, 999), "Container": (14, 999), "Partition": (33, 999),
    "Make Supout.rif": (11, 1000),
}
GROUPS = {
    "Wireless": (29, 98), "Switch": (24, 101), "IP": (6, 110), "IPv6": (7, 110), "MPLS": (15, 110), "Routing": (22, 111),
    "System": (25, 120), "IoT": (44, None), "Tools": (26, None), "Dude": (34, 998),
}
# Window captions that differ from the menu entry.
TITLES = {
    ("", "New Terminal"): "Terminal", ("IPv6", "ND"): "Neighbor Discovery", ("IPv6", "Firewall"): "IPv6 Firewall",
    ("IPv6", "Pool"): "IPv6 Pool",
}
# Entries that open from another window or by a client's own button, never from the menu.
UNLISTED = {
    ("", "About"): None, ("", "BTRFS"): None, ("", "LTE eSIM"): None, ("", "Port Mapping"): {"title": "Quick Set"},
    ("Tools", "Traffic Generator Stats"): {"title": "Traffic Generator", "group": "Tools"},
    ("Dude", "Files"): None, ("Dude", "Versions"): None,
}


def feature(*bits):
    """True when the router has one of these numbered features, see capabilities() of the session module."""
    tests = [{"type": "syscap", "value": bit} for bit in bits]
    return tests[0] if len(tests) == 1 else {"type": "or", "pred": tests}


PC = {"type": "board", "re": 0, "value": "x86"}
NOT_PC = {"type": "not", "pred": PC}
# Numbers of the features the menu depends on.
CLOUD_PEER, SWITCH_CHIP, LCD, SWITCH_CRS, SWITCH_OLD, SWITCH_L3, SWOS, PTP, APPS = 18, 34, 37, 42, 52, 53, 54, 57, 112
CONDITIONS = {
    ("", "App"): feature(APPS), ("", "LCD"): feature(LCD), ("", "Partition"): NOT_PC,
    ("IP", "Cloud"): NOT_PC, ("System", "RouterBOARD"): NOT_PC, ("System", "SwOS"): feature(SWOS),
    ("System", "PTP"): feature(PTP), ("System", "CMR Client"): feature(CLOUD_PEER),
    ("System", "Figman"): feature(CLOUD_PEER), ("Tools", "Apptraffic"): feature(CLOUD_PEER),
    ("Switch", "Settings"): feature(SWITCH_CHIP, SWITCH_CRS), ("Switch", "Ports"): feature(SWITCH_CHIP, SWITCH_CRS),
    ("Switch", "VLAN"): feature(SWITCH_OLD, SWITCH_CRS), ("Switch", "Host"): feature(SWITCH_OLD),
    ("Switch", "Rule"): feature(SWITCH_CHIP), ("Switch", "Port Isolation"): feature(SWITCH_CHIP),
    ("Switch", "L3HW"): feature(SWITCH_L3), ("Switch", "QoS"): feature(SWITCH_L3, SWITCH_CRS),
    ("Switch", "FDBs"): feature(SWITCH_CRS), ("Switch", "ACL"): feature(SWITCH_CRS),
}
LAST = 500  # The place the client gives an entry that names none.


def arrange(windows):
    """The windows as the client gets them: each with its icon, place and condition, in the order of the menu."""
    result = []
    for window in windows:
        window = dict(window)
        group, name = window.get("group", ""), window["name"]
        icon, place = GROUPS.get(group, (None, None)) if group else ENTRIES.get(name, (None, None))
        for key in ("icon", "groupIcon", "prio"):
            window.pop(key, None)
        if icon is not None:
            window["groupIcon" if group else "icon"] = icon
        if place is not None:
            window["prio"] = place
        if window.get("title", name) == name:
            window["title"] = TITLES.get((group, name), name)
        if (group, name) in UNLISTED:
            window["nonpublic"] = 1
            if UNLISTED[group, name]:
                window["owner"] = UNLISTED[group, name]
        if (group, name) in CONDITIONS:
            window.setdefault("pred", CONDITIONS[group, name])
        if group == "" and name == "Quick Set":
            window["selector"] = 1
        # A window without a name has no entry. Its tabs extend the tabs of another window.
        if window.pop("_unnamed", None):
            del window["name"]
        result.append(window)
    return sorted(result, key=lambda window: (window.get("prio", LAST), window.get("group", ""),
                                              window.get("name", window["title"]).lower()))
