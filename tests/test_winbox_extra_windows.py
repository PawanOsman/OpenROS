# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Container, App, Dude, IoT, board and switch windows: where their tables live, and the rules of a switch."""
import sys
import unittest
from pathlib import Path
from unittest import mock

BIN = Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"
sys.path.insert(0, str(BIN))
import openros_apps as apps  # noqa: E402
import openros_sections as sections  # noqa: E402
import openros_switch_chip as chip  # noqa: E402
import openros_winbox_extra_switch as switch  # noqa: E402
import openros_winbox_extra_windows as extra  # noqa: E402
import openros_winbox_forms as forms  # noqa: E402


def place(window):
    return window.get("group", ""), window["name"]


class Menus(unittest.TestCase):
    def test_a_window_only_names_menus_of_its_own(self):
        """A menu leads to one data path. A tab that names the menu of another window takes that window's table over."""
        registry = sections.registry()
        ours = {id(window) for window in extra.WINDOWS}
        others = {page["_menu"]: place(window) for window in forms.windows() if id(window) not in ours
                  for page in window["c"] if page.get("_menu")}
        seen = {}
        for window in extra.WINDOWS:
            for page in window["c"]:
                menu = page.get("_menu")
                if not menu:
                    continue
                with self.subTest(window=place(window), tab=page["title"], menu=menu):
                    self.assertNotIn(menu, others)
                    self.assertEqual(seen.setdefault(menu, place(window)), place(window))
                    if menu in registry:
                        entry = registry[menu]
                        self.assertEqual((entry.get("group") or "", entry["menu"]), place(window))


class Values(unittest.TestCase):
    def test_an_approved_image_without_an_app_is_offered_once(self):
        def image(mark, tag, approved=True):
            return {"name": mark * 64, "tag": tag, "approved": approved}
        images = [image("a", "localhost/web/proxy:2"), image("b", "localhost/web/proxy:1"), image("c", "docker.io/x/other:1", False),
                  image("d", "localhost/used:1"), image("e", "localhost/taken:9"), image("f", ""), image("0", "localhost:5000/my.app@sha256")]
        rows = [{"name": "one", "image": "d" * 64}, {"name": "Taken", "image": "9" * 64}]
        self.assertEqual([(row["name"], row["image"][0]) for row in apps._offers(rows, images)], [("proxy", "a"), ("my-app", "0")])

    def test_ports_without_pause_settings_name_the_built_in_entry(self):
        rule = {".id": "*5", "interface": "eth1", "name": "storage", "disabled": False}
        ports = [{"port": "eth1"}, {"port": "eth2"}]
        with mock.patch.object(sections, "read", lambda path: [rule] if path == switch.rules.PFC else ports):
            self.assertEqual([row["pfc"] for row in switch._counters()], ["storage", "disabled"])
            builtin = switch._pauses()[0]
        for verb in ("set", "remove", "disable"):
            with self.subTest(verb), self.assertRaises(ValueError):
                switch._pause(verb, {}, builtin)


class Switch(unittest.TestCase):
    RULE = {".id": "*1", "switch": "bridge1", "ports": "eth1", "action": "drop", "disabled": False}

    def expression(self, **fields):
        return chip._expr({**self.RULE, **fields})

    def test_a_rule_matches_what_its_fields_say(self):
        self.assertIn("ether saddr & ff:00:00:00:00:00 == 02:00:00:00:00:00",
                      self.expression(**{"src-mac-address": "02:00:00:00:00:00/ff:00:00:00:00:00"}))
        self.assertIn("tcp dport 80-90", self.expression(protocol="tcp", **{"dst-port": "80-90"}))
        self.assertIn("ip saddr 10.0.0.0/8 ip dscp 46", self.expression(dscp=46, **{"src-address": "10.0.0.0/8"}))
        self.assertIn("vlan id 5 vlan pcp 3", self.expression(**{"vlan-id": 5, "vlan-priority": 3}))
        for fields in ({"dscp": 46}, {"dst-port": "80"}, {"protocol": "tcp", "dst-port": "90-80"}, {"vlan-id": 5, "protocol": "tcp"},
                       {"protocol": "tcp; drop"}, {"src-mac-address": "02:00:00:00:00:00/x"}, {"protocol": "tcp", "dst-port": "80 accept"}):
            with self.subTest(fields), self.assertRaises(ValueError):
                self.expression(**fields)

    def test_rates_are_never_rounded_to_nothing(self):
        self.assertEqual([switch._kib(rate) for rate in ("1", "8192", "8193", "10M")], ["1", "1", "2", "1221"])

    def test_a_translation_pushes_only_a_new_service_tag(self):
        saved = []
        with mock.patch.object(switch, "change", lambda path, verb, attrs, row=None: saved.append(attrs)), \
                mock.patch.object(switch, "_next_order", lambda path: "100"):
            save = switch._translate(switch.rules.IN)
            save("add", {"customer-vid": "5", "new-service-vid": "9"}, None)
            save("add", {"customer-vid": "5", "service-vid": "7", "new-service-vid": "customer-vid"}, None)
            with self.assertRaises(ValueError):
                save("add", {"service-vid": "7", "new-service-vid": "customer-vid"}, None)
        self.assertEqual([(attrs["action"], attrs["new-service-vid"]) for attrs in saved], [("push", "9"), ("replace", "5")])


if __name__ == "__main__":
    unittest.main()
