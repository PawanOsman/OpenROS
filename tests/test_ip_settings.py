# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The switches of /ip settings that the kernel keeps for each interface."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
sys.dont_write_bytecode = True
import openros_runtime as runtime
import openros_vrrp as vrrp

KERNEL = {"send_redirects": "1", "accept_redirects": "1", "secure_redirects": "1", "accept_source_route": "1", "rp_filter": "0"}
MENU = "ip/settings"


class PerInterface(unittest.TestCase):
    def setUp(self):
        self.proc = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.conf = self.proc / "ipv4/conf"
        for name in ("all", "default", "lo", "ether1", "br1"):
            self.interface(name, KERNEL)
        (self.proc / "ipv4/ip_forward").write_text("1\n")
        (self.proc / "links").mkdir()
        for name, value in (("PROC", self.proc), ("CONF4", self.conf), ("LINKS4", self.proc / "links"), ("REDIRECTS", self.conf / "all/accept_redirects")):
            self.enterContext(patch.object(runtime, name, value))
        self.routers = []
        self.enterContext(patch.object(vrrp, "rows", lambda: self.routers))

    def interface(self, name, values):
        (self.conf / name).mkdir(parents=True)
        for knob, text in values.items():
            (self.conf / name / knob).write_text(text + "\n")

    def values(self, knob):
        return {folder.name: (folder / knob).read_text().strip() for folder in self.conf.iterdir()}

    def test_a_new_router_has_the_usual_values_on_every_interface(self):
        with patch.object(runtime.rules, "install"), patch.object(runtime.rules, "compiled"), patch.object(runtime.detect, "boot"):
            runtime.boot({})
        for key, text in runtime.USUAL4.items():
            with self.subTest(key=key):
                found = self.values(key.replace("-", "_"))
                self.assertEqual(found.pop("all"), "0" if key == "send-redirects" else text)
                self.assertEqual(set(found.values()), {text})

    def test_no_redirects_are_sent_although_an_interface_starts_with_them(self):
        runtime.apply(MENU, None, {"send-redirects": False}, {})
        self.assertEqual(set(self.values("send_redirects").values()), {"0"})

    def test_the_filter_does_not_depend_on_the_common_value(self):
        # The program for VRRP sets the common value to 0 when it starts, and nothing would be left of the filter.
        runtime.apply(MENU, None, {"rp-filter": "strict"}, {})
        self.assertEqual(self.values("rp_filter"), {"all": "0", "default": "1", "lo": "1", "ether1": "1", "br1": "1"})
        self.assertTrue(runtime.SYSCTLS[MENU]["rp-filter"].endswith("default/rp_filter"))

    def test_the_interface_of_a_virtual_router_stays_apart(self):
        self.interface("vr1", {**KERNEL, "send_redirects": "0"})
        (self.conf / "br1/send_redirects").write_text("0\n")
        self.routers = [{"name": "vr1", "interface": "br1", "address": ""}, {"name": "vr2", "interface": "ether1", "address": "192.0.2.1/24"}]
        runtime.apply(MENU, None, {"rp-filter": "strict", "send-redirects": True}, {})
        self.assertEqual((self.values("rp_filter")["vr1"], self.values("rp_filter")["br1"]), ("0", "1"))
        self.assertEqual({name: self.values("send_redirects")[name] for name in ("vr1", "br1", "ether1")}, {"vr1": "0", "br1": "0", "ether1": "1"})
        runtime.apply(MENU, None, {"send-redirects": False}, {})
        self.assertEqual(set(self.values("send_redirects").values()), {"0"})

    def test_what_the_kernel_turns_off_stays_off(self):
        for name, file, text in (("wg1", "uevent", "DEVTYPE=wireguard\nINTERFACE=wg1\n"), ("pimreg", "type", "779\n"), ("ether1", "type", "1\n")):
            (self.proc / "links" / name).mkdir()
            (self.proc / "links" / name / file).write_text(text)
        self.interface("wg1", {**KERNEL, "send_redirects": "0"})
        self.interface("pimreg", KERNEL)
        runtime.apply(MENU, None, {"rp-filter": "loose", "send-redirects": True}, {})
        self.assertEqual(self.values("rp_filter"), {"all": "0", "default": "2", "lo": "2", "ether1": "2", "br1": "2", "wg1": "2", "pimreg": "0"})
        self.assertEqual(self.values("send_redirects"), {"all": "0", "default": "1", "lo": "1", "ether1": "1", "br1": "1", "wg1": "0", "pimreg": "1"})

    def test_redirects_stay_refused_when_forwarding_is_switched(self):
        runtime.apply(MENU, None, {"accept-redirects": False}, {})
        settle = runtime.settle

        def kernel():
            # Without forwarding the kernel takes redirects when either value says so, and it turns the common one on.
            (self.conf / "all/accept_redirects").write_text("1\n")
            settle()
        with patch.object(runtime, "settle", kernel):
            runtime.apply(MENU, None, {"ip-forward": False}, {})
        self.assertEqual(set(self.values("accept_redirects").values()), {"0"})

    def test_a_failed_change_goes_back(self):
        before = {knob: self.values(knob) for knob in KERNEL}
        with self.assertRaises(ValueError):
            runtime.apply(MENU, None, {"ip-forward": False, "send-redirects": False, "rp-filter": "often"}, {})
        self.assertEqual({knob: self.values(knob) for knob in KERNEL}, before)
        self.assertEqual((self.proc / "ipv4/ip_forward").read_text(), "1\n")


if __name__ == "__main__":
    unittest.main()
