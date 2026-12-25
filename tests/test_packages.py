# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Package listing from the command line. No system commands or system files."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_packages as packages


class PackageCommand(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for name in ("INDEX", "STATE", "ACTIVE", "LOCK", "CHECKS"):
            self.enterContext(patch.object(packages, name, root / name.lower()))

    def test_print_lists_every_package(self):
        # `system package print` once failed for every caller: a local in the
        # verify branch had the same name as the function that print calls.
        listed = packages.command(["print"])
        self.assertEqual([r["name"] for r in listed], list(packages.MODULES))
        self.assertEqual(listed[0]["status"], "degraded")  # No index in this root, so nothing is installed.
        self.assertEqual(packages.command(["print", "count-only"]), len(packages.MODULES))
        self.assertEqual(packages.command([]), listed)

    def test_print_selects_one_package(self):
        chosen = packages.command(["print", "where", "name=openros"])
        self.assertEqual([r["name"] for r in chosen], ["openros"])
        self.assertTrue(chosen[0]["required"])

    def test_verify_needs_a_manifest(self):
        with self.assertRaisesRegex(ValueError, "no file integrity manifest"):
            packages.command(["verify"])
        # The refusal must leave the listing usable in the same process.
        self.assertEqual(len(packages.command(["print"])), len(packages.MODULES))


if __name__ == "__main__":
    unittest.main()
