# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The file menu with disks mounted among the files of the router."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))

import openros_files as files  # noqa: E402


@unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "mounts a file system")
class Disks(unittest.TestCase):
    def setUp(self):
        self.top = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.disk = self.top / "disk1"
        self.disk.mkdir(mode=0o700)
        subprocess.run(["mount", "-t", "tmpfs", "-o", "size=16m,mode=755", "tmpfs", str(self.disk)], check=True)
        self.addCleanup(subprocess.run, ["umount", str(self.disk)], check=True)
        self.enterContext(patch.object(files, "_tell_proxy"))
        self.fd = os.open(self.top, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)

    def do(self, verb, **attrs):
        return files._files(self.fd, verb, {key.replace("_", "-"): value for key, value in attrs.items()})

    def names(self):
        return [row["name"] for row in files._listing(self.fd)]

    def foreign(self, name, size=1, mode=0o644):
        path = self.disk / name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(b"x" * size)
        path.chmod(mode)

    def test_files_that_something_else_put_on_a_disk_are_listed_and_stay_closed(self):
        self.foreign("photos/a.jpg", 3 * 1024 * 1024)
        self.assertEqual(self.names(), ["disk1", "disk1/photos", "disk1/photos/a.jpg"])
        self.assertEqual(files._listing(self.fd)[-1]["size"], 3 * 1024 * 1024)
        with self.assertRaises(ValueError):
            self.do("get", name="disk1/photos/a.jpg")
        self.do("remove", name="disk1/photos/a.jpg")
        self.assertEqual(self.names(), ["disk1", "disk1/photos"])

    def test_a_full_disk_leaves_the_files_of_the_router_alone(self):
        for number in range(files.MAX_FILES + 5):
            self.foreign(f"many/{number}")
        self.foreign("large", 5 * 1024 * 1024)
        self.do("add", name="notes.txt", contents="here")
        self.do("add", name="disk1/new/notes.txt", contents="there")
        self.assertIn("notes.txt", self.names())
        self.assertEqual((self.disk / "new/notes.txt").read_text(), "there")

    def test_the_router_itself_keeps_its_limit(self):
        with patch.object(files, "MAX_FILES", 2):
            self.do("add", name="one", contents="1")
            with self.assertRaisesRegex(ValueError, "file count"):
                self.do("add", name="two/three", contents="1")
            self.do("add", name="disk1/two", contents="1")

    def test_a_listing_ends_and_does_not_fail(self):
        for number in range(9):
            self.foreign(str(number))
        with patch.object(files, "MAX_LISTED", 5):
            self.assertEqual(len(self.names()), 5)

    def test_a_mounted_disk_is_neither_removed_nor_renamed(self):
        self.foreign("kept")
        for verb, more in (("remove", {}), ("set", {"new_name": "other"})):
            with self.assertRaisesRegex(ValueError, "mounted disk"):
                self.do(verb, name="disk1", **more)
        self.assertTrue((self.disk / "kept").exists())

    def test_a_file_moves_to_another_disk_by_a_copy(self):
        self.do("add", name="one", contents="1")
        with self.assertRaisesRegex(ValueError, "another disk"):
            self.do("set", name="one", new_name="disk1/one")
        self.do("copy", name="one", new_name="disk1/one")
        self.assertEqual((self.disk / "one").read_text(), "1")


if __name__ == "__main__":
    unittest.main()
