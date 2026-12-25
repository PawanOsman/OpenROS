# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Arrays, encrypted disks, disks of a server and exports: what is refused, and what is done with a disk that holds data."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import sandbox  # noqa: E402,F401
import openros_btrfs as btrfs  # noqa: E402
import openros_disk_types as types  # noqa: E402
import openros_engine as engine  # noqa: E402
import openros_engine_system as system  # noqa: E402
import openros_system_disks as disks  # noqa: E402

UUID = "00000001-00000002-00000003-00000004"
ARRAY = {".id": "*1", "slot": "raid1", "type": "raid", "raid-type": "1", "raid-device-count": 2, "raid-uuid": UUID}
EXAMINE = """/dev/vda:
          Magic : a92b4efc
     Array UUID : 00000001:00000002:00000003:00000004
     Raid Level : raid5
   Raid Devices : 3
     Chunk Size : 512K
    Device Role : Active device 2
"""


def entry(**values):
    return {**disks.DEFAULTS, ".id": "*2", "slot": "one", **values}


class Rules(unittest.TestCase):
    def test_values(self):
        types.check(ARRAY)
        types.check(entry(type="iscsi", **{"iscsi-address": "10.0.0.1", "iscsi-iqn": "iqn.2026-01.net.lab:one"}))
        for row in ({**ARRAY, "raid-device-count": 1}, {**ARRAY, "raid-type": "7"}, {**ARRAY, "raid-chunk-size": "3K"},
                    entry(**{"raid-role": "first"}), entry(type="iscsi", **{"iscsi-iqn": "iqn.wrong"}), entry(**{"iscsi-port": 70000}),
                    entry(type="nvme-tcp", **{"nvme-tcp-nqn": "nqn../../x"}), entry(type="smb", **{"smb-user": "a\nb"}),
                    entry(type="crypted", **{"encryption-key": "one\ntwo"}), entry(**{"iscsi-export": True, "nvme-tcp-export": True})):
            with self.subTest(row=row), self.assertRaises(ValueError):
                types.check(row)

    def test_the_place_in_an_array(self):
        self.assertEqual(types.role(ARRAY, set(), ""), "0")
        self.assertEqual(types.role(ARRAY, {"0"}, ""), "1")
        self.assertEqual(types.role(ARRAY, {"0", "1"}, ""), "spare")
        self.assertEqual(types.role(ARRAY, {"0", "1"}, "spare"), "spare")
        for taken, wanted in (({"0"}, "0"), (set(), "2"), (set(), "x")):
            with self.subTest(wanted=wanted), self.assertRaises(ValueError):
                types.role(ARRAY, taken, wanted)

    def test_what_a_disk_says_about_its_array(self):
        done = subprocess.CompletedProcess([], 0, EXAMINE.encode())
        with patch.object(disks, "probe", return_value={"TYPE": "linux_raid_member"}), patch.object(types.subprocess, "run", return_value=done):
            self.assertEqual(types.superblock("vda"), (UUID, "5", "3", "2", "512K"))
        with patch.object(disks, "probe", return_value={"TYPE": "ext4"}):
            self.assertIsNone(types.superblock("vda"))

    def test_an_array_takes_no_disk_with_content(self):
        disk = entry(slot="vda", device="x")
        with patch.object(types.os, "close"), patch.object(disks, "_exclusive", return_value=3):
            for known, blank, fine in ((None, True, True), (None, False, False), ((UUID,), False, True), (("another",), False, False)):
                with self.subTest(known=known, blank=blank), patch.object(disks, "blank", return_value=blank):
                    if fine:
                        types._takes(ARRAY, disk, "vda", known)
                    else:
                        with self.assertRaisesRegex(ValueError, "Wipe"):
                            types._takes(ARRAY, disk, "vda", known)

    def test_a_disk_that_cannot_be_read_is_not_blank(self):
        with patch.object(disks, "_device", lambda name: "/dev/" + name):
            for code, blank in ((2, True), (0, False), (8, False)):
                with patch.object(disks.subprocess, "run", return_value=subprocess.CompletedProcess([], code)):
                    self.assertEqual(disks.blank("vda"), blank)
            with patch.object(disks.subprocess, "run", side_effect=subprocess.TimeoutExpired("blkid", 10)):
                self.assertFalse(disks.blank("vda"))

    def test_the_reason_a_server_gives(self):
        row = entry(type="smb", **{"smb-address": "10.0.0.1", "smb-share": "s"})
        for output, reason in (("mount error(13): Permission denied", types.REFUSED), ("mount error(2): No such file or directory", "no share"),
                               ("mount error(111): could not connect to 10.0.0.1", "does not answer"), ("something else", "was not mounted")):
            failure = ValueError("The share was not mounted")
            failure.output = output
            with self.subTest(output=output), patch.object(types, "_share", side_effect=failure), self.assertRaisesRegex(ValueError, reason):
                types.share(row, "/x", ())


class Changes(unittest.TestCase):
    TABLE = [{".id": "*1", "slot": "raid1", "kind": "raid", "_place": "*1"}, {".id": "*5", "slot": "vda", "kind": "hardware", "_place": "pci-a"},
             {".id": "*6", "slot": "share", "kind": "smb", "_place": "*6"}]

    def linked(self, attrs, row, **more):
        with patch.object(disks, "_entries", lambda: [ARRAY, *more.get("others", ())]), patch.object(disks, "_names", dict), \
                patch.object(types, "device", lambda row: more.get("device", "")), patch.object(types, "members", lambda row, names: []):
            disks._linked(attrs, row, self.TABLE)
        return attrs

    def test_an_array_is_named_by_its_slot(self):
        self.assertEqual(self.linked({"raid-master": "raid1"}, entry()), {"raid-master": "*1", "raid-role": "0"})
        other = entry(**{".id": "*3", "raid-master": "*1", "raid-role": "0"})
        self.assertEqual(self.linked({"raid-master": "raid1"}, entry(), others=[other])["raid-role"], "1")
        self.assertEqual(self.linked({"raid-master": ""}, entry(**{"raid-master": "*1", "raid-role": "1"})),
                         {"raid-master": "", "raid-role": "", "raid-member-failed": False})
        # The usual values of a disk without an array say nothing.
        self.assertEqual(self.linked({"raid-role": "", "raid-member-failed": "no", "slot": "x"}, entry()), {"slot": "x"})

    def test_what_is_refused(self):
        member = entry(**{"raid-master": "*1", "raid-role": "0"})
        for attrs, row, more in (({"raid-master": "vda"}, entry(), {}), ({"raid-master": "raid1"}, entry(type="tmpfs"), {}),
                                 ({"raid-role": "1"}, member, {"device": "md0"}), ({"raid-type": "5"}, ARRAY, {"device": "md0"}),
                                 ({"crypted-backend": "share"}, entry(type="crypted"), {}), ({"crypted-backend": "nothing"}, entry(type="crypted"), {})):
            with self.subTest(attrs=attrs), self.assertRaises(ValueError):
                self.linked(attrs, row, **more)
        self.assertEqual(self.linked({"crypted-backend": "vda"}, entry(type="crypted")), {"crypted-backend": "pci-a"})

    def test_a_change_drops_no_more_than_it_has_to(self):
        ramdisk = entry(type="ramdisk", **{"ramdisk-size": "16M"})
        for before, after, released, dropped in (
                (ramdisk, {**ramdisk, "comment": "x"}, 0, 0), (ramdisk, {**ramdisk, "slot": "two"}, 1, 0),
                (ramdisk, {**ramdisk, "iscsi-export": True}, 1, 0), (ramdisk, {**ramdisk, "ramdisk-size": "32M"}, 0, 1)):
            with self.subTest(after=after), patch.object(disks, "_release") as release, patch.object(disks, "_drop") as drop:
                disks._yield(before, after, {})
                self.assertEqual((release.call_count, drop.call_count), (released, dropped))

    def test_a_new_key_leaves_the_disk_open(self):
        crypted = entry(type="crypted", **{"encryption-key": "one", "crypted-backend": "pci-a"})
        with patch.object(types, "rekey") as rekey, patch.object(disks, "_release") as release, patch.object(disks, "_drop") as drop:
            disks._yield(crypted, {**crypted, "encryption-key": "two"}, {})
        rekey.assert_called_once()
        release.assert_not_called()
        drop.assert_not_called()

    def test_the_words_of_the_console(self):
        with patch.object(system, "disk_rows", lambda: [{"slot": "vda", "name": "vda"}]):
            self.assertEqual(system.disk_words({"type": "tmpfs", "slot": "t", "raid-role": "", "file-size": "auto", "sshfs-port": "22"}, "add"),
                             {"type": "tmpfs", "slot": "t"})
            self.assertEqual(system.disk_words({"type": "tmpfs", "nfs-address": "10.0.0.1"}, "add")["nfs-address"], "10.0.0.1")
            # A size in memory counts in thousands and the size of a file in 1024s, as on the reference.
            self.assertEqual(system.disk_words({"type": "tmpfs", "tmpfs-max-size": "64M"}, "add")["tmpfs-max-size"], "64000000")
            self.assertEqual(system.disk_words({"type": "file", "file-size": "1M"}, "add")["file-size"], "1M")
            for attrs, verb in (({"slot": "x"}, "add"), ({"type": "hardware"}, "add"), ({"type": "partition"}, "add"), ({"partition-number": "2"}, "set")):
                with self.subTest(attrs=attrs), self.assertRaises(engine.EngineError):
                    system.disk_words(attrs, verb)


class Exports(unittest.TestCase):
    """The kernel's folder is an ordinary one here, so what the kernel makes in a new directory is made before."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for name in ("nvmet/subsystems", "nvmet/ports", "nvmet/hosts", "target/core", "target/iscsi"):
            (self.root / name).mkdir(parents=True)
        self.enterContext(patch.object(types, "CONFIG", self.root))
        self.enterContext(patch.object(types.volumes, "_call"))
        self.enterContext(patch.object(types, "machine", lambda: "lab"))
        real = Path.mkdir

        def mkdir(path, *args, **more):
            real(path, *args, **more)
            made = {"subsystems": ("namespaces", "allowed_hosts"), "ports": ("subsystems",), "iscsi": (), "iblock_0": ()}.get(path.parent.name, ())
            for name in made if self.root in path.parents else ():
                real(path / name)
            if path.name == "tpgt_1":
                for name in ("attrib", "lun", "np"):
                    real(path / name)
        self.enterContext(patch.object(Path, "mkdir", mkdir))

    def test_an_nvme_export(self):
        types._nvme_exports({"nqn.one": ("/dev/vda", 4420, ""), "nqn.two": ("/dev/vdb", 4420, "nqn.guest")})
        one, two = (self.root / "nvmet/subsystems" / name for name in ("nqn.one", "nqn.two"))
        self.assertEqual((one / "namespaces/1/device_path").read_text(), "/dev/vda")
        self.assertEqual((one / "attr_allow_any_host").read_text(), "1")
        self.assertFalse((two / "attr_allow_any_host").exists())
        self.assertEqual([path.name for path in (two / "allowed_hosts").iterdir()], ["nqn.guest"])
        port = self.root / "nvmet/ports/4420"
        self.assertEqual((port / "addr_trsvcid").read_text(), "4420")
        self.assertEqual(sorted(path.name for path in (port / "subsystems").iterdir()), ["nqn.one", "nqn.two"])
        # What stands already is left alone: a client that uses it notices nothing.
        with patch.object(types, "_put") as put:
            types._nvme_exports({"nqn.one": ("/dev/vda", 4420, ""), "nqn.two": ("/dev/vdb", 4420, "nqn.guest")})
        put.assert_not_called()

    def test_an_iscsi_export(self):
        name = "iqn.2026-01.net.lab:one"
        types._iscsi_exports({name: ("/dev/vda", 3260, "")})
        group = self.root / "target/iscsi" / name / "tpgt_1"
        store = self.root / "target/core/iblock_0" / types._store_name(name)
        self.assertEqual((store / "udev_path").read_text(), "/dev/vda")
        self.assertEqual((group / "lun/lun_0/disk").resolve(), store.resolve())
        self.assertEqual([path.name for path in (group / "np").iterdir()], ["0.0.0.0:3260"])
        with patch.object(types, "_put") as put:
            types._iscsi_exports({name: ("/dev/vda", 3260, "")})
        put.assert_not_called()

    def test_names_on_the_network(self):
        rows = [entry(slot="A.b", device="pci-a", **{"iscsi-export": True}), entry(slot="c", device="pci-c", **{"nvme-tcp-export": True}),
                entry(slot="off", device="pci-d", disabled=True, **{"iscsi-export": True}), entry(slot="gone", device="pci-e", **{"iscsi-export": True})]
        with patch.object(types.volumes, "_entries", lambda: rows):
            found = types._wanted({"pci-a": "vda", "pci-c": "vdc", "pci-d": "vdd"})
        self.assertEqual(found, {"iscsi": {f"iqn.{types.OWN}a.b": ("/dev/vda", 3260, "")}, "nvme": {f"nqn.{types.OWN}c": ("/dev/vdc", 4420, "")}})


class Btrfs(unittest.TestCase):
    SYSTEMS = [{".id": "*1", "uuid": "u1", "name": "one", "default": 256, "mounts": [btrfs.HOME + "home"]}, {".id": "*2", "uuid": "u2", "name": "two", "mounts": []}]
    TREES = [{".id": "*A", "fs-uuid": "u1", "subvolume": 256, "name": "one/a", "path": "a"}]

    def setUp(self):
        self.enterContext(patch.object(btrfs, "filesystems", lambda: self.SYSTEMS))
        self.enterContext(patch.object(btrfs, "subvolumes", lambda: self.TREES))

    def test_a_default_subvolume_belongs_to_its_file_system(self):
        self.assertEqual([row["default-subvolume"] for row in btrfs.volumes()], ["one/a", ""])
        with patch.object(btrfs, "set_default") as change:
            btrfs.change_volume("set", {"default-subvolume": "one/a"}, self.SYSTEMS[0])
            change.assert_called_once_with("u1", 256)
            with self.assertRaises(ValueError):
                btrfs.change_volume("set", {"default-subvolume": "one/a"}, self.SYSTEMS[1])

    def test_a_snapshot_stays_on_its_file_system(self):
        with patch.object(btrfs, "add_subvolume") as add:
            for attrs in ({"fs": "two", "parent": "one/a", "name": "a"}, {"fs": "none", "name": "a"}, {"fs": "one", "name": "a", "mount": "true"}):
                with self.subTest(attrs=attrs), self.assertRaises(ValueError):
                    btrfs.change_tree("add", dict(attrs), None)
            add.assert_not_called()
            self.assertEqual(btrfs.change_tree("add", {"fs": "one", "parent": "one/a", "name": "a", "read-only": "true"}, None), {".id": "*A"})
            add.assert_called_once_with("u1", "a", "a", True)


if __name__ == "__main__":
    unittest.main()
