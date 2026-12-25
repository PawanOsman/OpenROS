# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""A service that crashes is started again. One that ends or is stopped is not."""
import os
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "rootfs/etc/openros/supervise"


@unittest.skipUnless(os.access("/bin/busybox", os.X_OK), "needs /bin/busybox")
class Supervise(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "services").mkdir()
        (self.root / "kmsg").touch()

    def start(self, body, tries="8"):
        script = self.root / "services/demo"
        script.write_text("#!/bin/busybox sh\n" + body)
        script.chmod(0o755)
        process = subprocess.Popen(["/bin/busybox", "sh", str(SCRIPT), "demo"], start_new_session=True, env={
            **os.environ, "OPENROS_SERVICES": str(self.root / "services"), "OPENROS_RUN": str(self.root),
            "OPENROS_KMSG": str(self.root / "kmsg"), "OPENROS_TRIES": tries})
        self.addCleanup(process.wait)
        self.addCleanup(lambda: process.poll() is None and os.killpg(process.pid, signal.SIGKILL))
        return process

    def lines(self, count, limit=8):
        """The service's log once it holds that many lines."""
        until = time.monotonic() + limit
        while time.monotonic() < until:
            log = self.root / "openros-demo.log"
            text = log.read_text().split() if log.exists() else []
            if len(text) >= count:
                return text
            time.sleep(.05)
        self.fail("the service was not started again")

    def test_a_crash_is_repaired_and_reported(self):
        process = self.start("echo up\nexit 3\n")
        self.assertEqual(self.lines(2), ["up", "up"])
        self.assertIsNone(process.poll())
        self.assertIn("demo ended with code 3", (self.root / "kmsg").read_text())

    def test_a_service_that_never_stays_up_is_left_alone(self):
        process = self.start("echo no certificate >&2\nexit 1\n", tries="1")
        self.assertEqual(process.wait(5), 1)
        self.assertIn("demo does not stay up", (self.root / "kmsg").read_text())

    def test_a_killed_service_comes_back(self):
        self.start("echo $$\nexec /bin/busybox sleep 60\n")
        os.kill(int(self.lines(1)[0]), signal.SIGKILL)
        self.assertEqual(len(self.lines(2)), 2)

    def test_an_end_without_an_error_and_a_stop_are_final(self):
        self.assertEqual(self.start("echo up\nexit 0\n").wait(5), 0)
        self.assertEqual(self.lines(1), ["up"])
        (self.root / "openros-demo.log").unlink()
        process = self.start("echo $$\nexec /bin/busybox sleep 60\n")
        os.kill(int(self.lines(1)[0]), signal.SIGTERM)
        self.assertEqual(process.wait(5), 0)


if __name__ == "__main__":
    unittest.main()
