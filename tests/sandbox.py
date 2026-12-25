# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Import this first in a test that runs whole commands: the locks, the history and the firewall files of a router
then lie in a temporary folder, and nothing is written to /run or /etc of the computer that runs the test."""
import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rootfs/usr/local/bin"))
import openros_access  # noqa: E402
import openros_admin  # noqa: E402
import openros_conntrack  # noqa: E402
import openros_dhcp6  # noqa: E402
import openros_dhcp6_events  # noqa: E402
import openros_dhcp_edge  # noqa: E402
import openros_engine  # noqa: E402
import openros_firewall  # noqa: E402
import openros_firewall_ports  # noqa: E402
import openros_firewall_rules  # noqa: E402
import openros_firewall_sniff  # noqa: E402
import openros_ipv6  # noqa: E402
import openros_logging  # noqa: E402
import openros_provider  # noqa: E402
import openros_tasks  # noqa: E402
import openros_userman_counts  # noqa: E402

FOLDER = Path(tempfile.mkdtemp(prefix="openros-test-"))
_OWNER = os.getpid()


def _tidy():
    """A test that forks leaves the folder to the others."""
    if os.getpid() == _OWNER:
        shutil.rmtree(FOLDER, ignore_errors=True)


atexit.register(_tidy)
openros_provider.RUN = FOLDER
openros_tasks.ROOT = FOLDER / "tasks"
openros_userman_counts.FILE = FOLDER / "userman-counts"
openros_access.LOCK = FOLDER / "access.lock"
openros_dhcp_edge.RUN = FOLDER
openros_dhcp_edge.STATE, openros_dhcp_edge.WAITING = FOLDER / "dhcp-edge.json", FOLDER / "waiting.json"
openros_dhcp6.STATE, openros_dhcp6.RUN = FOLDER / "dhcp6.json", FOLDER / "dhcp6"
for _name in ("CONFIG", "EVENT", "PID", "LEASES"):
    setattr(openros_dhcp6, _name, openros_dhcp6.RUN / getattr(openros_dhcp6, _name).name)
openros_dhcp6_events.CLIENTS = openros_dhcp6.RUN / "clients.json"
openros_ipv6.STATE, openros_ipv6.RUN = FOLDER / "ipv6.json", FOLDER / "ipv6"
openros_conntrack.STATE = FOLDER / "conntrack.json"
openros_admin.HISTORY = FOLDER / "history.json"
openros_logging.SOCKET = str(FOLDER / "log")
openros_engine.LOCK, openros_engine.NUMBERS, openros_engine.STORE = FOLDER / "engine.lock", FOLDER / "numbers", FOLDER / "engine.json"
openros_firewall.STATE = FOLDER / "firewall.json"
for _name in ("NAMES", "TIMED", "ROUTES", "GROUPS"):
    setattr(openros_firewall, _name, FOLDER / getattr(openros_firewall, _name).name)
openros_firewall_rules.NUMBERS = FOLDER / "routing-marks.json"
openros_firewall_ports.STATE = FOLDER / "ports.json"
openros_firewall_sniff.STATE, openros_firewall_sniff.LOCK = FOLDER / "sniff.json", FOLDER / "sniff.lock"
