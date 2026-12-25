# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""WinBox windows of everything that has a radio: Quick Set, WiFi, and the Wireless menu."""
from __future__ import annotations

import openros_winbox_wireless_capsman as capsman
import openros_winbox_wireless_legacy as legacy
import openros_winbox_wireless_quickset as quickset
import openros_winbox_wireless_wifi as wifi

WINDOWS = [quickset.window(), quickset.TABLES, *wifi.WINDOWS, legacy.window(), capsman.window()]
quick_set_modes = quickset.modes
