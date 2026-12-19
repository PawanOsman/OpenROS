# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Expire leased hostapd instances independently of the network worker."""
import sys
import time

import openros_capsman as cm
import openros_provider as provider
import openros_wifi as wifi


def run():
    while True:
        try:
            with provider.locked("capsman"):
                wifi.cap_release(expired_only=True)
                if not cm.DB.load()[cm.CAP][0]["enabled"]:
                    wifi.cap_release()
                    return
        except (OSError, ValueError, KeyError):
            # In particular, a missing data disk must not extend a lease.
            pass
        time.sleep(2)


if __name__ == "__main__" and sys.argv[1:] == ["--worker"]:
    run()
