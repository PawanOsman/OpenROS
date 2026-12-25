#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""List the settings only OpenROS has, with the values of a new router.

Run it on a router that was just installed and keep the answer in tools/openros_defaults.json. The command engine
lists such a setting only where it is not as it was: python3 openros_defaults.py > openros_defaults.json
"""
import json
import sys

sys.path.insert(0, "/usr/local/bin")
import openros_engine as engine
import openros_engine_sections as sections


def main():
    found, stores = {}, engine.live().stores
    for name, spec in engine.menus().items():
        store = stores[name] if spec.get("loose") and spec["single"] else None
        if not isinstance(store, sections.Section):
            continue
        own = {key for key, prop in spec["props"].items() if prop.get("own")}
        for key in own:
            spec["props"][key]["usual"] = None
        try:
            row = store.rows()[0]
        except (ValueError, OSError, RuntimeError, IndexError) as exc:
            print(f"{name}: {exc}", file=sys.stderr)
            continue
        values = {key: row[key] for key in sorted(own) if row.get(key)}
        if values:
            found[name] = values
    print(json.dumps(found, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
