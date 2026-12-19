# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Export saved routing intents in dependency order for private .rsc files."""

MENUS = {"interface/vpls/bgp-vpls", "mpls/traffic-eng"}


def selection(words):
    """Recognize literal menu export commands, never a later operand named export."""
    for menu in MENUS:
        prefix = menu.split("/") + ["export"]
        if len(words) >= len(prefix) and [words[0].lstrip("/"), *words[1:len(prefix)]] == prefix:
            return menu, words[len(prefix):]
    return None


def _add(db, path, record, quote, verbose):
    from openros_sections import fields
    from openros_script_commands import REGISTERED, SECRET, HOOKS
    if path not in REGISTERED or db.private.get(path):
        raise ValueError("Export requires a nonsecret script-accessible table")
    attrs = {k: v for k, v in record.items() if k != ".id"}
    spec = [f["key"] for f in fields(db.schemas[path][1]) if not f["ro"]]
    if attrs.keys() - set(spec) or attrs.keys() & (SECRET | HOOKS):
        raise ValueError("Unexpected routing field in export")
    parts = ["/" + path.replace("/", " "), "add"]
    for key in spec:
        if key not in attrs:
            continue
        value = attrs[key]
        if not verbose and key != "disabled" and db.defaults[path].get(key) == value:
            continue
        parts.append(key + "=" + (str(value) if type(value) is int else quote(value)))
    return " ".join(parts)


def lines(menu, quote, verbose=False):
    """Take one validated database snapshot. Emit no dynamic rows or local IDs."""
    if menu == "interface/vpls/bgp-vpls":
        import openros_mpls_vpls_bgp as mod
        order = [mod.SERVICE, mod.PEER]
    elif menu == "mpls/traffic-eng":
        import openros_rsvp as mod
        order = [mod.PORT, mod.TOPOLOGY, mod.PATH, mod.TUNNEL]
    else:
        raise ValueError("Unsupported routing export")
    tables = mod.DB.load()
    if set(order) != tables.keys():
        raise ValueError("Unrecognized routing tables")
    if not any(tables.values()):
        return
    # Include the destination guards before any changes. This is a complete
    # snapshot per provider, with no merge or destructive overwrite mode.
    for path in order:
        command = "/" + path.replace("/", " ")
        yield f':if ([{command} print count-only] > 0) do={{ :error "Expected empty {path}" }}'
    activate = []
    for path in order:
        records = tables[path]
        if path == "mpls/traffic-eng/tunnel":
            # A bypass always exists independently of the protected policy.
            records = sorted(records, key=lambda r: bool(r.get("secondary-standby")))
        for row in records:
            if path == "interface/vpls/bgp-vpls" and not row["disabled"]:
                # Peer allowlists reference service names. An enabled bundle in
                # turn requires all its peer definitions to be present and up.
                activate.append(quote(row["name"]))
                row = {**row, "disabled": True}
            yield _add(mod.DB, path, row, quote, verbose)
    for name in activate:
        yield f'/interface vpls bgp-vpls enable [/interface vpls bgp-vpls find where name={name}]'
