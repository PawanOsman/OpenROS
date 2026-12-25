# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Typed WinBox operations for WireGuard and IPv4 address pools."""
import base64
import re

from openros_network import name, number as bounded, peer_spec, pool_text, valid_pool

WIREGUARD = "interface/wireguard"
PEERS = "interface/wireguard/peers"
POOL = "ip/pool"
MENUS = WIREGUARD, PEERS, POOL


def records(base):
    from openros_winbox_objects import M2, NAME, Record, S, STD_ID, U, UINTS, cli, ipv4, number

    if base not in MENUS:
        raise ValueError("Unknown network table")
    result = []
    for row in cli(*base.split("/"), "print"):
        # Keep only public fields on the wire and the exact selectors needed
        # for removal. Never retain a raw WireGuard row in a client snapshot.
        obj = M2()
        if base == PEERS:
            dev, public = row["interface"], row["public-key"]
            selector = {"interface": dev, "public-key": public}
            identity = dev + "/" + public
            obj.add(S, 1, dev).add(S, 2, row["allowed-address"])
            obj.add(S, 3, row.get("endpoint", "")).add(S, 4, public)
            obj.add(U, 5, row.get("persistent-keepalive", 0))
        else:
            identity = row["name"]
            selector = {"name": identity}
            obj.add(S, NAME, identity)
            if base == WIREGUARD:
                obj.add(S, 1, identity).add(U, 2, row["listen-port"]).add(S, 3, row["public-key"])
            else:
                # Each range is a pair of addresses, one pair after the other.
                span = valid_pool(row["ranges"]).replace(";", ",")
                obj.add(S, 0xA, identity).add(UINTS, 0xB, [ipv4(ip) for ip in span.split(",")])
        result.append(Record(obj.add(U, STD_ID, number(identity)), selector))
    return result


def new_peer(req):
    from openros_winbox_objects import U, text

    public = text(req, 4, "")
    peer = peer_spec({
        "interface": text(req, 1),
        "allowed-address": text(req, 2),
        "endpoint": text(req, 3),
        "public-key": public,
        "persistent-keepalive": str(req.one(U, 5, 0)),
    })
    # Two equivalent encodings must not create separate IDs for one kernel peer.
    raw = base64.b64decode(public, validate=True)
    if not any(raw) or base64.b64encode(raw).decode("ascii") != public:
        raise ValueError("Expected a canonical WireGuard public key")
    return peer


def mutate(base, cmd, req):
    from openros_winbox_objects import (
        ADD, REMOVE, B, DISABLED, DUPLICATE, NAME, ObjectError, STD_ID, U, UINTS,
        UNSUPPORTED, cli, dotted, number, selected, text, validate_fields,
    )

    if base not in MENUS or cmd not in (ADD, REMOVE):
        raise ObjectError("Expected add or remove", UNSUPPORTED)
    ident = req.one(U, STD_ID)
    if cmd == REMOVE:
        validate_fields(req, set())
        selector = selected(records(base), ident).data
        if base == WIREGUARD:
            cli("interface", "remove", name(selector["name"]))
        elif base == PEERS:
            cli("interface", "wireguard", "peers", "remove",
                "interface=" + selector["interface"], "public-key=" + selector["public-key"])
        else:
            cli("ip", "pool", "remove", "name=" + selector["name"])
        return ident
    if ident not in (None, 0, 0xFFFFFFFF):
        raise ValueError("A new object cannot specify an ID")
    if base == WIREGUARD:
        validate_fields(req, {1, 2, 3, NAME, DISABLED})
        if text(req, 3):
            raise ValueError("WireGuard interface keys are generated locally")
        identity = name(text(req, 1, text(req, NAME)))
        port = bounded(req.one(U, 2, 13231), 0, 65535)
        disabled = "yes" if req.one(B, DISABLED, False) else "no"
        args = ["interface", "add", "wireguard", "name=" + identity,
                f"listen-port={port}", "disabled=" + disabled]
    elif base == PEERS:
        validate_fields(req, {1, 2, 3, 4, 5})
        peer = new_peer(req)
        identity = peer["interface"] + "/" + peer["public-key"]
        args = ["interface", "wireguard", "peers", "add"]
        args.extend(f"{key}={value}" for key, value in peer.items())
    else:
        validate_fields(req, {0xA, 0xB, NAME})
        identity = text(req, 0xA, text(req, NAME, ""))
        if not re.fullmatch(r"[a-zA-Z0-9_.-]+", identity):
            raise ValueError("Invalid pool name")
        span = req.one(UINTS, 0xB, [])
        if not span or len(span) % 2:
            raise ValueError("Expected inclusive IPv4 ranges")
        pairs = [dotted(low) + "-" + dotted(high) for low, high in zip(span[::2], span[1::2])]
        args = ["ip", "pool", "add", "name=" + identity, "ranges=" + pool_text(valid_pool(",".join(pairs)))]

    # The CLI permits replacing existing peers and pools. M2 ADD must refuse.
    ident = number(identity)
    if any(row.id == ident for row in records(base)):
        raise ObjectError("Network object already exists", DUPLICATE)
    cli(*args)
    return ident
