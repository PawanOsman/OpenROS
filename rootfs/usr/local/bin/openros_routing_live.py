# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Bring a running FRR from one compiled configuration to another without a restart.

steps() compares two command lists and returns the commands that lead from the first to the second. Whatever a
daemon refuses is repaired by a restart, which loads the saved file as a whole.
"""
from pathlib import Path
import re
import tempfile

# Contexts that are entered again as a whole when anything in them changes.
WHOLE = ("route-map ", "key ", "link-params", "l2vpn ", "member pseudowire ")
# Contexts that exist for other reasons too. Only their lines are removed.
SHARED = ("interface ", "address-family ", "vrf ", "bfd")
# In this block an interface or an address family is the setting itself: LDP runs there while it is named.
OWNED = "mpls ldp"
# The part of a command that takes it back. "no" and the whole text do for every other command.
SHORT = re.compile(
    r"area \S+ (?:stub|nssa|default-cost)|redistribute \S+|default-information originate|timers basic|version|mpls-te"
    r"|ip ospf (?:network|authentication-key|authentication|message-digest-key \d+|bfd profile|bfd)"
    r"|ipv6 ospf6 (?:network|bfd)|ip rip (?:authentication (?:mode|string|key-chain)|bfd profile|bfd)"
    r"|(?:ip|ipv6) protocol \S+|bsr candidate-(?:bsr|rp(?! group))"
    r"|(?:ip|ipv6) pim (?:hello|drpriority|use-source|join-prune-interval)"
    r"|neighbor \S+ (?:bfd|ttl-security|local-role|port|password)|neighbor \S+(?= priority)")
# Commands that hold one value. Entering the new value is enough, and does not disturb a session.
SINGLE = re.compile(
    r"transmit-interval|receive-interval|detect-multiplier|bgp router-id|bgp cluster-id|ospf6? router-id|timers basic"
    r"|maximum-paths ibgp|maximum-paths|(?:ip|ipv6) protocol \S+"
    r"|neighbor \S+ (?:timers|update-source|password|port|ebgp-multihop|ttl-security hops|allowas-in|bfd profile)"
    r"|(?:ip ospf|ipv6 ospf6) (?:cost|priority|hello-interval|dead-interval|retransmit-interval|transmit-delay|network|bfd profile)"
    r"|ip rip bfd profile|(?:ip|ipv6) pim (?:hello|drpriority|join-prune-interval)"
    r"|is-type|metric-style|lsp-mtu|lsp-timers level-[12]|isis (?:circuit-type|(?:metric|hello-interval|hello-multiplier) level-[12])")
POLICY = re.compile(r"(neighbor \S+ (?:prefix-list|route-map)) \S+ (in|out)$")
# Commands that end with the block or the line they belong to, or that state the default.
IMPLIED = re.compile(r"mpls-te router-address|neighbor \S+ send-community")
CIRCUIT = re.compile(r"(?:ip|ipv6) router isis ")
PEER = re.compile(r"neighbor (\S+) remote-as ")
LABELS6 = re.compile(r"(?:no )?(?:ipv6 )?access-list OR_LDP_[RT]X6")


def negated(text):
    """The command that takes one configuration line back, or an empty string when none is needed."""
    if text.startswith("no "):
        return text[3:]
    if IMPLIED.match(text):
        return ""
    short = SHORT.match(text)
    return "no " + (short[0] if short else text)


def _slot(cmd):
    """What a command with one value sets, or None for a command that adds to others."""
    found = POLICY.match(cmd.text)
    if found:
        return (*cmd.context, *found.groups())
    found = SINGLE.match(cmd.text)
    return (*cmd.context, found[0]) if found else None


def _scopes(commands):
    return {cmd.context[:size] for cmd in commands for size in range(1, len(cmd.context) + 1)}


def _body(commands, scope):
    return [(cmd.context, cmd.text) for cmd in commands if cmd.context[:len(scope)] == scope]


def _peers(commands):
    """The line that creates each BGP neighbor. All other lines of a neighbor end with it."""
    return {(cmd.context, match[1]): cmd.text for cmd in commands if (match := PEER.match(cmd.text))}


def _circuits(commands):
    """The lines that bind each interface to an IS-IS instance. isisd forgets all others of the interface with them."""
    found = {}
    for cmd in commands:
        if CIRCUIT.match(cmd.text):
            found.setdefault(cmd.context, set()).add(cmd.text)
    return found


def steps(old, new):
    """The commands to run, in order. They have the form of configuration commands."""
    before, after = set(old), set(new)
    have, want = _scopes(old), _scopes(new)
    dropped = {scope for scope in have if not (scope[-1].startswith(SHARED) and scope[0] != OWNED) and (
        scope not in want or scope[-1].startswith(WHOLE) and _body(old, scope) != _body(new, scope))}
    existing, wanted = _peers(old), _peers(new)
    lost = {key for key, text in existing.items() if wanted.get(key) != text}
    replaced = {_slot(cmd) for cmd in new} - {None}
    bound, binding = _circuits(old), _circuits(new)
    moved = {context for context in bound if bound[context] != binding.get(context)}

    def outer(cmd):
        """The outermost block of a command that has to go."""
        return next((cmd.context[:size] for size in range(1, len(cmd.context) + 1) if cmd.context[:size] in dropped), None)

    def peer(cmd):
        """The neighbor a command belongs to, when that neighbor has to go."""
        found = re.match(r"(?:no )?neighbor (\S+)", cmd.text)
        key = found and (cmd.context[:1], found[1])
        return key if key in lost else None

    # OSPF keeps this one with the interface, where it outlives the block it was given in.
    result = [type(cmd)(cmd.daemon, cmd.context, negated(cmd.text)) for cmd in old
              if cmd.daemon == "ospfd" and cmd.text.startswith("passive-interface ") and outer(cmd)]
    gone = set()
    for cmd in reversed(old):
        make, scope, key = type(cmd), outer(cmd), peer(cmd)
        if scope:
            if scope not in gone:
                result.append(make(cmd.daemon, scope[:-1], "no " + scope[-1]))
            gone.add(scope)
        elif key:
            if key not in gone:
                result.append(make(cmd.daemon, key[0], "no neighbor " + key[1]))
            gone.add(key)
        elif cmd.daemon == "isisd" and cmd.context in moved:
            if CIRCUIT.match(cmd.text):
                result.append(make(cmd.daemon, cmd.context, negated(cmd.text)))
        elif cmd not in after and cmd.text and _slot(cmd) not in replaced and negated(cmd.text):
            result.append(make(cmd.daemon, cmd.context, negated(cmd.text)))
    return result + [cmd for cmd in new if cmd not in before or outer(cmd) or peer(cmd) or cmd.daemon == "isisd" and cmd.context in moved]


def afterwards(commands):
    """Commands that make a new identity, new session timers or a new filter effective. FRR only takes note of them otherwise."""
    texts = [cmd.text for cmd in commands]
    result = [command for prefix, command in (("ospf router-id ", "clear ip ospf process"),
                                              ("ospf6 router-id ", "clear ipv6 ospf6 process"))
              if any(text.startswith(prefix) for text in texts)]
    if any(LABELS6.match(text) for text in texts):
        # ldpd looks at the labels again when the rules of an IPv4 list change, but not when those of an IPv6 list do.
        result.append("clear mpls ldp neighbor")
    fresh = {match[1] for text in texts if (match := PEER.match(text))}
    for cmd in commands:
        found = re.fullmatch(r"(?:no )?neighbor (\S+) timers [0-9 ]+", cmd.text)
        if found and found[1] not in fresh:
            vrf = cmd.context[0].partition(" vrf ")[2]
            result.append("clear bgp " + (f"vrf {vrf} " if vrf else "") + found[1])
    return result


def feed(lines, run, *, check=False):
    """Give configuration text to the daemons, or only check its form. True when all of it was understood."""
    with tempfile.NamedTemporaryFile(mode="w", prefix="openros-frr-", dir="/run") as file:
        file.write("\n".join(lines) + "\n")
        file.flush()
        reply = run(["/usr/bin/vtysh", *(["-C"] if check else []), "-f", file.name])
    return "processing failure" not in reply
