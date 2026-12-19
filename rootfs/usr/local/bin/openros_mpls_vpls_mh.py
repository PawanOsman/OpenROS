# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Single active protection for a dedicated, one-attachment VPLS bridge.

RFC 4761 section 3.5 uses one common VE, RD and block offset. The separate
CE signaling profile follows draft-ietf-bess-vpls-multihoming-07 sections
3 and 5 with distinct VEs and RDs. RFC 6718 section 3.2.1 is the underlying
protection model. No CE-facing link is shut down by this implementation.
"""
from collections import defaultdict
import ipaddress
import time

import openros_mpls_pw as pw
import openros_mpls_vpls_lag as lag
import openros_mpls_vpls_bundle as bundle
import openros_mpls_vpls_wire as wire
import openros_network as net


def partners(service):
    value = service.get("multihoming-peer", "")
    return tuple(name.strip() for name in value.split(",")) if value else ()


def validate(services, peers):
    lag.validate(services, peers)
    bundle.validate(services,peers)
    seen = set()
    for s in services:
        names = partners(s)
        if s.get("df-drain") and not names:
            raise ValueError("DF drain requires a protected site")
        if s.get("lacp-all-active") or s.get("bundle-mode"):
            continue
        if not any(s.get(k) for k in ("attachment", "multihoming-peer", "ce-id", "df-hold-time")):
            if s.get("allow-isolated-df") or "ce-id" in s or "df-hold-time" in s:
                raise ValueError("Specify a protected site before setting CE ID or hold time")
            continue
        if not s.get("attachment") or not s.get("multihoming-peer"):
            raise ValueError("Set both attachment and multihoming-peer for single-active service")
        if not 1 <= len(names) <= 7 or not all(names) or len(set(names)) != len(names):
            raise ValueError("List one to seven distinct protection partners")
        if len(names) > 1 and s.get("allow-isolated-df"):
            raise ValueError("An isolated DF is unsafe with multiple partner PEs")
        dev = net.name(s["attachment"])
        if (dev in ("lo", "all", "default", s["bridge"]) or dev.startswith(("orbp", "orbv"))
                or any(dev == p["interface"] for p in peers)):
            raise ValueError("Choose a separate customer attachment")
        net.number(s.get("df-hold-time", 8), 3, 300)
        if "ce-id" in s:
            if net.number(s["ce-id"], 1, 65535) == s["site-id"] or not s["block-offset"]:
                raise ValueError("Use a distinct CE ID and positive VE block offset")
        net.number(s["local-pref"], 1, 65535)
        if s["disabled"]:
            continue
        if dev in seen or any(other is not s and not other["disabled"] and other["bridge"] == s["bridge"]
                              for other in services):
            raise ValueError("A protected site requires a dedicated attachment and bridge")
        seen.add(dev)
        participants = [p for p in peers if not p["disabled"] and wire.permitted(p, s)]
        if not set(names) <= {p["name"] for p in participants}:
            raise ValueError("Enable and authorize every partner peer before enabling the protected site")
        if len(names) > 1 and len(participants) == len(names):
            raise ValueError("Provide an independent VPLS core peer outside the protection group")
        if any(wire.external(p) or p.get("next-hop-prefix") for p in participants):
            raise ValueError("Local protection requires direct iBGP sessions without route reflectors")
        if set(wire.targets(s["export-route-targets"])) != set(wire.targets(s["import-route-targets"])):
            raise ValueError("Match import and export targets for a protected site")


def provisioned(s, config):
    members = {name for name, parent in config["ports"].items() if parent == s["bridge"]}
    return members == {s["attachment"]}


def attachment(s, config, ports):
    dev, bridge = s["attachment"], s["bridge"]
    if not provisioned(s, config) or (pw.SYS / dev / "master").resolve().name != bridge:
        return "attachment missing"
    # The protection boundary is every PW in this bridge. The single CE
    # port has no other path into the service when these veths are absent.
    allowed = {dev} | {p["name"] for p in ports.values() if p["_service"] == s[".id"]}
    if any(p.name not in allowed for p in (pw.SYS / bridge / "brif").iterdir()):
        return "unexpected bridge member"
    if pw._text(dev, "carrier") != "1" or pw._text(dev, "brport/state") != "3":
        return "attachment not forwarding"
    if s["bridge-pvid"] and pw._access_vlan(pw._membership(dev)) != s["bridge-pvid"]:
        return "attachment VLAN mismatch"
    return ""


def identity(info, remote_id):
    origin = info["route-origin"] or info["originator"] or remote_id
    try:
        return str(wire.address(origin))
    except ValueError:
        return ""


def preference(info):
    local = info["local-pref"] or 0
    value = info["vp"]
    if not value:
        return min(local, 65535)
    return value if value == local else 0


def _rank(preference, pe_id):
    return -preference, int(ipaddress.IPv4Address(pe_id))


def path_rank(row):
    # The only permitted AS paths are empty or one direct origin.
    return (-row["local-pref"], int(bool(row["as-path"])), row["origin"],
            int(ipaddress.IPv4Address(row["pe-id"])), int(ipaddress.IPv4Address(row["next-hop"])),
            row["peer"])


class Elections:
    """Worker-local state. Never restore a stale DF role from a backup."""

    def __init__(self):
        self.timers = {}
        self.ce_members = {}
        self.outages = {}

    def clear(self):
        self.timers.clear()
        self.ce_members.clear()
        self.outages.clear()

    def _partner(self, service, partner, snapshots):
        rib, _, status = snapshots.get(partner[".id"], ({}, set(), {}))
        ce = service.get("ce-id")
        expected = ce or service["site-id"]
        if expected in status.get("_refused-sites", ()):
            return None, "partner announcement refused"
        targets = set(wire.targets(service["import-route-targets"]))
        entries = [(rd, site, offset, route) for (rd, site, offset), route in rib.items()
                   if targets.intersection(route["targets"])]
        if not entries:
            return None, ""
        matching = [(rd, site, offset, r) for rd, site, offset, r in entries
                    if site == expected and bool(ce) == (not r["size"])]
        if len(matching) != 1:
            return None, "partner site mismatch"
        rd, _, offset, info = matching[0]
        same_rd = rd == wire.target(service["route-distinguisher"])
        if ce:
            sites = {site for other, site, vbo, route in entries
                     if other == rd and site not in (ce, service["site-id"])
                     and vbo > 0 and route["size"] and route["next-hop"] == info["next-hop"]
                     and route["mtu"] == service["pw-l2mtu"] and route["targets"] == targets
                     and not route["originator"] and (info["down"] or not route["down"])
                     and identity(route, status.get("remote-id", "")) == status.get("remote-id")}
            if same_rd or len(sites) != 1:
                return None, "partner VE unavailable or duplicated"
            info = {**info, "_ve": next(iter(sites)), "_rd": rd}
        elif not same_rd or offset != service["block-offset"] or info["size"] != service["block-size"]:
            return None, "partner RD or label block mismatch"
        pe_id = identity(info, status.get("remote-id", ""))
        if (not pe_id or pe_id != status.get("remote-id") or info["next-hop"] != partner["remote-address"]
                or info["originator"] or info["mtu"] != service["pw-l2mtu"]
                or info["targets"] != targets or not preference(info) and not info["down"]):
            return None, "partner identity or service mismatch"
        return (pe_id, info), ""

    def _elect(self, service, peers, snapshots, failure):
        """Elect across all direct partners, including the incumbent during recovery."""
        names = partners(service)
        group = [p for p in peers if p["name"] in names]
        router = group[0]["router-id"]
        local_rank = _rank(service["local-pref"], router)
        candidates, identities, epoch = {}, {router}, []
        ves, rds = set(), set()
        established = 0
        pending, mismatch = False, ""
        for peer in group:
            _, _, status = snapshots.get(peer[".id"], ({}, set(), {}))
            epoch.append((peer[".id"], status.get("session-generation"), status.get("remote-id")))
            if status.get("state") != "Established":
                if not service.get("allow-isolated-df"):
                    failure = failure or "partner session unavailable"
                continue
            established += 1
            remote_id = status.get("remote-id")
            if not remote_id or remote_id in identities:
                mismatch = "duplicate or missing protection PE identity"
                continue
            identities.add(remote_id)
            partner, error = self._partner(service, peer, snapshots)
            if error:
                mismatch = error
            elif partner is None:
                # A connected TCP transport alone is insufficient proof that
                # the previous DF withdrew. Wait for a complete initial RIB.
                pending |= not status.get("rib-complete", False)
            else:
                other, info = partner
                if service.get("ce-id"):
                    if info["_ve"] in ves or info["_rd"] in rds:
                        mismatch = "duplicate protected VE or route distinguisher"
                    ves.add(info["_ve"])
                    rds.add(info["_rd"])
                if not info["down"]:
                    candidates[other] = info
        core = [p for p in peers if p["name"] not in names and wire.permitted(p, service)]
        ready = any(status.get("state") == "Established" and status.get("remote-id") not in identities
                    and status.get("remote-id") for p in core
                    for status in (snapshots.get(p[".id"], ({}, set(), {}))[2],))
        if not ready:
            failure = failure or "no independent core session"
        if service.get("df-drain"):
            failure = "administratively drained"
        reason = failure or mismatch
        ranks = {other: _rank(preference(info), other) for other, info in candidates.items()}
        if not reason and not pending:
            ranks[router] = local_rank
        winner = min(ranks, key=ranks.get) if ranks and not mismatch and not pending else ""
        release = bool(service.get("ce-id") and winner == router and any(r["flush"] for r in candidates.values()))
        wait = "waiting for partner initial RIB" if pending else "waiting for previous DF release" if release else ""
        detail = {"df-partners": len(names), "df-established": established, "df-candidates": len(ranks)}
        return router, winner, reason, wait, epoch, detail

    def local(self, services, peers, snapshots, ports):
        advertisements, roles = [], {}
        config = net.load() if any(s.get("attachment") for s in services) else {}
        self.timers = {k: v for k, v in self.timers.items() if any(s[".id"] == k and partners(s) for s in services)}
        self.outages = {k: v for k, v in self.outages.items() if v > time.monotonic()}
        for service in services:
            if not service.get("attachment"):
                advertisements.append(service)
                continue
            key = service[".id"]
            if service.get("bundle-mode")==bundle.EDGE:
                problem = bundle.access_ready(service,ports,attachment(service,config,ports))
                roles[key] = {"bundle-state":problem or "Waiting for aggregator",
                              "bundle-forwarding":False,"attachment-up":not problem,"bundle-members":0}
                if not problem:
                    advertisements.append(service)
                continue
            if service.get("lacp-all-active"):
                # A single logical PE and VE. Its redundant links share one
                # customer port, so there is no inter-PE DF to elect.
                info, _ = lag.status(service, attachment(service, config, ports))
                roles[key] = info
                if info["lag-ready"]:
                    advertisements.append(service)
                continue
            failure = attachment(service, config, ports)
            attachment_up = not failure
            if not failure and key in self.outages:
                failure = "forwarding recovery hold"
            router, winner, problem, wait, epoch, detail = self._elect(service, peers, snapshots, failure)
            active, remaining = False, 0
            role = problem or wait or "standby"
            if winner != router or wait:
                self.timers.pop(key, None)
            else:
                token = (service.copy(), epoch, pw._text(service["attachment"], "ifindex"))
                now = time.monotonic()
                if key not in self.timers or self.timers[key][0] != token:
                    self.timers[key] = token, now + service.get("df-hold-time", 8)
                remaining = max(0, self.timers[key][1] - now)
                active = remaining == 0
                role = "active" if active else "DF hold-down"
            roles[key] = {"df-state": role, "designated-forwarder": winner,
                          "df-active": active, "hold-remaining": round(remaining, 1),
                          "attachment-up": attachment_up, **detail}
            if service.get("ce-id"):
                advertisements.append({**service, "_down": bool(problem), "_df": active})
            elif not problem:
                advertisements.append(service)
        return advertisements, roles

    def after_forwarding(self, advertisements, roles, groups):
        """Relinquish a site if every selected core path failed locally."""
        results = defaultdict(list)
        for options in groups:
            for item, service, _ in options:
                results[service[".id"]].append(item)
        output = []
        for service in advertisements:
            key = service[".id"]
            paths = results[key]
            if (not roles.get(key, {}).get("df-active") or not paths
                    or any(r["running"] or r["state"] == "Pending current snapshot" for r in paths)):
                output.append(service)
                continue
            self.outages[key] = time.monotonic() + max(15, service.get("df-hold-time", 8))
            self.timers.pop(key, None)
            roles[key].update({"df-state": "no usable forwarding path", "df-active": False,
                               "designated-forwarder": ""})
            if service.get("ce-id"):
                output.append({**service, "_df": False, "_down": True})
        return output

    def remote(self, rows, candidates, roles):
        """Match CE advertisements to a PE by domain, RD and PE identity.

        Single-site PEs only. A second CE behind the same PE is ambiguous
        and must never make both attachments eligible.
        """
        groups, ce, members = defaultdict(list), defaultdict(list), defaultdict(list)
        live = set()
        for row in rows:
            if not row.get("admitted"):
                continue
            key = (row["bgp-vpls"], row["route-distinguisher"], row["pe-id"])
            if row["route-type"] == "ve":
                live.add(key)
            else:
                ce[row["bgp-vpls"], row["site-id"]].append(row)
                members[key].append(row)
        # If a CE withdraws but its base VE remains, do not reinterpret
        # that VE as an unprotected single-homed customer.
        self.ce_members = {k: v for k, v in self.ce_members.items() if k in live}
        for key in members:
            self.ce_members[key] = None
        for entries in ce.values():
            eligible = [r for r in entries if not r["attachment-down"] and r["preference"]
                        and (r["bgp-vpls"], r["route-distinguisher"], r["pe-id"]) in live]
            best = min(eligible, key=lambda r: _rank(r["preference"], r["pe-id"])) if eligible else None
            for row in entries:
                key = row["bgp-vpls"], row["route-distinguisher"], row["pe-id"]
                if len(members[key]) != 1:
                    row["state"] = "Ambiguous CE membership"
                elif row is best and row["flush"]:
                    self.ce_members[key] = row["next-hop"]
                    row.update(selected=True, state="Designated forwarder")
                elif row is best:
                    row["state"] = "Waiting for DF indication"
                else:
                    row["state"] = "Attachment down" if row["attachment-down"] else "Standby CE"
        for row, service, peer in candidates:
            key = row["bgp-vpls"], row["route-distinguisher"], row["pe-id"]
            role = roles.get(service[".id"], {})
            if service.get("bundle-mode")==bundle.EDGE and not role.get("attachment-up"):
                row["state"] = "Access port blocked"
            elif not role.get("lag-ready", role.get("df-active", True)):
                row["state"] = "Local attachment blocked"
            elif key in self.ce_members and self.ce_members[key] != row["next-hop"]:
                row["state"] = "Remote attachment blocked"
            else:
                groups[row["bgp-vpls"], row["site-id"]].append((row, service, peer))
        result = []
        for options in groups.values():
            blocks = {(r["route-distinguisher"], r["block-offset"], r["block-size"]) for r, _, _ in options}
            if len(blocks) != 1:
                for r, _, _ in options:
                    r["state"] = "Inconsistent redundant label blocks"
                continue
            ordered = sorted(options, key=lambda member: path_rank(member[0]))
            for row, _, _ in ordered:
                row["state"] = "Standby path"
            result.append(ordered)
        for r in rows:
            r.pop("admitted", None)
        return result
