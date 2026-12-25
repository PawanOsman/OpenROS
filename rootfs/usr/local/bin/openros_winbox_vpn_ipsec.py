# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The IPsec window: how its forms map to the peers, identities and policies of /ip ipsec."""
import openros_ipsec as ipsec
from openros_winbox_codec import STD_ID, T_DWORD as U, T_STRING as S
from openros_winbox_extra_fields import FILE_LISTS, G, deck, field_is, none_of, number_is, typed, when
from openros_winbox_forms import (
    ABOUT, AUTOMATIC, BROKEN, ENABLE, F, LINE, REMARK, T, W, default, dynamic, pair, static, tab)
from openros_winbox_vpn_data import call, on, reason, stored

PEERS, PROPOSALS, GROUPS, PROFILES, KEYS, MODES = (dynamic(85, n) for n in (4, 7, 10, 13, 5, 6))
CERTIFICATES = dynamic(19, 1, pred=typed("type", 1))
UNSET = 0xFFFFFFFF
DH = {1: "modp768", 2: "modp1024", 5: "modp1536", 14: "modp2048", 15: "modp3072", 16: "modp4096", 17: "modp6144",
      18: "modp8192", 19: "ecp256", 20: "ecp384", 21: "ecp521"}
DH_LABELS = {f"n{number}": f"{name} ({number})" for number, name in DH.items()}
DH_ALIAS = {**{name: f"{name} ({number})" for number, name in DH.items()}, "x25519": "x25519 (31)"}
CARRIED = {1: "icmp", 2: "igmp", 3: "ggp", 4: "ip-encap", 6: "tcp", 8: "egp", 17: "udp", 50: "ipsec", 255: "all"}
PHASES = ("spawning", "starting", "message 1 received", "message 1 sent", "message 2 received", "message 2 sent",
          "message 3 received", "message 3 sent", "message 4 received", "established", "expired", "no phase1", "eap")
KINDS = {"fqdn": "fqdn", "user-fqdn": "user-fqdn", "key-id": "key-id", "address": "address"}


# ---- saving ----
def saver(menu, prepare=None):
    def change(verb, attrs, row):
        attrs = dict(attrs)
        if prepare and verb in ("add", "set"):
            prepare(attrs, row)
        return call(menu, verb, {**({".id": row[".id"]} if row else {}), **attrs})
    return change


def always(value, sentence):
    """A setting that OpenROS has no choice about."""
    def write(chosen, attrs):
        if chosen not in ("", value):
            raise ValueError(sentence)
    return {"read": lambda row: value, "write": write}


def _one(attrs, key, message):
    if "," in attrs.get(key, ""):
        raise ValueError(message)


def policy(attrs, row):
    _one(attrs, "peer", "Choose one peer for each policy")
    for key in ("src-port", "dst-port"):
        if attrs.get(key) in ("", "0"):
            attrs[key] = "any"
    if on(attrs.get("template", (row or {}).get("template"))):
        # A template has no peer, ports, level or action. A form sends their first values all the same.
        first = {"action": "encrypt", "level": "require", "ipsec-protocols": "esp", "src-port": "any", "dst-port": "any",
                 "tunnel": "false", "peer": ""}
        for key, value in first.items():
            if attrs.pop(key, value) != value:
                raise ValueError(f"A policy template has no {key.replace('-', ' ')}")
    elif row is None:
        attrs.pop("group", None)


def _own_id(value):
    """Kind and text of an identity as the console writes it."""
    kind, sep, rest = value.partition(":")
    if value in ("", "auto"):
        return "auto", ""
    if sep and kind in KINDS:
        return kind, rest
    return ("fqdn" if any(c.isalpha() for c in value) and ":" not in value else "address"), value


def identity(attrs, row):
    now = row or {}
    for side in ("my-id", "remote-id"):
        kind, name, address = (attrs.pop(f"_{side}-{part}", None) for part in ("kind", "name", "address"))
        if (kind, name, address) == (None, None, None):
            continue
        old, text = _own_id(now.get(side, ""))
        kind = kind or old
        if kind == "ignore":
            raise ValueError("The identity of the other endpoint is always checked. Enter the one that it sends")
        if kind == "dn":
            raise ValueError("With a certificate, auto takes the name from the certificate")
        text = (address if kind == "address" else name) or (text if kind == old else "")
        if kind != "auto" and not text:
            raise ValueError("Enter the ID that belongs to this ID type")
        attrs[side] = "" if kind == "auto" else f"{kind}:{text}"
    method = attrs.pop("auth-method", now.get("auth-method"))
    needed = {"pre-shared-key": ("secret",), "rsa-key": ("key", "remote-key"), "digital-signature": ("certificate",)}.get(method)
    if needed is None:
        raise ValueError("Choose a pre-shared key, an RSA key or a digital signature. XAuth and EAP are not available")
    if any(not attrs.get(key) and not (now.get(key) or key == "secret" and now.get("has-secret")) for key in needed):
        raise ValueError({"secret": "Enter the pre-shared key", "key": "Choose the router's key and the key of the other endpoint",
                          "certificate": "Choose the router's certificate"}[needed[0]])
    _one(attrs, "certificate", "Choose one certificate")
    for key in ("secret", "key", "remote-key", "certificate", "remote-certificate"):
        # The panes of the other methods are hidden, not empty.
        if key in attrs and key not in needed + (("remote-certificate",) if method == "digital-signature" else ()):
            del attrs[key]
    if attrs.get("remote-certificate") == "none":
        attrs["remote-certificate"] = ""


def shown_id(side, part):
    def read(row):
        kind, text = _own_id(row.get(side, ""))
        if part == "kind":
            return kind
        return text if (kind == "address") == (part == "address") and kind != "auto" else None

    def write(value, attrs):
        attrs[f"_{side}-{part}"] = value
    return {"read": read, "write": write}


def peer(attrs, row):
    if not attrs.get("address", (row or {}).get("address")):
        raise ValueError("Enter the address or the DNS name of the other endpoint")
    if attrs.get("port") == "0":
        attrs["port"] = ""


def profile(attrs, row):
    if attrs.get("dpd-interval", "disable-dpd") != "disable-dpd":
        attrs["dpd-interval"] += "s"


def mode(attrs, row):
    if "address" in attrs:
        # One address has no prefix to choose. The field is there for pools.
        attrs.pop("address-prefix-length", None)
    if row is None and attrs.get("responder") != "true" and not attrs.get("address"):
        raise ValueError("The router asks for one fixed address. Add this entry on the console, with its address")


def dpd(row):
    value = row.get("dpd-interval", "")
    if value in ("0", "0s", "disable-dpd"):
        return "disable-dpd"
    return str(ipsec._interval(value, 1, 3600)) if value else None


def carried(row):
    """The client has names for some protocols. The others show as numbers."""
    value = row.get("protocol", "all")
    return value if value in CARRIED.values() else str(ipsec.PROTOCOLS.get(value, value))


# ---- commands ----
def kill(msg, reply, row):
    ipsec.change(ipsec.ACTIVE, *(("remove", {".id": row[".id"]}) if row else ("kill-connections", {})))


def flush(msg, reply, row):
    call(ipsec.SA, "flush", {"sa-type": {2: "ah", 3: "esp"}.get(msg.one(U, 0xF, 0), "all")})


def _text(msg, number, message):
    value = msg.one(S, number, "")
    value = value.decode() if isinstance(value, bytes) else value
    if not value:
        raise ValueError(message)
    return value


def generate(msg, reply, row):
    size = msg.one(U, 1, 0)
    if size not in ipsec.RSA_SIZES:
        raise ValueError("Choose a key of 2048 or 4096 bits. Shorter RSA keys are not secure")
    call(ipsec.KEY, "generate-key", {"name": _text(msg, 0xFE0010, "Enter a name for the key"), "algorithm": "rsa",
                                     "key-size": str(size)})


def export(msg, reply, row):
    chosen = next((key for key in call(ipsec.KEY) if int(key[".id"][1:], 16) == msg.one(U, STD_ID, 0)), None)
    if chosen is None:
        raise ValueError("Choose a key")
    file = _text(msg, 1, "Enter a file name")
    made = call(ipsec.KEY, "export-public-key", {".id": chosen[".id"]})
    call("file", "add", {"name": file if "." in file else file + ".pem", "contents": made["pem"]})


def bring(msg, reply, row):
    file, name = _text(msg, 1, "Choose a file"), _text(msg, 0xFE0010, "Enter a name for the key")
    contents = stored(file)
    if "PRIVATE KEY-----" in contents:
        phrase = msg.one(S, 2, "")
        ipsec.import_private(name, contents, phrase.decode() if isinstance(phrase, bytes) else phrase)
    else:
        call(ipsec.KEY, "import-key", {"name": name, "public-key": contents.strip()})


# ---- fields ----
def ends(name, key, four, mask, six, bits, **attrs):
    return F(name, "union", None, key, [F("", "network", four, maskid=mask),
                                        F("", "network6", six, deflen=0, maskid=bits)], single=1, **attrs)


def host(name, key, four, six, **attrs):
    return F(name, "union", None, key, [F("", "ipaddr", four), F("", "ip6addr", six)], single=1, **attrs)


def proposals(name, id, key, init, width=120, **numbered):
    return G(name, "set", id, key, init=init, values=static(**numbered), width=width)


def named(id="sfe0010", **attrs):
    return F("Name", "string", id, "name", **attrs)


def who(name, side, kind, text, address, other=(), **attrs):
    """An ID, as a kind and the text or address that belongs to it."""
    of_kind = name + " Type"
    return [G(of_kind, "enm", kind, init=100, values=static(
                n1="fqdn", n2="user fqdn", n3="key id", n4="address", n5="dn", n100="auto", **dict(other)), **shown_id(side, "kind")),
            deck(of_kind, ((1, 2, 3), [F(name, "string", text, **shown_id(side, "name"), **attrs)]),
                 ((4,), [F(name + " Address", "union", None, None, [F("", "ipaddr", address[0]), F("", "ip6addr", address[1])],
                           single=1, **shown_id(side, "address"))]))]


def same(name):
    """A field of another pane, shown again."""
    return {"name": name, "type": "alias"}


def amounts(name, unit, sent, received):
    return F(f"Tx/Rx {name}", "tuple", None, None, [
        F(f"Tx {name}", "bigdecimal", sent, f"tx-{unit}", ro=1, width=80),
        F(f"Rx {name}", "bigdecimal", received, f"rx-{unit}", ro=1, width=80)], separate=1)


def counters(side, first, *names):
    """Number fields with successive identifiers. A None starts a new block."""
    result, number = [tab(side)], first
    for name in names:
        if name is None:
            result.append(LINE)
            continue
        result.append(F(name, "number", f"u{number:x}", f"{side.lower()}-{name.lower().replace(' ', '-')}"))
        number += 1
    return result


def concat(first, second, sep):
    return {"type": "concat", "first": first, "second": second, "sep": sep}


ONLY_TEMPLATE, NO_TEMPLATE = field_is("Template", "bool", 1), field_is("Template", "bool", 0)
RESPONDER, INITIATOR = field_is("Responder", "bool", 1), field_is("Responder", "bool", 0)
STATE_ERRORS = ("No States", "State Protocol Errors", "State Mode Errors", "State Sequence Errors", "State Expired")

IPSEC = W("IPsec", [
    T("Policies", "map", (85, 1), ipsec.POLICY, [
        tab("General"),
        F("Peer", "multinumber", "U1f", "peer", [F("", "enm", values=PEERS)], max=2, on="nopeer", width=100),
        F("Tunnel", "bool", "bb", "tunnel", on="notemplate", width=40),
        ends("Src. Address", "src-address", "u1", "u2", "a15", "u16", width=120),
        F("Src. Port", "number", "u3", "src-port", max=65535, opt=1, width=45),
        ends("Dst. Address", "dst-address", "u4", "u5", "a17", "u18", width=120),
        F("Dst. Port", "number", "u6", "dst-port", max=65535, opt=1, width=45),
        G("Protocol", "number", "u7", "protocol", init=255, min=1, max=255, width=40, read=carried,
          values=static(**{f"n{number}": name for number, name in CARRIED.items()})),
        LINE,
        F("Template", "bool", "b1c", "template"),
        F("Group", "enm", "u1b", "group", on="template", values=GROUPS),
        tab("Action"),
        G("Action", "enm", "u11", "action", init=2, values=static(n0="discard", n1="none", n2="encrypt"), width=50),
        G("Level", "enm", "u12", "level", init=2, on="notemplate", values=static(n1="use", n2="require", n3="unique"), width=50),
        G("IPsec Protocols", "enm", "u9", "ipsec-protocols", init=2, values=static("", "ah", "esp")),
        F("Proposal", "enm", "uf", "proposal", values=PROPOSALS),
        tab("Status"),
        F("PH2 Count", "number", "u1d", "ph2-count", opt=1, ro=1),
        G("PH2 State", "enm", "u65", "ph2-state", init=UNSET, opt=1, ro=1, width=60, values=static(
            **{f"n{number}": name for number, name in enumerate((*PHASES, "crypto", "qkd"))})),
        host("SA Src. Address", "sa-src-address", "uc", "a19", ro=1), host("SA Dst. Address", "sa-dst-address", "ud", "a1a", ro=1),
        ENABLE, BROKEN, AUTOMATIC, REMARK, {"type": "preset"},
        F("Template", "flag", "b1c", "template", hint="T", nofilter=1), F("Active", "flag", "b8", "active", hint="A"),
        when("template", ONLY_TEMPLATE, hidedynamicly=1), when("notemplate", NO_TEMPLATE, hidedynamicly=1),
        when("nopeer", NO_TEMPLATE, {"on": "Action", "pred": number_is(2)}, hidedynamicly=1),
    ], name="IPsec Policy", change=saver(ipsec.POLICY, policy), autorefresh=2000, ordered=1, refetchonchange=1,
        nameval=concat(concat("Src. Address", "Src. Port", ":"), concat("Dst. Address", "Dst. Port", ":"), "->")),

    T("Statistics", "item", (85, 8), ipsec.STATS, [
        *counters("In", 1, "Errors", "Buffer Errors", "Header Errors", None, *STATE_ERRORS, "State Mismatches", "State Invalid",
                  None, "Template Mismatches", "No Policies", "Policy Blocked", "Policy Errors"),
        *counters("Out", 15, "Errors", "Bundle Errors", "Bundle Check Errors", None, *STATE_ERRORS,
                  None, "Policy Blocked", "Policy Dead", "Policy Errors"),
    ], autorefresh=1000, ro=1),

    T("Proposals", "map", (85, 7), ipsec.PROPOSAL, [
        named("s1", min=1, width=65),
        proposals("Auth. Algorithms", "u5", "auth-algorithms", 128, n6="md5", n7="sha1", n8="null", n14="sha256", n15="sha512"),
        proposals("Encr. Algorithms", "u6", "encr-algorithms", 4, n0="null", n1="des", n2="3des", n3="aes-128 cbc",
                  n4="aes-192 cbc", n5="aes-256 cbc", n9="blowfish", n10="twofish", n11="camellia-128", n12="camellia-192",
                  n13="camellia-256", n16="aes-128 ctr", n17="aes-192 ctr", n18="aes-256 ctr", n19="aes-128 gcm",
                  n20="aes-192 gcm", n21="aes-256 gcm", n22="chacha20 poly1305"),
        G("Lifetime", "interval", "u2", "lifetime", init=1800, opt=1, width=60),
        F("PFS Group", "enm", "u4", "pfs-group", alias=DH_ALIAS, width=65, values={
            "type": "enumfilter", "values": default(0, "none", static(**DH_LABELS)),
            # The small processors of some boards are too slow for the largest group.
            "filters": [{"id": number, **({"pred": none_of({"type": "or", "pred": [
                {"type": "arch", "value": arch} for arch in ("mips", "smips", "mmips")]})} if number == 18 else {})}
                for number in (0, *DH)]}),
        ENABLE, {"type": "preset"},
    ], name="IPsec Proposal", change=saver(ipsec.PROPOSAL), nameval="Name", prefix="proposal"),

    T("Groups", "map", (85, 10), ipsec.GROUP, [named(min=1, width=120), {"type": "preset"}],
      name="IPsec Group", change=saver(ipsec.GROUP), nameval="Name", prefix="group"),

    T("Peers", "map", (85, 4), ipsec.PEER, [
        named(min=1, width=100),
        F("Address", "union", None, "address", [
            F("", "network", "u1", maskid="ud"), F("", "network6", "a17", deflen=0, maskid="u18"), F("", "string", "s2f", min=1)],
          opt=1, single=1, width=80),
        F("Port", "number", "u2", "port", max=65535, opt=1),
        F("Local Address", "union", None, "local-address", [F("", "ipaddr", "u24", opt=1), F("", "ip6addr", "a25")],
          opt=1, single=1, width=100),
        F("Profile", "enm", "u30", "profile", values=PROFILES, width=100),
        G("Exchange Mode", "enm", "u4", "exchange-mode", init=2, values=static(n2="main", n4="aggressive", n8="IKE2"), width=65),
        F("Passive", "bool", "b23", "passive"), G("Send INITIAL_CONTACT", "bool", "b5", "send-initial-contact", init=1),
        ENABLE, REMARK, AUTOMATIC, F("responder", "flag", "b23", "passive", hint="R"), ABOUT,
    ], name="IPsec Peer", change=saver(ipsec.PEER, peer), nameval="Name", ordered=1, prefix="peer"),

    T("Identities", "map", (85, 14), ipsec.IDENTITY, [
        F("Peer", "enm", "u2", "peer", values=PEERS, width=100),
        G("Auth. Method", "enm", "u1", "auth-method", init=1, width=80, values=static(
            n1="pre shared key", n2="rsa key", n3="digital signature", n4="pre shared key xauth", n6="rsa signature hybrid",
            n7="eap radius", n8="eap")),
        LINE,
        deck("Auth. Method",
             ((3,), [F("Certificate", "multinumber", "U8", "certificate", [F("", "enm", values=CERTIFICATES)]),
                     F("Remote Certificate", "enm", "u9", "remote-certificate", values=default(UNSET, "none", CERTIFICATES),
                       read=lambda row: row.get("remote-certificate") or "none")]),
             ((1,), [F("Secret", "secret", "s7", "secret")]),
             ((4,), [same("Secret"), LINE, F("Username", "string", "sc", width=80), F("Password", "secret", "sd")]),
             ((6,), [same("Certificate"), same("Remote Certificate"), LINE, same("Username"), same("Password")]),
             ((2,), [F("Key", "enm", "ua", "key", values=KEYS), F("Remote Key", "enm", "ub", "remote-key", values=KEYS)]),
             ((7,), [same("Certificate")]),
             ((8,), [F("EAP Methods", "multinumber", "U17", None, [
                 F("", "enm", values=static(n1="TLS", n2="TTLS", n3="PEAP", n4="MS-CHAPv2"))]),
                 same("Certificate"), same("Remote Certificate"), LINE, same("Username"), same("Password")])),
        LINE,
        F("Policy Template Group", "enm", "u3", "policy-template-group", values=GROUPS),
        F("Notrack Chain", "string", "s6", "notrack-chain", values=dynamic(20, 86)),
        LINE, *who("My ID", "my-id", "ue", "s11", ("uf", "a10")),
        LINE, *who("Remote ID", "remote-id", "u12", "s15", ("u13", "a14"), {"n101": "ignore"}, width=100),
        G("Match By", "enm", "u16", init=100, values=static(n50="certificate", n100="remote id"),
          **always("remote-id", "Peers are always told apart by their remote ID")),
        LINE,
        G("Mode Configuration", "enm", "u5", "mode-configuration", init=UNSET, opt=1, values=MODES, width=100),
        F("Generate Policy", "enm", "u4", values=static(n0="no", n1="port override", n2="port strict"),
          **always("no", "Add the policies of this peer yourself. The router does not generate them")),
        AUTOMATIC, ABOUT, REMARK, ENABLE,
    ], name="IPsec Identity", change=saver(ipsec.IDENTITY, identity), nameval="Peer", nonmovable=1, ordered=1),

    T("Settings", "item", (85, 12), None, [
        F("XAuth Use Radius", "bool", "b1", **always("false", reason("ip/ipsec/settings", "xauth-use-radius"))),
        F("Radius Accounting", "bool", "b2", **always("false", reason("ip/ipsec/settings", "accounting"))),
        F("Interim Update", "interval", "u3", **always("0", reason("ip/ipsec/settings", "interim-update"))),
    ], name="IPsec User Settings", rows=lambda: [{}], change=lambda verb, attrs, row: row),

    T("Profiles", "map", (85, 13), ipsec.PROFILE, [
        named(width=100),
        G("Hash Algorithms", "enm", "u2", "hash-algorithms", init=2, width=100, values=static(
            n1="md5", n2="sha1", n4="sha256", n5="sha384", n6="sha512")),
        F("PRF Algorithms", "enm", "ub", "prf-algorithms", values=static(
            n0="auto", n2="sha1", n4="sha256", n5="sha384", n6="sha512")),
        G("Encryption Algorithm", "set", "u1", "encryption-algorithm", init=12, width=120,
          values=static("", "des", "3des", "aes-128", "aes-192", "aes-256")),
        G("DH Group", "set", "u3", "dh-group", init=16388, alias=DH_ALIAS, width=120,
          values=pair(static(n22="x25519 (31)"), static(**DH_LABELS))),
        LINE,
        G("Proposal Check", "enm", "u4", init=1, values=static("", "obey", "strict", "claim", "exact"), width=70,
          **always("obey", "The router takes the lifetime that the other endpoint proposes")),
        G("Lifetime", "interval", "u5", "lifetime", init=86400),
        F("Lifebytes", "number", "u6", opt=1, **always("0", "IKE keys have a limit in time, not in bytes")),
        LINE,
        G("NAT Traversal", "bool", "b7", init=1, **always("true", "NAT traversal is always on. It is used where a NAT is found")),
        F("PPK", "enm", "uc", values=pair(
            static("No", "PSK", "QKD (deprecated,use Keymat Provider)", "PSK IKE Initial"), dynamic(85, 16)),
          **always("no", reason("ip/ipsec/profile", "ppk"))),
        G("DPD Interval", "enm", "u8", "dpd-interval", [F("", "number", max=3600)], init=8, postfix="s",
          values=static("disable DPD"), read=dpd),
        G("DPD Maximum Failures", "number", "u9", init=4, min=1, max=100),
        {"type": "preset"},
    ], name="IPsec Profile", change=saver(ipsec.PROFILE, profile), nameval="Name", prefix="profile"),

    T("Active Peers", "map", (85, 9), ipsec.ACTIVE, [
        F("ID", "string", "sfe0010", "id", width=80),
        {"type": "statusbar", "c": [F("State", "enm", "u4", "state", values=static(*PHASES), width=80)]},
        host("Local Address", "local-address", "u1", "a9", width=95), F("Local Port", "number", "uc", "local-port"),
        host("Remote Address", "remote-address", "u2", "aa", width=95), F("Remote Port", "number", "ud", "remote-port"),
        F("Dynamic Address", "ipaddr", "ub", "dynamic-address", width=95),
        LINE,
        F("Side", "enm", "b5", "side", opt=1, ro=1, values=static("initiator", "responder"), width=65),
        F("Uptime", "age", "u6", "uptime", opt=1, ro=1, width=100, _past=1),
        F("Last Seen", "age", "uf", "last-seen", opt=1, ro=1, _past=1),
        F("PH2 Total", "number", "u7", "ph2-total", opt=1, ro=1, width=65),
        LINE, amounts("Bytes", "bytes", "q11", "q10"), amounts("Packets", "packets", "q13", "q12"),
        REMARK, {"name": "Kill Connections", "type": "doit", "cmd": 1},
        F("Responder", "flag", "b5", "side", hint="R", read=lambda row: row["side"] == "responder"),
        F("NATT Peer", "flag", "be", "natt-peer", hint="N"), F("PPK", "flag", "b17", "ppk", hint="P"),
    ], name="IPsec Remote Peer", run={1: kill}, autorefresh=1000, nameval="Remote Address", refreshfilter=2, removable=1, ro=1),

    T("Mode Configs", "map", (85, 6), ipsec.MODE, [
        named(min=1, width=100), F("Responder", "bool", "bb", "responder", width=45),
        LINE,
        G("Address Pool", "enm", "u1", "address-pool", init=UNSET, on="resp", opt=1, values=dynamic(84, 2), width=100,
          read=lambda row: "" if "/" in row.get("address-pool", "") else row.get("address-pool", "")),
        F("Address", "ipaddr", "uc", "address", on="resp", opt=1, width=100),
        G("Address Prefix Length", "number", "u2", "address-prefix-length", init=24, min=1, max=32, on="pool", width=80),
        F("Split Include", "multi", "M3", "split-include", [F("", "network", "u4", maskid="u5")], on="resp", width=120),
        F("Split DNS", "multistring", "Se", "split-dns", [F()], on="resp"),
        F("System DNS", "bool", "b6", "system-dns", on="resp", width=60),
        F("Static DNS", "multi", "M7", "static-dns", [F("", "union", c=[F("", "ipaddr", "u8")], single=1)], on="sdns"),
        F("Connection Mark", "string", "sd", "connection-mark", on="nonresp", sorted=1, values=dynamic(20, 14), width=60),
        F("Src. Address List", "string", "sa", "src-address-list", on="nonresp", sorted=1, values=dynamic(20, 34), width=60),
        G("Use Responder DNS", "enm", "uf", "use-responder-dns", init=2, on="nonresp",
          values=static(n0="no", n1="yes", n2="exclusively")),
        {"type": "preset"},
        when("pool", {"on": "Address Pool", "pred": none_of(number_is(UNSET))}, RESPONDER, hidedynamicly=1),
        when("sdns", field_is("System DNS", "bool", 0), hidedynamicly=1),
        when("resp", RESPONDER, hidedynamicly=1), when("nonresp", INITIATOR, hidedynamicly=1),
    ], name="IPsec Mode Config", change=saver(ipsec.MODE, mode), nameval="Name", prefix="cfg"),

    T("Installed SAs", "map", (85, 2), ipsec.SA, [
        tab("General"),
        F("SPI", "number", "u1", "spi", radix=16, width=75),
        host("Src. Address", "src-address", "u7", "a1c", width=80), F("Src. Port", "number", "u1f", "src-port"),
        host("Dst. Address", "dst-address", "u8", "a1d", width=80), F("Dst. Port", "number", "u20", "dst-port"),
        F("Replay", "number", "u2"),
        tab("Encryption"),
        F("Auth. Algorithm", "enm", "u4", "auth-algorithm", opt=1, width=40, values=static(
            n0="none", n2="md5", n3="sha1", n5="sha256", n7="sha512")),
        F("Encr. Algorithm", "enm", "u5", "encr-algorithm", opt=1, width=40, values=static(
            n0="none", n2="des", n3="3des", n7="blowfish", n11="null", n12="aes cbc", n13="aes ctr", n20="aes gcm",
            n22="camellia", n253="twofish", n254="chacha20 poly1305")),
        F("Encr. Key Size", "number", "ub", "encr-key-size", opt=1, width=40),
        # The keys in use stay on the router.
        F("Auth. Key", "secret", "sc"), F("Encr. Key", "secret", "se"),
        tab("Expires"),
        F("Expires In", "interval", "u1e", "expires-in"),
        F("Add Lifetime", "tuple", None, "add-lifetime", [F("", "interval", "u14"), F("", "interval", "u17")],
          read=lambda row: row.get("add-lifetime", "").replace("/", ",")),
        LINE,
        F("Current Addtime", "dateandtime", "u11", "current-addtime", opt=1),
        F("Current Bytes", "bignumber", "q13", "current-bytes", width=60),
        {"type": "statusbar", "c": [F("", "enm", "u3", "state", values=static("larval", "mature", "dying", "dead"))]},
        {"type": "numflag", "id": "uf", "c": {"2": ["AH", "A"], "3": ["ESP", "E"]}, "_key": "protocol",
         "_read": lambda row: {"ah": 2, "esp": 3}.get(row.get("protocol"))},
        F("Hardware AEAD", "flag", "b6", hint="H"),
        {"name": "Flush", "type": "doit", "cmd": 1, "global": 1, "c": [
            F("SA Type", "enm", "uf", compact=1, radio=1, values=static("all", "", "AH", "ESP"))]},
    ], name="IPsec SA", run={1: flush}, autorefresh=2000, nameval=concat("Src. Address", "Dst. Address", "->"), ro=1),

    T("Keys", "map", (85, 5), ipsec.KEY, [
        named(min=1, width=100), F("Key Size", "number", "u1", "key-size", postfix="bits", ro=1, width=60),
        F("private key", "flag", "bb", "local", hint="P"),
        F("rsa", "flag", "bc", "algorithm", hint="R", read=lambda row: row["algorithm"] == "rsa"),
        {"name": "Import", "type": "doit", "cmd": 3, "global": 1, "c": [
            F("Old File Name", "string", "s1", title="File Name", on="oldfileman", strict=1,
              values=dynamic(72, pred=typed("family", 1))),
            F("File Name", "string", "s1", on="newfileman", values=dynamic(72, 5, pred=typed("family", 1))),
            F("Name", "string", "sfe0010"), F("Passphrase", "secret", "s2"), *FILE_LISTS]},
        {"name": "Export Pub. Key", "type": "doit", "cmd": 2, "global": 1, "c": [
            F("Key", "enm", "ufe0001", values=KEYS), F("File Name", "string", "s1", min=1)]},
        {"name": "Generate Key", "type": "doit", "cmd": 1, "global": 1, "c": [
            F("Name", "string", "sfe0010", min=1),
            F("Key Size", "enm", "u1", values=static(n1024="1024", n2048="2048", n4096="4096"))]},
    ], name="IPsec Key", change=saver(ipsec.KEY), run={1: generate, 2: export, 3: bring}, nameval="Name", nonaddable=1,
        prefix="key", removable=1),
], group="IP")
