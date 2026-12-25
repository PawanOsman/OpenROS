# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""The headers a packet template of the traffic generator describes: what may be set, and which bytes come out."""
import ipaddress
import re

from openros_tools_commands import ETHERTYPES, protocols
from openros_tools_sniffer import SERVICES

FLAGS = ("fin", "syn", "rst", "psh", "ack", "urg", "ece", "cwr")
CONTENT = ("uninitialized", "specific-byte", "incrementing", "random")
# {header: {property: (highest number or kind, the value of one that is not set)}}, in the order of a listing. None is
# filled in from the header that follows or from the interface.
LAYERS = {
    "mac": {"mac-src": ("mac", None), "mac-dst": ("mac", "FF:FF:FF:FF:FF:FF"), "mac-protocol": ("ethertype", None)},
    "vlan": {"vlan-priority": (7, 0), "vlan-id": (4095, 1), "vlan-protocol": ("ethertype", None)},
    "ip": {"ip-dscp": (255, 0), "ip-id": (65535, 0), "ip-frag-off": (65535, 0), "ip-ttl": (255, 64), "ip-src": (4, None),
           "ip-dst": (4, "0.0.0.0"), "ip-protocol": ("protocol", None), "ip-gateway": ("gateway4", "")},
    "ipv6": {"ipv6-src": (6, "::"), "ipv6-dst": (6, "::"), "ipv6-next-header": ("protocol", None), "ipv6-traffic-class": (255, 0),
             "ipv6-flow-label": (65535, 0), "ipv6-hop-limit": (255, 64), "ipv6-gateway": ("gateway6", "")},
    "udp": {"udp-src-port": ("port", 100), "udp-dst-port": ("port", 200), "udp-checksum": (65535, 0)},
    "tcp": {"tcp-src-port": ("port", 100), "tcp-dst-port": ("port", 200), "tcp-syn": (2**32 - 1, 0), "tcp-ack": (2**32 - 1, 0),
            "tcp-data-offset": (15, 5), "tcp-flags": ("flags", 0), "tcp-window-size": (65535, 32768), "tcp-urgent-pointer": (65535, 0)},
    "raw": {"raw-header": ("hex", "")},
}
FIELDS = {name: kind for fields in LAYERS.values() for name, (kind, _) in fields.items()}
GATEWAYS = {"ip-gateway", "ipv6-gateway"}
CARRIED = {"ip": ("ip", None), "ipv6": ("ipv6", None), "vlan": ("vlan", None), "udp": (None, "udp"), "tcp": (None, "tcp")}


def stack(row):
    return [part for part in row.get("header-stack", "").split(",") if part]


def _number(text, names, highest, key):
    value = names.get(text.lower())
    if value is None and re.fullmatch(r"0[xX][0-9A-Fa-f]{1,8}|[0-9]{1,10}", text):
        value = int(text, 16 if text[:2].lower() == "0x" else 10)
    if value is None or value > highest:
        raise ValueError(f"Use a number up to {highest} for {key}")
    return value


def _name(names, value, otherwise):
    return next((name for name, number in names.items() if number == value), otherwise)


def field(key, text):
    """One header field, checked and in the spelling it is listed in."""
    kind = FIELDS[key]
    if kind == "mac":
        address, _, mask = text.upper().replace("-", ":").partition("/")
        if any(not re.fullmatch(r"([0-9A-F]{2}:){5}[0-9A-F]{2}", part) for part in (address, *([mask] if mask else ()))):
            raise ValueError(f"Use a MAC address for {key}")
        return f"{address}/{mask or 'FF:FF:FF:FF:FF:FF'}"
    if kind == "ethertype":
        number = _number(text, ETHERTYPES, 65535, key)
        return _name(ETHERTYPES, number, f"0x{number:X}")
    if kind == "protocol":
        number = _number(text, protocols(), 255, key)
        return _name(protocols(), number, str(number))
    if kind == "port":
        ports = [_number(part, SERVICES, 65535, key) for part in text.split("-", 1)] if text not in SERVICES else [SERVICES[text]]
        if ports != sorted(ports):
            raise ValueError(f"Use an ascending range for {key}")
        return "-".join(map(str, ports))
    if kind == "flags":
        words = [word for word in text.lower().split(",") if word]
        if len(set(words)) != len(words) or set(words) - set(FLAGS):
            raise ValueError("Use the TCP flags " + ", ".join(FLAGS))
        return ",".join(word for word in FLAGS if word in words)
    if kind == "hex":
        digits = re.sub(r"[\s:.-]", "", text).lower()
        if not re.fullmatch(r"(?:[0-9a-f]{2}){0,256}", digits):
            raise ValueError(f"Use up to 256 bytes in hexadecimal for {key}")
        return digits
    if kind in (4, 6, "gateway4", "gateway6"):
        version = int(str(kind)[-1])
        if kind in ("gateway4", "gateway6"):
            return str((ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address)(text))
        first, dash, last = text.partition("-")
        ends = [ipaddress.ip_interface(part) for part in ([first, last] if dash else [first])]
        if any(end.version != version for end in ends) or dash and ("/" in text or ends[0] > ends[1]):
            raise ValueError(f"Use an IPv{version} address, prefix or range for {key}")
        return text if "/" in text or dash else str(ends[0].ip)
    return str(_number(text, {}, kind, key))


def check(row):
    """Reject a template no packet can be built from."""
    layers = stack(row)
    if len(layers) > 16 or set(layers) - LAYERS.keys():
        raise ValueError("Use the headers " + ", ".join(LAYERS))
    for before, layer in zip([None, *layers], layers):
        if layer in ("udp", "tcp") and before is None or layer == "mac" and before not in (None, "raw") or layer == "vlan" and before not in (
                "mac", "vlan", "raw"):
            raise ValueError(f"{layer} header cannot follow {before or 'no'} header")
    for key in FIELDS.keys() & row.keys():
        if row[key] != "" and field(key, row[key]) != row[key]:
            raise ValueError(f"Use {field(key, row[key])} for {key}")


def content(row):
    """What both kinds of template have in common: the bytes after the headers."""
    if not 0 <= row.get("data-byte", 0) <= 255:
        raise ValueError("Use a data byte from 0 to 255")
    for part in filter(None, row.get("random-byte-offsets-and-masks", "").split(",")):
        found = re.fullmatch(r"([0-9]{1,3})(?::([0-9A-Fa-f]{1,2}))?", part)
        if not found or int(found[1]) > 255:
            raise ValueError("Use offsets up to 255, each with a mask in hexadecimal, such as 0:ff")
    for part in filter(None, row.get("random-ranges", "").split(",")):
        found = re.fullmatch(r"([0-9]{1,3}):(8|16|32)(?::([0-9]{1,10})(?:-([0-9]{1,10}))?)?", part)
        if not found or int(found[1]) > 255 or int(found[4] or found[3] or 0) >= 2 ** int(found[2]):
            raise ValueError("Use offset:width:range with a width of 8, 16 or 32 bits")
    start = row.get("compute-checksum-from-offset", "no-checksum")
    if start != "no-checksum" and (not start.isdecimal() or int(start) > 65535):
        raise ValueError("Use no-checksum or an offset up to 65535")


def assumed(row, address="", mac=""):
    """The fields of the headers in use that nobody set, as the generator fills them in: {property: value}.
    address, mac: those of the interface the packets leave through."""
    layers, result = stack(row), {}
    for layer, after in zip(layers, [*layers[1:], None]):
        ether, inner = CARRIED.get(after, (None, None))
        for key, (kind, usual) in LAYERS[layer].items():
            if key in GATEWAYS or row.get(key):
                continue
            if usual is None:
                usual = {"mac": mac or "00:00:00:00:00:00", "ethertype": ether or "0", "protocol": inner or "0"}.get(kind, address or "0.0.0.0")
            result[key] = str(usual)
    return result


def header(row, address="", mac=""):
    """(groups of hexadecimal digits, {header: offset}) of what a template puts in front of its data."""
    values = {**assumed(row, address, mac), **{key: row[key] for key in FIELDS if row.get(key)}}

    def number(key):
        return _number(str(values[key]).partition("-")[0], {**ETHERTYPES, **protocols()} if FIELDS[key] in ("ethertype", "protocol") else {},
                       2**32 - 1, key)

    def packed(key):
        return ipaddress.ip_address(re.split(r"[/-]", values[key])[0]).packed.hex()

    groups, offsets = [], {}
    for layer in stack(row):
        offsets.setdefault(layer, sum(map(len, groups)) // 2)
        if layer == "mac":
            groups += [values[key].partition("/")[0].replace(":", "").lower() for key in ("mac-dst", "mac-src")] + [f"{number('mac-protocol'):04x}"]
        elif layer == "vlan":
            groups += [f"{number('vlan-priority') << 13 | number('vlan-id'):04x}", f"{number('vlan-protocol'):04x}"]
        elif layer == "ip":
            groups += [f"45{number('ip-dscp'):02x}0000{number('ip-id'):04x}{number('ip-frag-off'):04x}{number('ip-ttl'):02x}"
                       f"{number('ip-protocol'):02x}0000", packed("ip-src"), packed("ip-dst")]
        elif layer == "ipv6":
            groups += [f"6{number('ipv6-traffic-class'):02x}{number('ipv6-flow-label'):05x}0000{number('ipv6-next-header'):02x}"
                       f"{number('ipv6-hop-limit'):02x}", packed("ipv6-src"), packed("ipv6-dst")]
        elif layer == "udp":
            groups += [f"{number('udp-src-port'):04x}", f"{number('udp-dst-port'):04x}", f"0000{number('udp-checksum'):04x}"]
        elif layer == "tcp":
            flags = sum(1 << at for at, word in enumerate(FLAGS) if word in str(values["tcp-flags"]).split(","))
            groups += [f"{number('tcp-src-port'):04x}", f"{number('tcp-dst-port'):04x}", f"{number('tcp-syn'):08x}", f"{number('tcp-ack'):08x}",
                       f"{number('tcp-data-offset') << 4:02x}{flags:02x}{number('tcp-window-size'):04x}0000{number('tcp-urgent-pointer'):04x}"]
        else:
            groups.append(values["raw-header"])
    return groups, offsets


def local(row):
    """Whether the loopback lab can send what this template describes: UDP to and from addresses of its own."""
    layers = stack(row)
    if layers[:1] == ["mac"]:
        layers = layers[1:]
    return (layers in (["ip", "udp"], ["ipv6", "udp"]) and not any(row.get(key) for key in FIELDS)
            and row.get("interface", "") in ("", "lo") and plain(row))


def plain(row):
    """Whether the data of a template is what the lab can fill a packet with."""
    return (row["data"] in ("zero", "increment", "uninitialized", "incrementing") or row["data"] == "specific-byte" and not row.get("data-byte")) and not (
        row.get("random-byte-offsets-and-masks") or row.get("random-ranges")) and row.get("compute-checksum-from-offset", "no-checksum") == "no-checksum"
