#!/usr/bin/env python3
# Copyright (c) 2026 OpenROS contributors
# SPDX-License-Identifier: MIT
# https://github.com/PawanOsman/OpenROS
"""Run typed WinBox object checks on an isolated, disposable OpenROS boot."""
import argparse
from pathlib import Path
import subprocess
import sys

from test_iso import default_iso, CheckFailed, boot, passed
from test_management_iso import upload

GUEST = r'''
import gzip
import re
import ipaddress
import json
import secrets
import socket
import subprocess
import sys
import traceback
from wb_client2 import Client, m2_serialize
sys.path.insert(0, "/usr/local/bin")
from openros_winbox_codec import M2

U, S, B, US, MA = 0x08000000, 0x20000000, 0, 0x88000000, 0xA8000000
ID, LIST, ADD, REMOVE, SET = 0xfe0001, 0xfe0004, 0xfe0005, 0xfe0006, 0xfe0003
NESTED, ERROR, REQID = 0xfe0002, 0xff0008, 0xff0006


def api(*args):
    return json.loads(subprocess.check_output(["openros", *args, "--json"], text=True))


def ip(value):
    return int.from_bytes(ipaddress.IPv4Address(value).packed, "little")


def check():
    pw = secrets.token_urlsafe(24)
    subprocess.run(["openros", "password", "--stdin"], input=pw + "\n",
                   capture_output=True, text=True, check=True, timeout=60)
    client = Client("127.0.0.1", 8291, "admin", pw)
    client.s.settimeout(35)
    assert client.handshake()
    seq = 0

    def recv():
        return M2.parse(client.decrypt(client.read_frame()))

    def call(path, cmd, *attrs, error=False):
        nonlocal seq
        seq += 1
        query = [(US, 0xff0001, path), (US, 0xff0002, [0, 2]),
                 (B, 0xff0005, True), (U, REQID, seq), (U, 0xff0007, cmd), *attrs]
        client.s.sendall(client.encrypt(m2_serialize(query)))
        result = recv()
        assert result.get(REQID) == seq and result.get(0xff0003) == 2
        assert result.get(0xff0001) == [0, 2] and result.get(0xff0002) == path
        assert result.has(ERROR) == error
        return result

    call([13, 4], 7)
    call([120], 5)
    def download(name):
        response = call([2, 2], 7, (S, 1, name))
        handle = response.one(U, ID)
        data = bytearray()
        while True:
            block = call([2, 2], 4, (U, ID, handle), (U, 2, 384))
            data.extend(block.get(3))
            assert len(data) <= response.get(2)
            if block.get(4):
                break
        assert response.get(2) == len(data)
        call([2, 2], 4, (U, ID, handle), error=True)
        return bytes(data)
    index = download("list")
    assert b"roteros.jg" in index
    data = download("roteros.jg.gz")
    assert int(re.search(rb"size: (\d+)", index)[1]) == len(data)
    model = json.loads(gzip.decompress(data))
    assert {"Interfaces", "Addresses", "Scripts", "Scheduler", "DHCP Client"} <= {p["name"] for p in model}
    call([2, 2], 7, (S, 1, "invalid-name"), error=True)
    print("PASS gui-model-chunks")
    identity = [24, 1]
    caps = call(identity, 0xfe0001).one(MA, NESTED)
    assert any(c.get(ID) == 0xfe000e and c.get(1) == 128 and c.get(2) for c in caps)
    call(identity, 0xfe000e, (S, 0xC, "wb-test"))
    assert call(identity, 0xfe000d).get(0xC) == b"wb-test"
    assert api("system", "identity")["name"] == "wb-test"
    print("PASS login-capabilities-identity")
    path = [20, 0]
    result = call(path, LIST, (U, 0xfe0018, 1))
    assert len(result.one(MA, NESTED)) == 1 and result.get(0xfe0019) >= 2
    cookie = result.get(0xfe0003)
    assert cookie
    call(path, LIST, (U, 0xfe0003, cookie))
    call(path, LIST, (U, 0xfe0003, cookie), error=True)
    links = call(path, LIST).one(MA, NESTED)
    assert any(o.get(0x10006) == b"eth0" for o in links)
    bridge = call(path, ADD, (S, 0x10006, "wbbr"), (U, 0x10001, 12)).get(ID)
    assert bridge == socket.if_nametoindex("wbbr")
    call(path, SET, (U, ID, bridge), (U, 0x10064, 1450))
    assert call(path, 0xfe0002, (U, ID, bridge)).get(0x10064) == 1450
    assert [x["mtu"] for x in api("interface", "print") if x["name"] == "wbbr"] == ["1450"]
    print("PASS paged-interfaces-bridge-mtu")
    addresses = [20, 1]
    call(addresses, 0xfe0012)
    added = call(addresses, ADD, (U, 1, ip("192.0.2.1")), (U, 3, ip("255.255.255.0")), (U, 10, bridge))
    ident = added.one(U, ID)
    event = recv()
    assert event.get(0xff0002) == addresses
    assert any(x.get(ID) == ident for x in event.one(MA, NESTED))
    call(addresses, 0xfe0013)
    assert call(addresses, 0xfe0002, (U, ID, ident)).get(1) == ip("192.0.2.1")
    assert any(row["address"] == "192.0.2.1/24" for row in api("ip", "address", "print"))
    changed = call(addresses, SET, (U, ID, ident), (U, 1, ip("192.0.2.2"))).get(ID)
    assert any(row["address"] == "192.0.2.2/24" for row in api("ip", "address", "print"))
    call(addresses, REMOVE, (U, ID, changed))
    call(addresses, REMOVE, (U, ID, changed), error=True)
    assert not any(row["interface"] == "wbbr" and row["address"].startswith("192.0.2.")
                   for row in api("ip", "address", "print"))
    call(path, REMOVE, (U, ID, bridge))
    assert not any(row["name"] == "wbbr" for row in api("interface", "print"))
    print("PASS address-events-updates-removal")
    for table, menu, chain, action, expected in ((3,"filter","forward",10,"drop"), (5,"nat","srcnat",21,"masquerade")):
        path = [20, table]
        oid = call(path, ADD, (S, 0x27, chain), (U, 0x28, action), (U, 11, 6),
                   (U, 2, socket.if_nametoindex("eth0"))).get(ID)
        assert call(path, 0xfe0002, (U, ID, oid)).get(0x28) == action
        assert any(r["action"] == expected and r["protocol"] == "tcp" for r in api("ip","firewall",menu,"print"))
        call(path, REMOVE, (U, ID, oid))
        assert not api("ip", "firewall", menu, "print")
    call([20, 3], ADD, (S, 0x27, "input"), (U, 0x28, 0), (S, 11, "invalid"), error=True)
    call([24, 23], ADD, (S, 1, "blocked"), error=True)
    assert not api("ip", "firewall", "filter", "print")
    print("PASS firewall-nat-errors")
    bridges, ports, vlans = [20, 220], [20, 221], [20, 222]
    bridge = call(bridges, ADD, (S, 0x10006, "private")).one(U, ID)
    api("interface", "add", "dummy", "name=wbtest")
    dev = socket.if_nametoindex("wbtest")
    port = call(ports, ADD, (U, 1, dev), (U, 2, bridge)).one(U, ID)
    assert api("interface", "bridge", "port", "print") == [{"interface":"wbtest", "bridge":"private"}]
    call(ports, ADD, (U, 1, dev), (U, 2, bridge), error=True)
    vlan = call(vlans, ADD, (S, 0x10006, "vtest"), (U, 0x7D1, 44), (U, 0x7D2, bridge)).one(U, ID)
    vrow = call(vlans, 0xfe0002, (U, ID, vlan))
    assert vrow.get(0x7D1) == 44 and vrow.get(0x7D2) == bridge
    call(vlans, REMOVE, (U, ID, bridge), error=True)
    call(vlans, REMOVE, (U, ID, vlan))
    print("PASS bridge-port-vlan")
    pools, clients, servers, leases = [84, 2], [84, 51], [84, 52], [84, 53]
    wan = next(r for r in call(clients, LIST).one(MA, NESTED) if r.get(1) == b"eth0")
    for disabled in (True, False):
        call(clients, SET, (U, ID, wan.get(ID)), (B, 0xfe000a, disabled))
        assert call(clients, 0xfe0002, (U, ID, wan.get(ID))).get(0xfe000a) == disabled
    addr = call(addresses, ADD, (U, 1, ip("192.0.2.1")), (U, 3, ip("255.255.255.0")), (U, 10, bridge)).get(ID)
    pool = call(pools, ADD, (S, 10, "wbpool"), (US, 11, [ip("192.0.2.10"), ip("192.0.2.29")])).one(U, ID)
    server = call(servers, ADD, (S, 1, "lan"), (S, 2, "private"), (S, 3, "wbpool")).one(U, ID)
    lease = call(leases, ADD, (S, 1, "192.0.2.99"), (S, 2, "02:00:00:00:00:99"), (S, 5, "lan")).one(U, ID)
    assert api("ip","dhcp-server","lease","print")[0]["address"] == "192.0.2.99"
    call(pools, REMOVE, (U, ID, pool), error=True)
    call(leases, REMOVE, (U, ID, lease))
    call(servers, REMOVE, (U, ID, server))
    call(pools, REMOVE, (U, ID, pool))
    call(addresses, REMOVE, (U, ID, addr))
    call(ports, REMOVE, (U, ID, port))
    call(bridges, REMOVE, (U, ID, bridge))
    print("PASS dhcp-client-pool-server-reservation")
    wg, peers = [20, 210], [20, 211]
    wid = call(wg, ADD, (S, 1, "wbwg"), (U, 2, 51921)).one(U, ID)
    wgdata = call(wg, 0xfe0002, (U, ID, wid))
    assert wgdata.get(3) == subprocess.check_output(["wg", "show", "wbwg", "public-key"]).strip()
    pub = subprocess.check_output(["wg", "pubkey"], input=subprocess.check_output(["wg", "genkey"])).strip()
    pid = call(peers, ADD, (S, 1, "wbwg"), (S, 2, "10.60.0.2/32"), (S, 4, pub), (U, 5, 20)).one(U, ID)
    assert subprocess.check_output(["wg", "show", "wbwg", "peers"]).strip() == pub
    call(peers, REMOVE, (U, ID, pid))
    assert not subprocess.check_output(["wg", "show", "wbwg", "peers"]).strip()
    call(wg, REMOVE, (U, ID, wid))
    print("PASS wireguard-interface-and-peer")
    scripts = [48, 101]
    script = call(scripts, ADD, (S, 0x66, "example"), (S, 0x65, ':put "hello"')).get(ID)
    call(scripts, SET, (U, ID, script), (S, 0x65, "/system identity set name=ran-via-winbox"))
    call(scripts, 1, (U, ID, script))
    assert api("system", "identity")["name"] == "ran-via-winbox"
    assert call(scripts, LIST).one(MA, NESTED)[0].get(0x6d) == 1
    call(scripts, SET, (U, ID, script), (S, 0x136, "read"))
    assert call(scripts, LIST).one(MA, NESTED)[0].get(0x136) == b"read"
    call(scripts, 1, (U, ID, script), error=True)
    schedule = [48, 3]
    job = call(schedule, ADD, (S, 0x66, "weekly"), (S, 0x12d, "example"),
               (S, 0x131, "7d"), (S, 0x136, "read"), (B, 0xfe000a, True)).get(ID)
    assert call(schedule, LIST).one(MA, NESTED)[0].get(0xfe000a)
    assert call(schedule, LIST).one(MA, NESTED)[0].get(0x136) == b"read"
    call(schedule, REMOVE, (U, ID, job))
    call(scripts, REMOVE, (U, ID, script))
    assert not api("system", "script", "print") and not api("system", "scheduler", "print")
    print("PASS winbox-script-and-schedule")
    assert {"termopen", "alias"} <= {page["c"][0]["type"] for page in model}
    tables = [target for page in model for target in page["c"] if target["type"] in ("item", "map")]
    assert len(tables) == len({tuple(target["path"]) for target in tables}) == 27
    updates = next(page for page in model if page["name"] == "Packages")
    assert any(t["title"] == "Check For Updates" and t["path"] == [24,24] for t in updates["c"])
    assert b"OpenROS ISO" in call([24,24],0xfe000d).get(3)
    for target in tables:
        call(target["path"], 0xfe000d if target["type"] == "item" else LIST)
    client.s.close()
    print("PASS all-gui-page-queries")


try:
    check()
except Exception as exc:
    print("FAIL", type(exc).__name__, [entry.lineno for entry in traceback.extract_tb(exc.__traceback__)])
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iso", type=Path, default=default_iso(), help="defaults to the configured release")
    parser.add_argument("--uefi", action="store_true")
    args = parser.parse_args()
    client = Path(__file__).resolve().parents[2] / "wb_client2.py"
    if not args.iso.is_file() or not client.is_file():
        parser.error("Provide a built OpenROS ISO and the repository's wb_client2.py")
    try:
        with boot(args.iso.resolve(), args.uefi) as guest:
            upload(guest, "wb_client2.py", client.read_bytes())
            upload(guest, "wb_test.py", GUEST.encode())
            output = guest.check("WinBox integration", "python3 -B /run/wb_test.py", timeout=180)
            for label in ("gui-model-chunks", "login-capabilities-identity", "paged-interfaces-bridge-mtu",
                          "address-events-updates-removal", "firewall-nat-errors",
                          "bridge-port-vlan", "dhcp-client-pool-server-reservation", "wireguard-interface-and-peer",
                          "winbox-script-and-schedule", "all-gui-page-queries"):
                if "PASS " + label not in output.splitlines():
                    cause = next((s for s in output.splitlines() if s.startswith("FAIL ")), "incomplete")
                    raise CheckFailed(label + " " + cause)
                passed(label)
    except (CheckFailed, OSError, subprocess.CalledProcessError) as exc:
        print("FAIL", exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
